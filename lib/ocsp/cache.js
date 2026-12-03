import { getResponse, parseResponse } from './utils.js'

/**
 * @typedef {object} CachedEntry
 * @property {Buffer} response DER-encoded OCSP response.
 * @property {NodeJS.Timeout} timer Expiry timer.
 */

/**
 * @callback ProbeFn
 * @param {string | Buffer} id A request id, from {@link import('./request.js').OcspRequest}.
 * @returns {Promise<CachedEntry | false>}
 */

/**
 * @callback StoreFn
 * @param {string | Buffer} id
 * @param {Buffer} response DER-encoded OCSP response.
 * @param {number} maxTime Milliseconds until the response expires.
 * @returns {Promise<void>}
 */

/**
 * @callback FilterFn
 * @param {string} url The OCSP responder about to be contacted.
 * @returns {Promise<void>} Reject to block the request.
 */

/**
 * @typedef {object} CacheOptions
 * @property {ProbeFn} [probe] Replaces {@link Cache#probe}.
 * @property {StoreFn} [store] Replaces {@link Cache#store}.
 * @property {FilterFn} [filter] Replaces {@link Cache#filter}.
 */

/**
 * @typedef {object} CacheRequestData
 * @property {string} url The OCSP responder URL.
 * @property {Buffer} ocsp DER-encoded OCSPRequest.
 */

/**
 * In-memory OCSP response cache for TLS servers that staple responses. The
 * probe, store and filter methods can be replaced through the options.
 */
export class Cache {
  /** @param {CacheOptions} [options] */
  constructor (options) {
    this.options = options ?? {}
    /** @type {Record<string, CachedEntry>} */
    this.cache = {}

    if (this.options.probe) this.probe = this.options.probe
    if (this.options.store) this.store = this.options.store
    if (this.options.filter) this.filter = this.options.filter
  }

  /**
   * Allow or block a request to an OCSP responder. The default allows all.
   *
   * @param {string} url The OCSP responder about to be contacted.
   * @returns {Promise<void>} Rejects to block the request.
   */
  async filter (url) {}

  /**
   * Look up a cached response.
   *
   * @param {string | Buffer} id A request id, from {@link import('./request.js').OcspRequest}.
   * @returns {Promise<CachedEntry | false>}
   */
  async probe (id) {
    return Object.hasOwn(this.cache, id) ? this.cache[id] : false
  }

  /**
   * Cache a response, replacing any entry for `id`.
   *
   * @param {string | Buffer} id
   * @param {Buffer} response DER-encoded OCSP response.
   * @param {number} maxTime Milliseconds until the entry expires.
   * @returns {Promise<void>}
   */
  async store (id, response, maxTime) {
    if (Object.hasOwn(this.cache, id)) {
      clearTimeout(this.cache[id].timer)
    }

    this.cache[id] = {
      response,
      timer: setTimeout(() => { delete this.cache[id] }, maxTime).unref()
    }
  }

  /**
   * Fetch a response from the responder and cache it until its nextUpdate.
   * The response is returned without waiting for it to be stored, and one
   * that can't be cached (not `good`, or unparseable) is still returned.
   *
   * @param {string | Buffer} id
   * @param {CacheRequestData} data
   * @returns {Promise<Buffer>}
   */
  async request (id, data) {
    await this.filter(data.url)
    const response = await getResponse(data.url, data.ocsp)

    let maxTime
    try {
      maxTime = this.getMaxStoreTime(response)
    } catch {
      return response
    }
    Promise.try(() => this.store(id, response, maxTime)).catch(() => {})

    return response
  }

  /**
   * How long a response may be cached: until its earliest nextUpdate.
   *
   * @param {Buffer} response DER-encoded OCSP response.
   * @returns {number} Milliseconds.
   * @throws {Error} When any response isn't `good`.
   */
  getMaxStoreTime (response) {
    const responses = parseResponse(response).value.tbsResponseData.responses

    if (responses.length === 0) throw new Error('No OCSP responses')

    if (!responses.every(r => r.certStatus.type === 'good')) {
      throw new Error('Some OCSP responses are not good')
    }

    let nextUpdate = 0
    for (const r of responses) {
      if (!r.nextUpdate) continue
      if (nextUpdate === 0 || nextUpdate > r.nextUpdate) nextUpdate = r.nextUpdate
    }

    return Math.min(Math.max(0, nextUpdate - Date.now()), 0x7FFFFFFF)
  }

  /** Drop every entry and cancel its expiry timer. */
  clear () {
    for (const cacheId of Object.keys(this.cache)) {
      clearTimeout(this.cache[cacheId].timer)
      delete this.cache[cacheId]
    }
  }
}
