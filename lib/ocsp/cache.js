import { getResponse, parseResponse } from './utils.js'

/**
 * @typedef {object} CachedEntry
 * @property {Buffer} response DER-encoded OCSP response.
 * @property {NodeJS.Timeout} timer Expiry timer.
 */

/**
 * @callback ProbeFn
 * @param {string | Buffer} id A request id, from {@link import('./request.js').OcspRequest}.
 * @param {(err: Error | null, cached: CachedEntry | false) => void} callback
 * @returns {void}
 */

/**
 * @callback StoreFn
 * @param {string | Buffer} id
 * @param {Buffer} response DER-encoded OCSP response.
 * @param {number} maxTime Milliseconds until the response expires.
 * @param {(err: Error | null, result?: null) => void} callback
 * @returns {void}
 */

/**
 * @callback FilterFn
 * @param {string} url The OCSP responder about to be contacted.
 * @param {(err: Error | null) => void} callback Pass an error to block the request.
 * @returns {void}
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

    // Override methods
    if (this.options.probe) this.probe = this.options.probe
    if (this.options.store) this.store = this.options.store
    if (this.options.filter) this.filter = this.options.filter
  }

  /**
   * Allow or block a request to an OCSP responder. The default allows all.
   *
   * @param {string} url The OCSP responder about to be contacted.
   * @param {(err: Error | null) => void} callback Pass an error to block the request.
   * @returns {void}
   */
  filter (url, callback) {
    callback(null)
  }

  /**
   * Look up a cached response.
   *
   * @param {string | Buffer} id A request id, from {@link import('./request.js').OcspRequest}.
   * @param {(err: Error | null, cached: CachedEntry | false) => void} callback
   * @returns {void}
   */
  probe (id, callback) {
    if (Object.hasOwn(this.cache, id)) {
      callback(null, this.cache[id])
    } else {
      callback(null, false)
    }
  }

  /**
   * Cache a response, replacing any entry for `id`.
   *
   * @param {string | Buffer} id
   * @param {Buffer} response DER-encoded OCSP response.
   * @param {number} maxTime Milliseconds until the entry expires.
   * @param {(err: Error | null, result?: null) => void} callback
   * @returns {void}
   */
  store (id, response, maxTime, callback) {
    if (Object.hasOwn(this.cache, id)) {
      clearTimeout(this.cache[id].timer)
    }

    this.cache[id] = {
      response,
      timer: setTimeout(() => { delete this.cache[id] }, maxTime).unref()
    }

    callback(null, null)
  }

  /**
   * Fetch a response from the responder, hand it to `callback` at once, then
   * cache it until its nextUpdate.
   *
   * @param {string | Buffer} id
   * @param {CacheRequestData} data
   * @param {(err: Error | null, response?: Buffer | null) => void} callback
   * @returns {void}
   */
  request (id, data, callback) {
    function done (err, response) {
      if (callback) callback(err, response)
      callback = null
    }

    const onResponse = (err, response) => {
      if (err) return done(err)

      // Respond early
      done(null, response)

      // Try parsing and caching response
      this.getMaxStoreTime(response, (err, maxTime) => {
        if (err) return
        this.store(id, response, maxTime, () => {})
      })
    }

    // Check that url isn't blacklisted
    this.filter(data.url, (err) => {
      if (err) return done(err, null)
      getResponse(data.url, data.ocsp, onResponse)
    })
  }

  /**
   * How long a response may be cached: until its earliest nextUpdate.
   *
   * @param {Buffer} response DER-encoded OCSP response.
   * @param {(err: Error | null, maxTime?: number) => void} callback
   *   Errs when any response isn't `good`.
   * @returns {void}
   */
  getMaxStoreTime (response, callback) {
    let basic
    try {
      basic = parseResponse(response).value
    } catch (e) {
      return callback(e)
    }

    // Not enough responses
    if (basic.tbsResponseData.responses.length === 0) return callback(new Error('No OCSP responses'))

    const responses = basic.tbsResponseData.responses

    // Every response should be positive
    const good = responses.every(r => r.certStatus.type === 'good')

    // No good - no cache
    if (!good) return callback(new Error('Some OCSP responses are not good'))

    // Find minimum nextUpdate time
    let nextUpdate = 0
    for (const r of responses) {
      if (!r.nextUpdate) continue
      if (nextUpdate === 0 || nextUpdate > r.nextUpdate) nextUpdate = r.nextUpdate
    }

    return callback(null, Math.min(Math.max(0, nextUpdate - Date.now()), 0x7FFFFFFF))
  }

  /** Drop every entry and cancel its expiry timer. */
  clear () {
    for (const cacheId of Object.keys(this.cache)) {
      clearTimeout(this.cache[cacheId].timer)
      delete this.cache[cacheId]
    }
  }
}
