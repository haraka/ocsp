import http from 'node:http'
import https from 'node:https'

import rfc2560 from 'asn1.js-rfc2560'
import rfc5280 from 'asn1.js-rfc5280'

import { check } from './check.js'
import { LRUCache } from './lru-cache.js'
import { readBody } from './read-body.js'
import { generate } from './request.js'
import { caIssuers, getAuthorityInfo } from './utils.js'
import { verify } from './verify.js'

/**
 * @typedef {https.AgentOptions & { CACacheSize?: number }} AgentOptions
 *   `CACacheSize` caps the issuer certificates cached by URL. Default 1024.
 */

/**
 * An HTTPS agent that holds back writes until the server's certificate
 * passes OCSP, from a stapled response or a live query. A certificate
 * without an OCSP URL is allowed.
 */
export class Agent extends https.Agent {
  /** @param {AgentOptions} [options] */
  constructor (options) {
    options = Object.assign({ CACacheSize: 1024 }, options)
    super(options)

    this.caCache = new LRUCache(options.CACacheSize)
  }

  createConnection (options, connectListener) {
    options.requestOCSP = true
    const socket = super.createConnection(options, connectListener)

    let stapling = null
    socket.on('OCSPResponse', (data) => { stapling = data })

    socket.on('secure', () => {
      this.handleOCSPResponse(socket, stapling).then(() => socket.uncork(), (err) => socket.destroy(err))
    })

    // hold writes until the certificate passes OCSP
    socket.cork()

    return socket
  }

  /**
   * Check the server's certificate: verify the stapled response, or query its
   * OCSP responder. A certificate without an OCSP URL is allowed.
   *
   * @param {import('node:tls').TLSSocket} socket
   * @param {Buffer | null} stapling The stapled OCSP response, if any.
   * @returns {Promise<import('./verify.js').OcspSingleResponse | undefined>}
   *   Undefined when the certificate has no OCSP URL.
   */
  async handleOCSPResponse (socket, stapling) {
    if (!socket.authorized) throw new Error(socket.authorizationError)

    const peer = (socket.ssl ?? socket).getPeerCertificate(true)
    const cert = rfc5280.Certificate.decode(peer?.raw, 'der')

    // the issuer is needed only to check a staple or query an OCSP URL
    if (!stapling && !hasOCSPURL(cert)) return

    const issuer = peer.issuerCertificate
      ? rfc5280.Certificate.decode(peer.issuerCertificate.raw, 'der')
      : await this.fetchIssuer(cert)

    if (stapling) return verify({ request: generate(cert, issuer), response: stapling })
    return check({ cert, issuer })
  }

  /**
   * Download the issuer named in the certificate's AIA caIssuers entry.
   *
   * @param {import('./request.js').ParsedCertificate} cert
   * @returns {Promise<import('./request.js').ParsedCertificate>}
   */
  async fetchIssuer (cert) {
    // TODO(indutny): use info from stapling response
    const uri = getAuthorityInfo(cert, caIssuers.join('.'))

    const cached = this.caCache.get(uri)
    if (cached) return cached

    const res = await new Promise((resolve, reject) => {
      http.get(uri).on('error', reject).on('response', resolve)
    })
    if (res.statusCode < 200 || res.statusCode >= 400) {
      res.resume()
      throw new Error(`Failed to fetch CA: ${res.statusCode}`)
    }

    const issuer = rfc5280.Certificate.decode(await readBody(res), 'der')
    this.caCache.set(uri, issuer)
    return issuer
  }
}

/**
 * @param {import('./request.js').ParsedCertificate} cert
 * @returns {boolean}
 */
function hasOCSPURL (cert) {
  try {
    getAuthorityInfo(cert, rfc2560['id-pkix-ocsp'].join('.'))
    return true
  } catch (err) {
    if (err.code === 'ERR_AIA_NOT_FOUND') return false
    throw err
  }
}
