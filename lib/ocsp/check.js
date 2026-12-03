import rfc2560 from 'asn1.js-rfc2560'

import { generate } from './request.js'
import { getAuthorityInfo, getResponse } from './utils.js'
import { verify } from './verify.js'

/**
 * @typedef {object} CheckOptions
 * @property {import('./request.js').CertInput} cert The certificate to check.
 * @property {import('./request.js').CertInput} issuer Its issuer.
 * @property {boolean} [requestByGet] Query the responder with GET instead of POST.
 */

/**
 * Ask the certificate's OCSP responder whether it has been revoked, and
 * verify the answer.
 *
 * @param {CheckOptions} options
 * @param {(err: Error | null, response?: import('./verify.js').OcspSingleResponse) => void} cb
 *   Errs unless the status is `good`.
 * @returns {void}
 */
export function check (options, cb) {
  let req

  try {
    req = generate(options.cert, options.issuer)
  } catch (e) {
    queueMicrotask(() => cb(e))
    return
  }

  const ocspMethod = rfc2560['id-pkix-ocsp'].join('.')
  getAuthorityInfo(req.cert, ocspMethod, (err, uri) => {
    if (err) return cb(err)

    getResponse(uri, req.data, (err, raw) => {
      if (err) return cb(err)

      try {
        verify({ request: req, response: raw }, cb)
      } catch (e) {
        cb(e)
      }
    }, options.requestByGet)
  })
}
