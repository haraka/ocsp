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
 * @returns {Promise<import('./verify.js').OcspSingleResponse>}
 *   Rejects unless the status is `good`; see {@link verify}.
 */
export async function check (options) {
  const req = generate(options.cert, options.issuer)
  const uri = getAuthorityInfo(req.cert, rfc2560['id-pkix-ocsp'].join('.'))
  const response = await getResponse(uri, req.data, options.requestByGet)
  return verify({ request: req, response })
}
