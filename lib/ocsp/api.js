import rfc2560 from 'asn1.js-rfc2560'
import rfc5280 from 'asn1.js-rfc5280'

import { getAuthorityInfo, toDER } from './utils.js'

/**
 * Extract the OCSP responder URL from a certificate's Authority Information
 * Access extension.
 *
 * @param {string | Buffer} rawCert PEM or DER certificate.
 * @param {(err: Error | null, uri?: string | null) => void} cb
 *   Receives an error when the certificate has no OCSP URL.
 * @returns {void}
 */
export function getOCSPURI (rawCert, cb) {
  const ocspMethod = rfc2560['id-pkix-ocsp'].join('.')
  const cert = rfc5280.Certificate.decode(toDER(rawCert, 'CERTIFICATE'), 'der')
  getAuthorityInfo(cert, ocspMethod, cb)
}
