import rfc2560 from 'asn1.js-rfc2560'
import rfc5280 from 'asn1.js-rfc5280'

import { getAuthorityInfo, toDER } from './utils.js'

/**
 * Extract the OCSP responder URL from a certificate's Authority Information
 * Access extension.
 *
 * @param {string | Buffer} rawCert PEM or DER certificate.
 * @returns {string}
 * @throws {Error} With `code` `ERR_AIA_NOT_FOUND` when the certificate has no OCSP URL.
 */
export function getOCSPURI (rawCert) {
  const cert = rfc5280.Certificate.decode(toDER(rawCert, 'CERTIFICATE'), 'der')
  return getAuthorityInfo(cert, rfc2560['id-pkix-ocsp'].join('.'))
}
