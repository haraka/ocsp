import crypto from 'node:crypto'

import rfc2560 from 'asn1.js-rfc2560'
import rfc5280 from 'asn1.js-rfc5280'

import { toDER } from './utils.js'

/**
 * An X.509 certificate decoded by asn1.js-rfc5280.
 *
 * @typedef {object} ParsedCertificate
 * @property {any} tbsCertificate
 */

/**
 * A PEM string, a DER Buffer, or an already-parsed certificate (such as the
 * `cert` and `issuer` of a {@link OcspRequest}).
 *
 * @typedef {string | Buffer | ParsedCertificate} CertInput
 */

/**
 * @typedef {object} OcspRequest
 * @property {Buffer} id SHA-1 of the DER-encoded CertID; a cache key.
 * @property {any} certID The ASN.1 CertID.
 * @property {Buffer} data DER-encoded OCSPRequest, ready to send to a responder.
 * @property {ParsedCertificate} cert The end-entity certificate.
 * @property {ParsedCertificate} issuer The issuer certificate.
 */

/**
 * @param {Buffer} data
 * @returns {Buffer}
 */
function sha1 (data) {
  return crypto.createHash('sha1').update(data).digest()
}

/**
 * Build a DER-encoded OCSPRequest with a random nonce, plus what
 * {@link import('./verify.js').verify} needs to check the response.
 *
 * @param {CertInput} rawCert The certificate to check.
 * @param {CertInput} rawIssuer Its issuer.
 * @returns {OcspRequest}
 */
export function generate (rawCert, rawIssuer) {
  let cert
  if (rawCert.tbsCertificate) {
    cert = rawCert
  } else {
    cert = rfc5280.Certificate.decode(
      toDER(rawCert, 'CERTIFICATE'),
      'der')
  }
  let issuer
  if (rawIssuer.tbsCertificate) {
    issuer = rawIssuer
  } else {
    issuer = rfc5280.Certificate.decode(
      toDER(rawIssuer, 'CERTIFICATE'),
      'der')
  }

  const tbsCert = cert.tbsCertificate
  const tbsIssuer = issuer.tbsCertificate

  const certID = {
    hashAlgorithm: {
      // algorithm: [ 2, 16, 840, 1, 101, 3, 4, 2, 1 ]  // sha256
      algorithm: [1, 3, 14, 3, 2, 26] // sha1
    },
    issuerNameHash: sha1(rfc5280.Name.encode(tbsCert.issuer, 'der')),
    issuerKeyHash: sha1(
      tbsIssuer.subjectPublicKeyInfo.subjectPublicKey.data),
    serialNumber: tbsCert.serialNumber
  }

  const tbs = {
    version: 'v1',
    requestList: [{
      reqCert: certID
    }],
    requestExtensions: [{
      extnID: rfc2560['id-pkix-ocsp-nonce'],
      critical: false,
      extnValue: rfc2560.Nonce.encode(crypto.randomBytes(16), 'der')
    }]
  }

  const req = {
    tbsRequest: tbs
  }

  return {
    id: sha1(rfc2560.CertID.encode(certID, 'der')),
    certID,
    data: rfc2560.OCSPRequest.encode(req, 'der'),

    // Just to avoid re-parsing DER
    cert,
    issuer
  }
}
