import crypto from 'node:crypto'

import rfc5280 from 'asn1.js-rfc5280'

import { parseResponse, sign, toDER, toPEM } from './utils.js'

/**
 * One SingleResponse from a BasicOCSPResponse.
 *
 * @typedef {object} OcspSingleResponse
 * @property {any} certId
 * @property {{ type: 'good' | 'revoked' | 'unknown', value: any }} certStatus
 * @property {Date} thisUpdate
 * @property {Date} nextUpdate
 */

/**
 * @typedef {object} VerifyOptions
 * @property {import('./request.js').OcspRequest} request From {@link import('./request.js').generate}.
 * @property {Buffer} response The responder's DER-encoded OCSPResponse.
 * @property {import('./request.js').CertInput} [issuer] Needed when `request.issuer` is unset.
 * @property {number} [nudge] Allowed clock skew in ms for thisUpdate/nextUpdate. Default 60000.
 */

// TODO(indutny): verify issuer, etc...
function findResponder (issuer, certs, raws) {
  let issuerKey = issuer.tbsCertificate.subjectPublicKeyInfo
  issuerKey = toPEM(
    rfc5280.SubjectPublicKeyInfo.encode(issuerKey, 'der'), 'PUBLIC KEY')

  if (certs.length) {
    const cert = certs[0]
    const signAlg = sign[cert.signatureAlgorithm.algorithm.join('.')]
    if (!signAlg) {
      throw new Error(`Unknown signature algorithm ${cert.signatureAlgorithm.algorithm}`)
    }

    const verify = crypto.createVerify(signAlg)

    verify.update(raws[0])
    if (!verify.verify(issuerKey, cert.signature.data)) {
      throw new Error('Invalid signature')
    }

    let certKey = cert.tbsCertificate.subjectPublicKeyInfo
    certKey = toPEM(rfc5280.SubjectPublicKeyInfo.encode(certKey, 'der'), 'PUBLIC KEY')

    return certKey
  }

  return issuerKey
}

/**
 * Check that an OCSP response is signed by the issuer (or a responder it
 * delegated to), answers this request, is current, and says `good`.
 *
 * @param {VerifyOptions} options
 * @returns {Promise<OcspSingleResponse>} Rejects on any failure. Once the
 *   signature checks out, the error's `response` property holds the
 *   SingleResponse, e.g. the revocation details of a revoked certificate.
 */
export async function verify (options) {
  const req = options.request

  const issuer = req.issuer || rfc5280.Certificate.decode(toDER(options.issuer, 'CERTIFICATE'), 'der')
  let res = parseResponse(options.response)

  const rawTBS = options.response.slice(res.start, res.end)
  const certs = res.certs
  const raws = res.certsTbs.map((tbs) => { return options.response.slice(tbs.start, tbs.end) })
  res = res.value

  const signAlg = sign[res.signatureAlgorithm.algorithm.join('.')]
  if (!signAlg) throw new Error(`Unknown signature algorithm ${res.signatureAlgorithm.algorithm}`)

  const responderKey = findResponder(issuer, certs, raws)

  const verify = crypto.createVerify(signAlg)
  const tbs = res.tbsResponseData
  const signature = res.signature.data

  verify.update(rawTBS)
  if (!verify.verify(responderKey, signature)) throw new Error('Invalid signature')

  if (tbs.responses.length < 1) throw new Error('Expected at least one response')

  res = tbs.responses[0]

  // XXX(indutny): verify parameters
  if (res.certId.hashAlgorithm.algorithm.join('.') !== req.certID.hashAlgorithm.algorithm.join('.')) {
    throw failed('Hash algorithm mismatch', res)
  }

  if (res.certId.issuerNameHash.toString('hex') !== req.certID.issuerNameHash.toString('hex')) {
    throw failed('Issuer name hash mismatch', res)
  }

  if (res.certId.issuerKeyHash.toString('hex') !== req.certID.issuerKeyHash.toString('hex')) {
    throw failed('Issuer key hash mismatch', res)
  }

  if (res.certId.serialNumber.cmp(req.certID.serialNumber) !== 0) {
    throw failed('Serial number mismatch', res)
  }

  if (res.certStatus.type !== 'good') {
    throw failed(`OCSP Status: ${res.certStatus.type}`, res)
  }

  const now = Date.now()
  const nudge = options.nudge ?? 60000
  if (res.thisUpdate - nudge > now || res.nextUpdate + nudge < now) {
    throw failed('OCSP Response expired', res)
  }

  return res
}

/**
 * @param {string} message
 * @param {OcspSingleResponse} response
 */
function failed (message, response) {
  return Object.assign(new Error(message), { response })
}
