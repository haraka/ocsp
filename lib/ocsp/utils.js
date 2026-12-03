import http from 'node:http'

import asn1 from 'asn1.js'
import rfc2560 from 'asn1.js-rfc2560'

/**
 * @typedef {object} ParsedResponse
 * @property {number} start Offset of the signed tbsResponseData in the raw response.
 * @property {number} end
 * @property {any} value The ASN.1 BasicOCSPResponse.
 * @property {any[]} certs Embedded certificates with the OCSPSigning extended key usage.
 * @property {{ start: number, end: number }[]} certsTbs Offsets of the tbsCertificate of each of `certs`, in the same order.
 */

export const caIssuers = [1, 3, 6, 1, 5, 5, 7, 48, 2]
const OCSPSigning = [1, 3, 6, 1, 5, 5, 7, 3, 9]
export { caIssuers as 'id-ad-caIssuers', OCSPSigning as 'id-kp-OCSPSigning' }

/**
 * Send an OCSP request to a responder over HTTP.
 *
 * @param {string} uri The responder URL.
 * @param {Buffer} req DER-encoded OCSPRequest.
 * @param {(err: Error | null, response?: Buffer) => void} cb Receives the raw DER response.
 * @param {boolean} [requestByGet] Send with GET (RFC 6960 Appendix A.1) instead of POST.
 * @returns {void}
 */
export function getResponse (uri, req, cb, requestByGet) {
  const { promise, resolve, reject } = Promise.withResolvers()
  promise.then(response => cb(null, response)).catch(err => cb(err))

  let options
  if (requestByGet) {
    options = { method: 'GET' }
    uri = `${uri}/${encodeURIComponent(req.toString('base64'))}`
  } else {
    options = {
      method: 'POST',
      headers: {
        'Content-Type': 'application/ocsp-request',
        'Content-Length': req.length
      }
    }
  }

  const onResponse = (response) => {
    if (response.statusCode < 200 || response.statusCode >= 400) {
      return reject(new Error(`Failed to obtain OCSP response: ${response.statusCode}`))
    }

    const chunks = []
    response.on('readable', () => {
      const chunk = response.read()
      if (!chunk) return
      chunks.push(chunk)
    })

    response.on('end', () => resolve(Buffer.concat(chunks)))
  }

  if (requestByGet) {
    http.request(uri, options, onResponse)
      .on('error', reject)
      .end()
  } else {
    http.request(uri, options, onResponse)
      .on('error', reject)
      .end(req)
  }
}

/**
 * Decode a successful OCSPResponse.
 *
 * @param {Buffer} raw DER-encoded OCSPResponse.
 * @returns {ParsedResponse}
 * @throws {Error} When the status isn't `successful` or the type isn't basic.
 */
export function parseResponse (raw) {
  const body = { start: 0, end: raw.length }
  const response = rfc2560.OCSPResponse.decode(raw, 'der', {
    track (key, start, end, type) {
      if (type !== 'content' || key !== 'responseBytes/response') return
      body.start = start
      body.end = end
    }
  })

  const status = response.responseStatus
  if (status !== 'successful') {
    throw new Error(`Bad OCSP response status: ${status}`)
  }

  // Unknown response type
  const responseType = response.responseBytes.responseType
  if (responseType !== 'id-pkix-ocsp-basic') {
    throw new Error(`Unknown OCSP response type: ${responseType}`)
  }

  const bytes = response.responseBytes.response

  const tbs = { start: body.start, end: body.end }
  const certsTbs = []
  const basic = rfc2560.BasicOCSPResponse.decode(bytes, 'der', {
    track (key, start, end, type) {
      if (type !== 'tagged') return

      if (key === 'tbsResponseData') {
        tbs.start = body.start + start
        tbs.end = body.start + end
      } else if (key === 'certs/tbsCertificate') {
        certsTbs.push({ start: body.start + start, end: body.start + end })
      }
    }
  })

  const signingOID = OCSPSigning.join('.')
  const certs = []
  const signerTbs = []
  for (const [i, cert] of (basic.certs ?? []).entries()) {
    const isSigner = (cert.tbsCertificate.extensions ?? []).some(ext => {
      if (ext.extnID !== 'extendedKeyUsage') return false
      return ext.extnValue.some(value => value.join('.') === signingOID)
    })
    if (!isSigner) continue
    certs.push(cert)
    // verify() checks the issuer's signature over these bytes, so they must be this cert's own
    signerTbs.push(certsTbs[i])
  }

  return {
    start: tbs.start,
    end: tbs.end,
    value: basic,
    certs,
    certsTbs: signerTbs
  }
}

/**
 * Digest names by OID.
 *
 * @type {Record<string, string>}
 */
export const digest = {
  '1.3.14.3.2.26': 'sha1',
  '2.16.840.1.101.3.4.2.1': 'sha256'
}

/**
 * Digest OIDs by name.
 *
 * @type {Record<string, string>}
 */
export const digestRev = {
  sha1: '1.3.14.3.2.26',
  sha256: '2.16.840.1.101.3.4.2.1'
}

/**
 * Signature algorithm names by OID.
 *
 * @type {Record<string, string>}
 */
export const sign = {
  '1.2.840.113549.1.1.5': 'sha1WithRSAEncryption',
  '1.2.840.113549.1.1.4': 'md5WithRSAEncryption',
  '1.2.840.113549.1.1.2': 'md2WithRSAEncryption', // SignatureALG HashMD2 PubKeyALG_RSA
  '1.2.840.113549.1.1.11': 'sha256WithRSAEncryption',
  '1.2.840.113549.1.1.12': 'sha384WithRSAEncryption',
  '1.2.840.113549.1.1.13': 'sha512WithRSAEncryption',
  '1.2.840.113549.1.1.14': 'sha224WithRSAEncryption',
  '1.2.840.10040.4.3': 'dsaWithSHA1', // 'SignatureALG HashSHA1 PubKeyALG_DSA'
  '1.2.840.10045.4.1': 'ecdsa-with-SHA1', // 'SignatureALG HashSHA1 PubKeyALG_EC'
  '1.2.840.10045.4.3.1': 'SHA224', // 'SignatureALG HashSHA224 PubKeyALG_EC'
  '1.2.840.10045.4.3.2': 'SHA256', // 'SignatureALG HashSHA256 PubKeyALG_EC'
  '1.2.840.10045.4.3.3': 'SHA384', // 'SignatureALG HashSHA384 PubKeyALG_EC'
  '1.2.840.10045.4.3.4': 'SHA512', // 'SignatureALG HashSHA512 PubKeyALG_EC'
  '2.16.840.1.101.3.4.2.1': 'SHA256', // 'SignatureALG HashSHA256 PubKeyALG_RSAPSS'
  '2.16.840.1.101.3.4.2.2': 'SHA384', // 'SignatureALG HashSHA384 PubKeyALG_RSAPSS'
  '2.16.840.1.101.3.4.2.3': 'SHA512', // 'SignatureALG HashSHA512 PubKeyALG_RSAPSS'
  '2.16.840.1.101.3.4.2.4': 'SHA224', // 'SignatureALG HashSHA224 PubKeyALG_RSAPSS'
  '2.16.840.1.101.3.4.3.1': 'SHA224', // 'SignatureALG HashSHA224 PubKeyALG_DSA'
  '2.16.840.1.101.3.4.3.2': 'SHA256' // 'SignatureALG HashSHA256 PubKeyALG_DSA'
}

/**
 * Signature algorithm OIDs by name.
 *
 * @type {Record<string, number[]>}
 */
export const signRev = {
  sha1WithRSAEncryption: [1, 2, 840, 113549, 1, 1, 5],
  sha256WithRSAEncryption: [1, 2, 840, 113549, 1, 1, 11],
  sha384WithRSAEncryption: [1, 2, 840, 113549, 1, 1, 12],
  sha512WithRSAEncryption: [1, 2, 840, 113549, 1, 1, 13]
}

/**
 * @param {Buffer} buf DER bytes.
 * @param {string} label PEM label, such as `CERTIFICATE`.
 * @returns {string}
 */
export function toPEM (buf, label) {
  const p = buf.toString('base64')
  const out = [`-----BEGIN ${label}-----`]
  for (let i = 0; i < p.length; i += 64) out.push(p.slice(i, i + 64))
  out.push(`-----END ${label}-----`)
  return out.join('\n')
}

/**
 * Extract the DER bytes of the PEM block labeled `what`. Input without that
 * block is returned as a Buffer unchanged.
 *
 * @param {string | Buffer} raw
 * @param {string} what PEM label, such as `CERTIFICATE`.
 * @returns {Buffer}
 */
export function toDER (raw, what) {
  let der = raw.toString().match(new RegExp(`-----BEGIN ${what}-----([^-]*)-----END ${what}-----`))

  if (der) {
    der = Buffer.from(der[1].replace(/[\r\n]/g, ''), 'base64')
  } else if (typeof raw === 'string') {
    der = Buffer.from(raw)
  } else {
    der = raw
  }

  return der
}

/**
 * Find a URI in a certificate's Authority Information Access extension.
 * When there is none, the error's `code` is `ERR_AIA_NOT_FOUND`.
 *
 * @param {import('./request.js').ParsedCertificate} cert
 * @param {string} key The access method OID, dotted.
 * @param {(err: Error | null, uri?: string | null) => void} done
 * @returns {void}
 */
export function getAuthorityInfo (cert, key, done) {
  const exts = cert.tbsCertificate.extensions ?? []

  const infoAccess = exts.filter(ext => ext.extnID === 'authorityInformationAccess')

  if (infoAccess.length === 0) return done(aiaNotFound('AuthorityInfoAccess not found in extensions'))

  let res = null
  const found = infoAccess.some(info => {
    const ext = info.extnValue

    return ext.some(ad => {
      if (ad.accessMethod.join('.') !== key) return false

      const loc = ad.accessLocation
      if (loc.type !== 'uniformResourceIdentifier') return false

      res = `${loc.value}`

      return true
    })
  })

  if (!found) return done(aiaNotFound(`${key} not found in AuthorityInfoAccess`))

  return done(null, res)
}

/** @param {string} message */
function aiaNotFound (message) {
  return Object.assign(new Error(message), { code: 'ERR_AIA_NOT_FOUND' })
}

/** ASN.1 model of a PKCS#1 RSAPrivateKey. */
export const RSAPrivateKey = asn1.define('RSAPrivateKey', function () {
  this.seq().obj(
    this.key('version').int(),
    this.key('modulus').int(),
    this.key('publicExponent').int(),
    this.key('privateExponent').int(),
    this.key('prime1').int(),
    this.key('prime2').int(),
    this.key('exponent1').int(),
    this.key('exponent2').int(),
    this.key('coefficient').int()
  )
})
