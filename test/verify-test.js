import { describe, it, before, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import crypto from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

import rfc2560 from 'asn1.js-rfc2560'
import rfc5280 from 'asn1.js-rfc5280'

import * as ocsp from '../lib/ocsp.js'
import * as fixtures from './fixtures/index.js'

const { issuer, good, revoked } = fixtures.certs
const decode = (pem) => rfc5280.Certificate.decode(ocsp.utils.toDER(pem, 'CERTIFICATE'), 'der')

const OCSPSigningEKU = { extnID: 'extendedKeyUsage', critical: false, extnValue: [ocsp.utils['id-kp-OCSPSigning']] }

/**
 * A BasicOCSPResponse reporting `status` for `req`, signed with `key` and embedding `certs`.
 */
function respond (req, status, key, certs) {
  const tbsResponseData = {
    version: 'v1',
    responderID: { type: 'byKey', value: Buffer.alloc(20) },
    producedAt: new Date(),
    responses: [{
      certId: req.certID,
      certStatus: { type: status, value: null },
      thisUpdate: new Date(),
      nextUpdate: new Date(Date.now() + 3600e3)
    }]
  }
  const signer = crypto.createSign('sha256WithRSAEncryption')
  signer.update(rfc2560.ResponseData.encode(tbsResponseData, 'der'))
  const basic = {
    tbsResponseData,
    signatureAlgorithm: { algorithm: ocsp.utils.signRev.sha256WithRSAEncryption },
    signature: { unused: 0, data: signer.sign(key) },
    certs
  }
  return rfc2560.OCSPResponse.encode({
    responseStatus: 'successful',
    responseBytes: { responseType: 'id-pkix-ocsp-basic', response: rfc2560.BasicOCSPResponse.encode(basic, 'der') }
  }, 'der')
}

/** @returns {Promise<any>} the verified response, or rejects with verify()'s error */
function verify (request, response) {
  return new Promise((resolve, reject) => {
    ocsp.verify({ request, response }, (err, res) => err ? reject(err) : resolve(res))
  })
}

describe('verify() with a delegated responder', () => {
  let tmp, signer

  before(() => {
    // an OCSP signing cert issued by the fixture CA
    tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ocsp-signer-'))
    const file = (name) => path.join(tmp, name)
    fs.writeFileSync(file('issuer-key.pem'), issuer.key)
    fs.writeFileSync(file('issuer-cert.pem'), issuer.cert)
    fs.writeFileSync(file('signer.ext'), 'extendedKeyUsage = OCSPSigning\n')
    execFileSync('openssl', ['req', '-newkey', 'rsa:2048', '-nodes', '-keyout', file('signer-key.pem'), '-out', file('signer.csr'), '-subj', '/CN=ocsp.signer'], { stdio: 'pipe' })
    execFileSync('openssl', ['x509', '-req', '-in', file('signer.csr'), '-CA', file('issuer-cert.pem'), '-CAkey', file('issuer-key.pem'), '-out', file('signer-cert.pem'), '-days', '1', '-set_serial', '45', '-extfile', file('signer.ext')], { stdio: 'pipe' })
    signer = { cert: fs.readFileSync(file('signer-cert.pem')), key: fs.readFileSync(file('signer-key.pem')) }
  })
  after(() => fs.rmSync(tmp, { recursive: true, force: true }))

  it('accepts a response from a signer the CA issued, listed after another cert', async () => {
    const req = ocsp.request.generate(good.cert, issuer.cert)
    const res = await verify(req, respond(req, 'good', signer.key, [decode(good.cert), decode(signer.cert)]))
    assert.equal(res.certStatus.type, 'good')
  })

  it("rejects a signer cert that carries another certificate's CA signature", async () => {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 })
    const forged = decode(good.cert)
    forged.tbsCertificate.subjectPublicKeyInfo = rfc5280.SubjectPublicKeyInfo.decode(publicKey.export({ type: 'spki', format: 'der' }), 'der')
    forged.tbsCertificate.extensions = [...forged.tbsCertificate.extensions, OCSPSigningEKU]

    const req = ocsp.request.generate(revoked.cert, issuer.cert)
    await assert.rejects(verify(req, respond(req, 'good', privateKey, [decode(good.cert), forged])), /Invalid signature/)
  })
})
