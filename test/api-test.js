import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import tls from 'node:tls'
import net from 'node:net'

import * as ocsp from '../lib/ocsp.js'
import * as fixtures from './fixtures/index.js'

describe('OCSP Stapling Provider', function () {
  describe('.verify()', function () {
    it("should verify reddit.com's stapling", (t, done) => {
      try {
        const socket = new net.Socket()
        socket.setEncoding('utf8')

        socket.once('connect', () => {
          const client = tls.connect({
            host: 'reddit.com',
            port: 443,
            requestOCSP: true
          })

          client.on('OCSPResponse', function (stapling) {
            if (stapling) {
              const cert = client.getPeerCertificate(true)
              const req = ocsp.request.generate(cert.raw, cert.issuerCertificate.raw)
              ocsp.verify({ request: req, response: stapling }).then((res) => {
                assert.strictEqual(res.certStatus.type, 'good')
                client.destroy()
                socket.end(done)
              }).catch(done)
            } else {
              done(new Error('empty stapling'))
            }
          })
        })

        socket.connect(443, 'reddit.com')
      } catch (e) {
        done(e)
      }
    })
  })

  describe('.getOCSPURI()', function () {
    it('throws ERR_AIA_NOT_FOUND for a cert without extensions', () => {
      assert.throws(() => ocsp.getOCSPURI(fixtures.noExts), { code: 'ERR_AIA_NOT_FOUND' })
    })

    it('returns the OCSP URL', () => {
      assert.equal(ocsp.getOCSPURI(fixtures.certs.good.cert), 'http://127.0.0.1:8000/ocsp')
    })
  })
})
