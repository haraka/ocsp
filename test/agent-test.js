import { describe, it, before, after, beforeEach } from 'node:test'
import assert from 'node:assert/strict'
import https from 'node:https'

import * as ocsp from '../lib/ocsp.js'
import * as fixtures from './fixtures/index.js'

describe('OCSP Agent', function () {
  let a
  beforeEach(function () {
    a = new ocsp.Agent()
  })

  const websites = [
    'www.google.com',
    'google.com',
    'helloworld.letsencrypt.org',
    'yahoo.com',
    'nytimes.com',
    'microsoft.com'
  ]

  for (const host of websites) {
    it('should connect and validate ' + host, (t, done) => {
      https.get({
        host,
        port: 443,
        agent: a
      }, function (res) {
        res.resume()
        done()
      })
    })
  }
})

describe('OCSP Agent failed', function () {
  let a
  beforeEach(function () {
    a = new ocsp.Agent()
  })

  const websites = [
    'p.vj-vid.com',
    'vast.bp3861034.btrll.com'
  ]

  for (const host of websites) {
    it('should connect and emit error ' + host, { timeout: 6000 }, (t, done) => {
      https.get({
        host,
        port: 443,
        agent: a
      }).on('error', () => {
        done()
      })
    })
  }

  const { issuer, good } = fixtures.certs
  const servers = {
    'self-signed': { cert: issuer.cert, key: issuer.key, code: 'DEPTH_ZERO_SELF_SIGNED_CERT' },
    'untrusted-root': { cert: Buffer.concat([good.cert, issuer.cert]), key: good.key, code: 'SELF_SIGNED_CERT_IN_CHAIN' }
  }

  for (const [name, { cert, key, code }] of Object.entries(servers)) {
    describe(name, () => {
      let server
      before((t, done) => {
        server = https.createServer({ cert, key }, (req, res) => res.end())
        server.listen(0, '127.0.0.1', done)
      })
      after((t, done) => server.close(done))

      it(`should connect and emit ${code}`, { timeout: 2000 }, (t, done) => {
        https.get({
          host: '127.0.0.1',
          port: server.address().port,
          agent: a
        }).on('error', (err) => {
          assert.equal(err.code, code)
          done()
        })
      })
    })
  }
})

describe('OCSP Agent without an OCSP URL', function () {
  const raw = ocsp.utils.toDER(fixtures.noExts, 'CERTIFICATE')

  for (const [name, peer] of [
    ['with its issuer', { raw, issuerCertificate: { raw } }],
    ['without its issuer', { raw }]
  ]) {
    it(`allows a certificate with no AuthorityInfoAccess extension, ${name}`, (t, done) => {
      const socket = { authorized: true, getPeerCertificate: () => peer }
      new ocsp.Agent().handleOCSPResponse(socket, null, (err) => {
        assert.equal(err, null)
        done()
      })
    })
  }
})
