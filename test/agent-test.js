import { describe, it, beforeEach } from 'node:test'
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
    'vast.bp3861034.btrll.com',
    'self-signed.badssl.com',
    'untrusted-root.badssl.com'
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
