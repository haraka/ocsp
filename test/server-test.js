import { describe, it, before, after } from 'node:test'
import assert from 'node:assert/strict'

import * as ocsp from '../lib/ocsp.js'
import * as fixtures from './fixtures/index.js'

const OCSP_PORT = 8002

describe('OCSP Server', function () {
  let server

  const issuer = fixtures.serverCerts.issuer
  const good = fixtures.serverCerts.good
  const revoked = fixtures.serverCerts.revoked

  after((t, done) => {
    server.close(done)
  })

  it('should provide ocsp response to the client', async () => {
    server = ocsp.Server.create({
      cert: issuer.cert,
      key: issuer.key
    })

    server.addCert(43, 'good')
    server.addCert(44, 'revoked', {
      revocationTime: new Date(),
      revocationReason: 'cACompromise'
    })

    await new Promise((resolve) => server.listen(OCSP_PORT, resolve))

    const res = await ocsp.check({ cert: good.cert, issuer: issuer.cert })
    assert.strictEqual(res.certStatus.type, 'good')

    await assert.rejects(ocsp.check({ cert: revoked.cert, issuer: issuer.cert }), (err) => {
      assert.equal(err.message, 'OCSP Status: revoked')
      assert.strictEqual(err.response.certStatus.type, 'revoked')
      return true
    })
  })
})

describe('OCSP Server bad requests', () => {
  let server, url

  before((t, done) => {
    const { issuer } = fixtures.serverCerts
    server = ocsp.Server.create({ cert: issuer.cert, key: issuer.key })
    server.listen(0, '127.0.0.1', () => {
      url = `http://127.0.0.1:${server.address().port}/`
      done()
    })
  })
  after((t, done) => server.close(done))

  for (const [name, init] of [
    ['a GET', { method: 'GET' }],
    ['a POST without the OCSP content type', { method: 'POST', body: 'x', headers: { 'content-type': 'text/plain' } }]
  ]) {
    it(`answers ${name} with a complete 400`, async () => {
      const res = await fetch(url, { ...init, signal: AbortSignal.timeout(2000) })
      assert.equal(res.status, 400)
      assert.equal(await res.text(), '')
    })
  }
})
