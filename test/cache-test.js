import { describe, it, before, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import https from 'node:https'

import * as ocsp from '../lib/ocsp.js'
import * as fixtures from './fixtures/index.js'

describe('OCSP Cache', function () {
  const issuer = fixtures.certs.issuer
  const good = fixtures.certs.good

  let server
  let httpServer
  let agent
  let cache

  before((t, done) => {
    server = ocsp.Server.create({
      cert: issuer.cert,
      key: issuer.key
    })

    server.addCert(43, 'good')
    server.addCert(44, 'revoked', {
      revocationTime: new Date(),
      revocationReason: 'CACompromise'
    })

    server.listen(8000, function () {
      done()
    })

    agent = new ocsp.Agent()
    cache = new ocsp.Cache()
  })

  after(async () => {
    // keep-alive connections (the default since node 19) would hold close() open
    agent.destroy()
    cache.clear()
    for (const s of [server, httpServer]) {
      s.closeAllConnections()
      await new Promise((resolve) => s.close(resolve))
    }
  })

  it('should cache ocsp response', (t, done) => {
    httpServer = https.createServer({
      cert: good.cert + '\n' + good.issuer,
      key: good.key
    }, function (req, res) {
      res.end('hello world')
    })

    let id
    httpServer.on('OCSPRequest', function (cert, issuer, cb) {
      const req = ocsp.request.generate(cert, issuer || fixtures.certs.issuer.cert)
      id = req.id
      Promise.try(() => cache.request(req.id, { url: ocsp.getOCSPURI(cert), ocsp: req.data }))
        .then((response) => cb(null, response), cb)
    })

    httpServer.listen(8001, () => {
      const req = https.get({
        agent,
        ca: issuer.cert,
        servername: 'local.host',
        port: 8001
      }, async (res) => {
        res.resume()
        try {
          assert.ok(await cache.probe(id))
          done()
        } catch (err) {
          done(err)
        }
      })

      req.on('error', done)
      req.end()
    })
  })
})

describe('OCSP Cache expiry timers', () => {
  it("don't keep the process alive", { timeout: 10000 }, (t, done) => {
    const script = `
      import { Cache } from ${JSON.stringify(new URL('../lib/ocsp.js', import.meta.url).href)}
      new Cache().store('id', Buffer.alloc(0), 60000, () => {})
    `
    execFile(process.execPath, ['--input-type=module', '-e', script], { timeout: 5000 }, (err) => {
      assert.ifError(err)
      done()
    })
  })
})

describe('OCSP Cache with a store override', () => {
  const { issuer, good } = fixtures.certs
  let responder, data, id

  before(async () => {
    responder = ocsp.Server.create({ cert: issuer.cert, key: issuer.key })
    responder.addCert(43, 'good')
    await new Promise((resolve) => responder.listen(0, '127.0.0.1', resolve))
    const req = ocsp.request.generate(good.cert, issuer.cert)
    id = req.id
    data = { url: `http://127.0.0.1:${responder.address().port}/`, ocsp: req.data }
  })

  after(async () => {
    responder.closeAllConnections()
    await new Promise((resolve) => responder.close(resolve))
  })

  it('returns the response while the store is pending', async () => {
    const stored = Promise.withResolvers()
    const cache = new ocsp.Cache({ store: (...args) => { stored.resolve(args); return new Promise(() => {}) } })

    const response = await cache.request(id, data)
    const [storedId, storedResponse] = await stored.promise
    assert.equal(storedId, id)
    assert.deepEqual(storedResponse, response)
  })

  it('returns the response when the store rejects', async (t) => {
    const unhandled = []
    const onUnhandled = (reason) => unhandled.push(reason)
    process.on('unhandledRejection', onUnhandled)
    t.after(() => process.off('unhandledRejection', onUnhandled))

    const cache = new ocsp.Cache({ store: async () => { throw new Error('store failed') } })
    assert.ok(Buffer.isBuffer(await cache.request(id, data)))

    await new Promise((resolve) => setImmediate(resolve))
    assert.deepEqual(unhandled, [])
  })
})
