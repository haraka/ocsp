import { describe, it, before, after } from 'node:test'
import assert from 'node:assert/strict'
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
