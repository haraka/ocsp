import { describe, it, before, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import https from 'node:https'

import * as ocsp from '../lib/ocsp.js'
import * as fixtures from './fixtures/index.js'

describe('OCSP Cache', function () {
  const issuer = fixtures.certs.issuer
  const good = fixtures.certs.good
  // const revoked = fixtures.certs.revoked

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

  after((t, done) => {
    // since node 19, http.globalAgent uses keep-alive connections by default
    agent.destroy()
    server.close(() => {
      httpServer.close(done)
    })
  }, { timeout: 5100 })

  it('should cache ocsp response', (t, done) => {
    httpServer = https.createServer({
      cert: good.cert + '\n' + good.issuer,
      key: good.key
    }, function (req, res) {
      res.end('hello world')
    })

    httpServer.on('OCSPRequest', function (cert, issuer, cb) {
      ocsp.getOCSPURI(cert, function (err, uri) {
        if (err) return cb(err)

        const req = ocsp.request.generate(cert, issuer || fixtures.certs.issuer.cert)
        const options = {
          url: uri,
          ocsp: req.data
        }

        cache.request(req.id, options, cb)
      })
    })

    httpServer.listen(8001, () => {
      const req = https.get({
        ca: issuer.cert,
        rejectUnauthorized: false,
        servername: 'local.host',
        port: 8001
      }, () => {
        done()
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
