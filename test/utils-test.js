import { describe, it } from 'node:test'
import assert from 'node:assert/strict'

import rfc2560 from 'asn1.js-rfc2560'

import * as ocsp from '../lib/ocsp.js'
import * as fixtures from './fixtures/index.js'

describe('utils.parseResponse', () => {
  it('accepts an embedded certificate with no extensions', async () => {
    const { issuer, good } = fixtures.certs
    const server = ocsp.Server.create({ cert: fixtures.noExts, caCert: issuer.cert, key: issuer.key })
    const req = ocsp.request.generate(good.cert, issuer.cert)
    const raw = await server.getResponses(rfc2560.OCSPRequest.decode(req.data, 'der'))

    const res = ocsp.utils.parseResponse(raw)
    assert.equal(res.value.certs.length, 1)
    assert.deepEqual(res.certs, [])
  })
})
