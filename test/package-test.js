import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { createRequire } from 'node:module'

const require = createRequire(import.meta.url)

const names = ['Agent', 'Cache', 'Server', 'check', 'getOCSPURI', 'request', 'utils', 'verify']

describe('package entry', () => {
  it('import() exposes the public API', async () => {
    const ocsp = await import('@haraka/ocsp')
    assert.deepEqual(Object.keys(ocsp).sort(), names)
    assert.equal(typeof ocsp.request.generate, 'function')
  })

  it('require() returns the same API as import()', async () => {
    const ocsp = require('@haraka/ocsp')
    assert.deepEqual(Object.keys(ocsp).sort(), names)
    assert.equal(ocsp.Agent, (await import('@haraka/ocsp')).Agent)
  })

  it('rejects deep imports', async () => {
    await assert.rejects(import('@haraka/ocsp/lib/ocsp/cache.js'), { code: 'ERR_PACKAGE_PATH_NOT_EXPORTED' })
    assert.throws(() => require('@haraka/ocsp/lib/ocsp/cache.js'), { code: 'ERR_PACKAGE_PATH_NOT_EXPORTED' })
  })
})
