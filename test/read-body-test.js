import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import { Readable } from 'node:stream'

import { readBody } from '../lib/ocsp/read-body.js'

describe('readBody', () => {
  it('concatenates every chunk', async () => {
    const body = await readBody(Readable.from([Buffer.from('one '), Buffer.from('two '), Buffer.from('three')]))
    assert.equal(body.toString(), 'one two three')
  })

  it('rejects when the stream errors', async () => {
    const stream = new Readable({ read () {} })
    stream.push(Buffer.from('partial'))
    queueMicrotask(() => stream.destroy(new Error('boom')))
    await assert.rejects(readBody(stream), /boom/)
  })

  describe('over HTTP', () => {
    const server = http.createServer((req, res) => {
      res.writeHead(200, { 'Content-Length': 100 })
      res.write('only part of the body', () => res.destroy())
    })
    after(() => server.close())

    it('rejects when the connection drops mid-body', async () => {
      await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
      const res = await new Promise((resolve, reject) => {
        http.get(`http://127.0.0.1:${server.address().port}/`, resolve).on('error', reject)
      })
      await assert.rejects(readBody(res), { code: 'ECONNRESET' })
    })
  })
})
