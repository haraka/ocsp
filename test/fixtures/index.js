import fs from 'node:fs'
import https from 'node:https'
import path from 'node:path'

import { checkAndGenerate } from './gen-certs.js'

checkAndGenerate()

const __dirname = import.meta.dirname

/** @type {string} */
export let google
/** @type {string} */
export let googleIssuer

const googleOptions = {
  hostname: 'google.com',
  port: 443,
  path: '/',
  method: 'GET',
  headers: {
    'User-Agent': 'Node.js/https'
  }
}

export const googleReady = new Promise((resolve, reject) => {
  const req = https.request(googleOptions, res => {
    res.on('data', () => {})
  }).on('error', reject)

  req.on('socket', socket => {
    socket.on('secureConnect', () => {
      const googleCerts = socket.getPeerCertificate(true)
      google = '-----BEGIN CERTIFICATE-----\n' + googleCerts.raw.toString('base64') + '\n-----END CERTIFICATE-----'
      googleIssuer = '-----BEGIN CERTIFICATE-----\n' + googleCerts.issuerCertificate.raw.toString('base64') + '\n-----END CERTIFICATE-----'
      resolve()
    })
  })

  req.end()
})

export const noExts = fs.readFileSync(path.join(__dirname, 'no-exts-cert.pem'))

export const certs = {}

for (const name of ['issuer', 'good', 'revoked']) {
  certs[name] = {
    cert: fs.readFileSync(path.join(__dirname, name + '-cert.pem')),
    key: fs.readFileSync(path.join(__dirname, name + '-key.pem'))
  }
}

export const serverCerts = {}

for (const name of ['issuer', 'good', 'revoked']) {
  serverCerts[name] = {
    cert: fs.readFileSync(path.join(__dirname, 'server', name + '-cert.pem')),
    key: fs.readFileSync(path.join(__dirname, 'server', name + '-key.pem'))
  }
}
