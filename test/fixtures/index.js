import fs from 'node:fs'
import path from 'node:path'

import { checkAndGenerate } from './gen-certs.js'

checkAndGenerate()

const __dirname = import.meta.dirname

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
