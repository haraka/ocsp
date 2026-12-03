import type {
  AgentOptions,
  CachedEntry,
  CacheOptions,
  CacheRequestData,
  CertInput,
  CheckOptions,
  OcspRequest,
  OcspSingleResponse,
  ParsedCertificate,
  RevocationInfo,
  RevocationReason,
  ServerOptions,
  VerifyOptions
} from '@haraka/ocsp'
import { Agent, Cache, check, getOCSPURI, request, Server, utils, verify } from '@haraka/ocsp'

const agentOptions: AgentOptions = { CACacheSize: 10 }
const agent: Agent = new Agent(agentOptions)
const cache: Cache = new Cache({ filter: (url, cb) => cb(null) } satisfies CacheOptions)
cache.filter('http://ocsp.example', (err) => {})
cache.probe('id', (err, cached: CachedEntry | false) => {})
cache.store('id', Buffer.alloc(0), 1000, (err) => {})
const req: OcspRequest = request.generate('pem', 'pem')
check({ cert: req.cert, issuer: req.issuer } satisfies CheckOptions, (err, res?: OcspSingleResponse) => {})
verify({ request: req, response: Buffer.alloc(0) } satisfies VerifyOptions, () => {})
getOCSPURI('pem', (err, uri) => {})
const server: Server = Server.create({ cert: 'pem', key: 'pem' } satisfies ServerOptions)
server.addCert(1, 'good')
server.addCert(2, 'revoked', { revocationTime: new Date(), revocationReason: 'keyCompromise' } satisfies RevocationInfo)
// @ts-expect-error a revoked serial needs its revocation time
server.addCert(3, 'revoked')
// @ts-expect-error a revoked serial needs its revocation time
server.addCert(4, 'revoked', { revocationReason: 'keyCompromise' })
const der: Buffer = utils.toDER('pem', 'CERTIFICATE')

export type Unused = [CachedEntry, CacheRequestData, CertInput, ParsedCertificate, RevocationReason, typeof agent, typeof cache, typeof der]
