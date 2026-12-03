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
const cache: Cache = new Cache({ filter: async (url: string) => {} } satisfies CacheOptions)
await cache.filter('http://ocsp.example')
const cached: CachedEntry | false = await cache.probe('id')
await cache.store('id', Buffer.alloc(0), 1000)
const fetched: Buffer = await cache.request('id', { url: 'http://ocsp.example', ocsp: Buffer.alloc(0) } satisfies CacheRequestData)
const maxTime: number = cache.getMaxStoreTime(fetched)
// @ts-expect-error filter, probe and store return promises, not callbacks
cache.probe('id', () => {})
const req: OcspRequest = request.generate('pem', 'pem')
const checked: OcspSingleResponse = await check({ cert: req.cert, issuer: req.issuer } satisfies CheckOptions)
const verified: OcspSingleResponse = await verify({ request: req, response: Buffer.alloc(0) } satisfies VerifyOptions)
const uri: string = getOCSPURI('pem')
const server: Server = Server.create({ cert: 'pem', key: 'pem' } satisfies ServerOptions)
server.addCert(1, 'good')
server.addCert(2, 'revoked', { revocationTime: new Date(), revocationReason: 'keyCompromise' } satisfies RevocationInfo)
// @ts-expect-error a revoked serial needs its revocation time
server.addCert(3, 'revoked')
// @ts-expect-error a revoked serial needs its revocation time
server.addCert(4, 'revoked', { revocationReason: 'keyCompromise' })
const der: Buffer = utils.toDER('pem', 'CERTIFICATE')

export type Unused = [CertInput, ParsedCertificate, RevocationReason, typeof agent, typeof cached, typeof maxTime, typeof checked, typeof verified, typeof uri, typeof der]
