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
const req: OcspRequest = request.generate('pem', 'pem')
check({ cert: req.cert, issuer: req.issuer } satisfies CheckOptions, (err, res?: OcspSingleResponse) => {})
verify({ request: req, response: Buffer.alloc(0) } satisfies VerifyOptions, () => {})
getOCSPURI('pem', (err, uri) => {})
const server: Server = Server.create({ cert: 'pem', key: 'pem' } satisfies ServerOptions)
server.addCert(1, 'revoked', { revocationReason: 'keyCompromise' } satisfies RevocationInfo)
const der: Buffer = utils.toDER('pem', 'CERTIFICATE')

export type Unused = [CachedEntry, CacheRequestData, CertInput, ParsedCertificate, RevocationReason, typeof agent, typeof cache, typeof der]
