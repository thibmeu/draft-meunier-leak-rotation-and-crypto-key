// One fixed RFC 9421 profile with a disposable key and an approved directory.
// The verifier already knows the expected components and signature parameters.
import assert from 'node:assert/strict'
import { createHash, generateKeyPairSync, randomBytes, sign, verify } from 'node:crypto'

const { privateKey, publicKey } = generateKeyPairSync('ed25519')
const { crv, kty, x } = publicKey.export({ format: 'jwk' })
const keyid = createHash('sha256')
  .update(JSON.stringify({ crv, kty, x }))
  .digest('base64url')

const enrollment = {
  method: 'POST',
  target: 'https://origin.example/enroll',
  authorization: 'Bearer abcd1234',
  directory: 'https://client.example/keys.json',
}
const nonce = randomBytes(24).toString('base64url')
const created = Math.floor(Date.now() / 1000)
const expires = created + 60
const member = '"signature-agent";key="sig"'
const components = `("@method" "@target-uri" "authorization" ${member})`
const challenge = `nonce="${nonce}";tag="web-bot-auth"`
const params = `${components};created=${created};expires=${expires};${challenge};keyid="${keyid}"`
console.log(`Accept-Signature: sig=${components};created;expires;${challenge}`)

// This base contains the API key. Never log it.
function signatureBase(request: typeof enrollment) {
  return Buffer.from([
    `"@method": ${request.method}`,
    `"@target-uri": ${request.target}`,
    `"authorization": ${request.authorization}`,
    `${member}: "${request.directory}"`,
    `"@signature-params": ${params}`,
  ].join('\n'))
}

const signature = sign(null, signatureBase(enrollment), privateKey)
console.log(`Signature-Agent: sig="${enrollment.directory}"`)
console.log(`Signature-Input: sig=${params}`)
console.log(`Signature: sig=:${signature.toString('base64')}:`)

const pending = new Set([nonce])
function accept(request: typeof enrollment) {
  const now = Math.floor(Date.now() / 1000)
  if (now < created || now >= expires) return false
  if (!verify(null, signatureBase(request), publicKey, signature)) return false
  // A deployed origin consumes the nonce and the API key in one transaction.
  return pending.delete(nonce)
}

assert(!accept({ ...enrollment, authorization: 'Bearer otherkey' }))
assert(!accept({ ...enrollment, target: 'https://origin.example/rotate' }))
assert(!accept({ ...enrollment, directory: 'https://other.example/keys.json' }))
assert(accept(enrollment))
assert(!accept(enrollment))
console.log('Verified enrollment and rejected changes and replay')
