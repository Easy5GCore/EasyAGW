import { test } from 'node:test'
import assert from 'node:assert/strict'
import { formatCode, normFingerprint, pairFormErrors } from './hapage.ts'

const addr = (n: number) => ({ management: `10.0.0.${n}`, transit: `10.0.1.${n}`, loopback: `10.0.2.${n}`, link: `10.0.3.${n}` })

test('code and fingerprint forms', () => {
  assert.equal(formatCode('abcd efgh-ijkl mnop qrst'), 'ABCD-EFGH-IJKL-MNOP-QRST')
  assert.equal(normFingerprint('sha256:' + 'ab'.repeat(32)).length, 95)
  assert.equal(normFingerprint('abcd'), '')
})

test('pair form refuses a reused address', () => {
  const f = { peer_address: '10.0.0.2', fingerprint: 'ab'.repeat(32), code: 'A'.repeat(20), upstream_rid: '10.0.1.254', own: addr(1), peer: addr(2) }
  assert.deepEqual(pairFormErrors(f, 'pair'), {})
  assert.ok(pairFormErrors({ ...f, peer: addr(1) }, 'pair')['peer.management'])
})
