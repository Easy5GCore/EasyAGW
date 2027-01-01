// Run: npm --prefix mgmt/web test. The pure ownership helpers that the shell's
// banner and read-only gate share.
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { isReadOnlyPage, showsBanner, locked, managedBy, managerUrl } from './owner.ts'

test('isReadOnlyPage: config and settings (and their sub-paths) are read-only; tools are not', () => {
  assert.equal(isReadOnlyPage('/config'), true)
  assert.equal(isReadOnlyPage('/settings'), true)
  assert.equal(isReadOnlyPage('/certificates'), true)
  assert.equal(isReadOnlyPage('/files'), true)
  assert.equal(isReadOnlyPage('/files/etc/easyagw/config.yaml'), true)
  assert.equal(isReadOnlyPage('/ha'), false)
  assert.equal(isReadOnlyPage('/services'), false)
  assert.equal(isReadOnlyPage('/'), false)
  assert.equal(isReadOnlyPage('/sessions'), false)
})

test('showsBanner: read-only pages plus the tool pages, not the plain views', () => {
  assert.equal(showsBanner('/config'), true)
  assert.equal(showsBanner('/ha'), true)
  assert.equal(showsBanner('/services'), true)
  assert.equal(showsBanner('/backups'), true)
  assert.equal(showsBanner('/upgrade'), true)
  assert.equal(showsBanner('/'), false)
  assert.equal(showsBanner('/sessions'), false)
  assert.equal(showsBanner('/logs'), false)
})

test('locked: owned and not embedded; never when embedded; never when unowned', () => {
  assert.equal(locked(true, false), true)
  assert.equal(locked(true, true), false) // framed inside EasyManager: it provides control
  assert.equal(locked(false, false), false)
  assert.equal(locked(undefined, false), false)
})

test('managedBy words the badge only when owned with a manager name', () => {
  assert.equal(managedBy({ owned: true, manager_name: 'em-00101' }), 'Managed by EasyManager: em-00101')
  assert.equal(managedBy({ owned: false, manager_name: 'em-00101' }), '')
  assert.equal(managedBy({ owned: true }), '')
  assert.equal(managedBy(null), '')
})

test('managerUrl prefers manager_url, falls back to a node url, rejects non-http', () => {
  assert.equal(managerUrl({ manager_url: 'https://em.example/' }), 'https://em.example/')
  assert.equal(managerUrl({ nodes: [{ url: 'https://node.example' }] }), 'https://node.example')
  assert.equal(managerUrl({ manager_url: 'javascript:alert(1)' }), '')
  assert.equal(managerUrl(null), '')
})
