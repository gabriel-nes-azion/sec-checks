import { test, beforeEach } from 'node:test'
import assert from 'node:assert/strict'

// Minimal localStorage for the browser modules.
const memory = new Map()
globalThis.localStorage = {
  getItem: (k) => (memory.has(k) ? memory.get(k) : null),
  setItem: (k, v) => memory.set(k, String(v)),
  removeItem: (k) => memory.delete(k),
  key: (i) => [...memory.keys()][i] ?? null,
  get length() {
    return memory.size
  },
}

const store = await import('../public/store.js')
const { hasNextPage } = await import('../public/switch.js')

const staff = { name: 'Ana', email: 'ana@example.com', clientId: 'acme1' }
const scan = (score) => ({ at: '2026-12-11T00:00:00Z', summary: { score, counts: {} }, findings: [], links: {} })

beforeEach(() => memory.clear())

test('accounts without client_id (brand, reseller, group) no longer share one history', () => {
  store.useAccount(staff, { id: 1, clientId: null })
  store.saveScan({ id: 'w1', name: 'brand workload' }, scan(10))
  store.useAccount(staff, { id: 279, clientId: null })
  assert.deepEqual(store.loadAll().targets, {}, 'group sees nothing from the brand')
  store.saveScan({ id: 'w2', name: 'group workload' }, scan(20))
  store.useAccount(staff, { id: 1, clientId: null })
  assert.deepEqual(Object.keys(store.loadAll().targets), ['w1'])
})

test('same user, different client accounts: separate histories', () => {
  store.useAccount(staff, { id: 1502, clientId: 'acme1' })
  store.saveScan({ id: 'w1', name: 'a' }, scan(10))
  store.useAccount(staff, { id: 1503, clientId: 'acme2' })
  assert.deepEqual(store.loadAll().targets, {})
})

test('results saved under the old client_id key move to the account key once', () => {
  memory.set('sec-checks.v1.acme1', JSON.stringify({ targets: { old: { id: 'old', scans: [] } } }))
  const key = store.useAccount(staff, { id: 1502, clientId: 'acme1' })
  assert.equal(key, 'sec-checks.v1.account.1502')
  assert.deepEqual(Object.keys(store.loadAll().targets), ['old'])
  assert.equal(memory.has('sec-checks.v1.acme1'), false)
})

test('migration never overwrites results already under the account key', () => {
  memory.set('sec-checks.v1.acme1', JSON.stringify({ targets: { old: {} } }))
  memory.set('sec-checks.v1.account.1502', JSON.stringify({ targets: { current: {} } }))
  store.useAccount(staff, { id: 1502, clientId: 'acme1' })
  assert.deepEqual(Object.keys(store.loadAll().targets), ['current'])
})

test('without an account it falls back to the old key', () => {
  assert.equal(store.useAccount(staff, null), 'sec-checks.v1.acme1')
  assert.equal(store.useAccount({ email: 'x@y.z' }, null), 'sec-checks.v1.x@y.z')
})

test('pagination follows the page size the server reports', () => {
  assert.equal(hasNextPage({ count: 45, page: 2, pageSize: 20, results: [] }), true)
  assert.equal(hasNextPage({ count: 40, page: 2, pageSize: 20, results: [] }), false)
  assert.equal(hasNextPage({ count: null, page: 1, pageSize: 50, results: new Array(50) }), true)
  assert.equal(hasNextPage({ count: null, page: 1, pageSize: 50, results: new Array(20) }), false)
})

test('forgetAll deletes every saved result in the browser and keeps the settings', () => {
  store.useAccount(staff, { id: 1, clientId: 'acme1' })
  store.saveScan({ id: 'w1', name: 'a' }, scan(10))
  store.useAccount(staff, { id: 2, clientId: null })
  store.saveAccountScan(scan(20))
  memory.set('sec-checks.v1.acme9', '{}')
  store.saveSettings({ external: false })
  memory.set('other-app', 'x')
  store.forgetAll()
  assert.deepEqual([...memory.keys()].sort(), ['other-app', 'sec-checks.v1.settings'])
  assert.deepEqual(store.loadAll(), { targets: {} })
  store.saveScan({ id: 'w2', name: 'b' }, scan(30))
  assert.ok(!memory.has('sec-checks.v1.account.2'), 'writes after forgetAll do not land in the last account key')
})
