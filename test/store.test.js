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

test('a new session (another token) deletes results saved by the previous one before anything reads them', () => {
  store.claim('sid-vivara')
  store.useAccount(staff, { id: 1502 })
  store.saveScan({ id: 'w1', name: 'vivara workload' }, scan(10))
  store.saveAccountScan(scan(15))

  assert.equal(store.claim('sid-cef'), true, 'reports that another session had saved results')
  store.useAccount(staff, { id: 1502 })
  assert.deepEqual(store.loadAll(), { targets: {} }, 'even the same account id shows nothing from the other session')
  assert.equal(store.accountHistory(), null)
  assert.equal(store.owner(), 'sid-cef')
})

test('the same session keeps its results across page loads', () => {
  store.claim('sid-a')
  store.useAccount(staff, { id: 7 })
  store.saveScan({ id: 'w1', name: 'a' }, scan(10))
  assert.equal(store.claim('sid-a'), false)
  store.useAccount(staff, { id: 7 })
  assert.deepEqual(Object.keys(store.loadAll().targets), ['w1'])
})

test('results from before the session guard (no owner) are deleted on the first claim', () => {
  memory.set('sec-checks.v1.acme1', JSON.stringify({ targets: { old: {} } }))
  memory.set('sec-checks.v1.account.1502', JSON.stringify({ targets: { old: {} } }))
  memory.set('sec-checks.v1.settings', JSON.stringify({ external: false }))
  store.claim('sid-a')
  assert.deepEqual([...memory.keys()].sort(), ['sec-checks.v1.owner', 'sec-checks.v1.settings'])
})

test('without an account no name, email or client_id is used as a key', () => {
  assert.equal(store.useAccount(staff, null), 'sec-checks.v1.unresolved')
  assert.equal(store.useAccount({ email: 'x@y.z' }, null), 'sec-checks.v1.unresolved')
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
