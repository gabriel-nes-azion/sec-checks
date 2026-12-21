import { test, describe, beforeEach, afterEach } from 'node:test'
import assert from 'node:assert/strict'
import { createCommunityAuth } from '../src/functions/community-auth.js'
import { createProbe, parseExternalResult } from '../src/functions/probe.js'
import { endpointFilter, originFilter } from '../public/checks.js'
import { originRows } from '../public/views.js'

const tcp = (...states) => ({ nodes: states.map((state, i) => ({ node: `n${i}`, state })) })
const http = (...answers) => ({ nodes: answers.map((a, i) => (typeof a === 'number' ? { node: `n${i}`, state: 'answered', status: a } : { node: `n${i}`, state: a })) })
const up = { reachable: true, status: 200 }

test('parseExternalResult reads check-http answers with and without a status', () => {
  const result = parseExternalResult(
    {
      a: [[0, 0.42, 'Forbidden', '403', '54.1.1.1']],
      b: [[1, 0.03, 'Moved Permanently', '301', '1.1.1.1']],
      c: [[0, 3.0, 'Connection timed out', null, null]],
      d: [[0, 0.01, 'Connection refused', null, null]],
      e: [[0, 0.2, 'SSL handshake failed', null, null]],
      f: [null],
      g: null,
    },
    'http',
  )
  assert.equal(result.done, false)
  assert.deepEqual(
    result.nodes.map((n) => [n.node, n.state, n.status]),
    [['a', 'answered', 403], ['b', 'answered', 301], ['c', 'closed', undefined], ['d', 'closed', undefined], ['e', 'error', undefined], ['f', 'error', undefined], ['g', 'pending', undefined]],
  )
})

test('parseExternalResult keeps the check-tcp shape', () => {
  const result = parseExternalResult({ a: [{ time: 0.05, address: '1.1.1.1' }], b: [{ error: 'Connection timed out' }] })
  assert.equal(result.done, true)
  assert.deepEqual(result.nodes.map((n) => [n.state, n.detail]), [['open', '50 ms'], ['closed', 'Connection timed out']])
})

test('endpointFilter: closed on every node is a Layer 3 filter', () => {
  assert.equal(endpointFilter({ direct: up, external: tcp('closed', 'closed'), http: http('closed', 'closed') }), 'l3')
})

test('endpointFilter: closed outside but down from Azion is inconclusive', () => {
  assert.equal(endpointFilter({ direct: { reachable: false }, external: tcp('closed', 'closed'), http: http('closed', 'closed') }), 'inconclusive')
})

test('endpointFilter: 403 on every answer is a Layer 7 filter', () => {
  assert.equal(endpointFilter({ direct: up, external: tcp('open', 'open'), http: http(403, 403, 'closed') }), 'l7')
})

test('endpointFilter: any other status is open, even when other nodes got 403', () => {
  assert.equal(endpointFilter({ direct: up, external: tcp('open', 'open'), http: http(403, 200) }), 'open')
  assert.equal(endpointFilter({ direct: up, external: tcp('open'), http: http(301) }), 'open')
  assert.equal(endpointFilter({ direct: up, external: tcp('open'), http: http(404) }), 'open')
})

test('endpointFilter: an HTTP status counts even when the TCP check failed', () => {
  assert.equal(endpointFilter({ direct: up, external: { error: 'limit_exceeded' }, http: http(403) }), 'l7')
})

test('endpointFilter: open port without an HTTP status is open once the HTTP check finished', () => {
  assert.equal(endpointFilter({ direct: up, external: tcp('open'), http: http('error') }), 'open')
  assert.equal(endpointFilter({ direct: up, external: tcp('open'), http: { error: 'limit_exceeded' } }), 'inconclusive')
  assert.equal(endpointFilter({ direct: up, external: tcp('open'), http: http('pending') }), 'inconclusive')
})

test('endpointFilter: node lists not polled yet are not read as results', () => {
  assert.equal(endpointFilter({ direct: up, external: { requestId: 'x', nodes: { n1: { country: 'BR' } }, error: 'boom' }, http: null }), 'inconclusive')
  assert.equal(endpointFilter({ direct: up, external: null, http: null }), 'inconclusive')
})

test('originFilter takes the weakest endpoint', () => {
  assert.equal(originFilter(['l3', 'l7']), 'l7')
  assert.equal(originFilter(['l3', 'open', 'inconclusive']), 'open')
  assert.equal(originFilter(['l3', 'inconclusive']), 'inconclusive')
  assert.equal(originFilter(['l3', 'l3']), 'l3')
  assert.equal(originFilter([]), 'inconclusive')
})

const reach = (resource, status, data) => ({ id: 'ORG-REACH', key: `ORG-REACH|${resource.type}:${resource.id}`, status, severity: 'critical', resource, evidence: ['e'], detail: '', ...(data ? { data } : {}) })
const scan = (at, findings) => ({ at, summary: { score: 50, counts: {} }, findings })

test('originRows lists each origin once, newest result, weakest first, and reads scans saved before the HTTP test', () => {
  const shared = { type: 'connector', id: 5, name: 'api-origin' }
  const legacyPass = { type: 'origin', id: '9/abc', name: 'legacy-closed' }
  const legacyFail = { type: 'origin', id: '9/def', name: 'legacy-open' }
  const rows = originRows({
    targets: {
      1: { id: 1, name: 'shop', scans: [scan('2026-12-20T10:00:00Z', [reach(shared, 'fail', { filter: 'open', endpoints: [] }), reach(legacyPass, 'pass')])] },
      2: { id: 2, name: 'blog', scans: [scan('2026-12-21T10:00:00Z', [reach(shared, 'fail', { filter: 'l7', endpoints: [{ url: 'https://1.2.3.4:443/', filter: 'l7', tcp: 'reachable from 4/4 nodes', http: 'HTTP 403 on 4/4 nodes' }] }), reach(legacyFail, 'fail')])] },
      3: { id: 3, name: 'never', scans: [] },
    },
  })
  assert.deepEqual(rows.map((r) => [r.resource.name, r.filter, r.workloads.join(',')]), [
    ['legacy-open', 'inconclusive', 'blog'],
    ['api-origin', 'l7', 'shop,blog'],
    ['legacy-closed', 'l3', 'shop'],
  ])
  assert.equal(rows[0].legacy, true)
})

describe('/api/probe', () => {
  const APP = 'http://localhost:8787'
  const realFetch = globalThis.fetch
  let calls
  let handle

  beforeEach(() => {
    calls = []
    globalThis.fetch = async (input) => {
      const url = String(input)
      calls.push(url)
      if (url === 'https://api.azion.com/v4/workspace/connectors/5') {
        return Response.json({ data: { id: 5, name: 'api-origin', type: 'http', attributes: { addresses: [{ address: '203.0.113.7' }], connection_options: { transport_policy: 'force_https' } } } })
      }
      if (url === 'https://203.0.113.7:443/') return new Response('', { status: 200 })
      if (url.startsWith('https://check-host.net/check-tcp?')) return Response.json({ request_id: 'tcp1', nodes: { 'br1.node.check-host.net': ['br', 'Brazil', 'Sao Paulo'] } })
      if (url.startsWith('https://check-host.net/check-http?')) return Response.json({ request_id: 'http1', nodes: { 'br1.node.check-host.net': ['br', 'Brazil', 'Sao Paulo'] } })
      if (url === 'https://check-host.net/check-result/http1') return Response.json({ 'br1.node.check-host.net': [[0, 0.3, 'Forbidden', '403', '203.0.113.7']] })
      throw new Error(`unexpected upstream call: ${url}`)
    }
    handle = createProbe(createCommunityAuth({ userAgent: 'test/1' }))
  })
  afterEach(() => (globalThis.fetch = realFetch))

  const cookie = 'azc_pt=GOOD'

  test('starts the TCP and HTTP checks on the addresses of the connector only', async () => {
    const res = await handle(new Request(`${APP}/api/probe`, { method: 'POST', headers: { 'content-type': 'application/json', cookie }, body: JSON.stringify({ kind: 'connector', id: 5 }) }))
    const body = await res.json()
    assert.equal(body.targets.length, 1)
    assert.equal(body.targets[0].external.requestId, 'tcp1')
    assert.equal(body.targets[0].http.requestId, 'http1')
    const httpCall = calls.find((u) => u.includes('/check-http?'))
    assert.equal(new URL(httpCall).searchParams.get('host'), 'https://203.0.113.7:443/')
  })

  test('external: false starts neither check', async () => {
    const res = await handle(new Request(`${APP}/api/probe`, { method: 'POST', headers: { 'content-type': 'application/json', cookie }, body: JSON.stringify({ kind: 'connector', id: 5, external: false }) }))
    const body = await res.json()
    assert.equal(body.targets[0].external, null)
    assert.equal(body.targets[0].http, null)
    assert.ok(!calls.some((u) => u.includes('check-host.net')))
  })

  test('polls an HTTP check and rejects an unknown kind', async () => {
    const ok = await (await handle(new Request(`${APP}/api/probe/external?id=http1&kind=http`, { headers: { cookie } }))).json()
    assert.deepEqual(ok, { done: true, nodes: [{ node: 'br1.node.check-host.net', state: 'answered', status: 403, detail: 'Forbidden' }] })
    const bad = await handle(new Request(`${APP}/api/probe/external?id=http1&kind=udp`, { headers: { cookie } }))
    assert.equal(bad.status, 400)
  })
})
