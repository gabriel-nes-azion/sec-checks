import { test, describe, beforeEach, afterEach } from 'node:test'
import assert from 'node:assert/strict'
import { createCommunityAuth } from '../src/functions/community-auth.js'
import { createProbe, parseExternalResult, parseGlobalping, hostHeaderOf, connectorTargets, originTargets } from '../src/functions/probe.js'
import { endpointFilter, originFilter, curlFor } from '../public/checks.js'
import { originRows } from '../public/views.js'

const tcp = (...states) => ({ nodes: states.map((state, i) => ({ node: `n${i}`, state })) })
const http = (...answers) => ({ nodes: answers.map((a, i) => (typeof a === 'number' ? { node: `n${i}`, state: 'answered', status: a } : { node: `n${i}`, state: a })) })
const up = { reachable: true, status: 200 }

test('parseGlobalping reads answers with and without a status', () => {
  const result = parseGlobalping({
    status: 'in-progress',
    results: [
      { probe: { city: 'Miami', country: 'US' }, result: { status: 'finished', statusCode: 403, statusCodeName: 'Forbidden' } },
      { probe: { city: 'Frankfurt', country: 'DE' }, result: { status: 'finished', statusCode: 200, statusCodeName: 'OK' } },
      { probe: { city: 'Tokyo', country: 'JP' }, result: { status: 'failed', rawOutput: 'Request timed out while establishing the TCP connection.' } },
      { probe: { country: 'BR' }, result: { status: 'failed', rawOutput: 'connect ECONNREFUSED 203.0.113.7:443' } },
      { probe: {}, result: { status: 'failed', rawOutput: 'Client network socket disconnected before secure TLS connection was established' } },
      { probe: { city: 'Paris', country: 'FR' }, result: { status: 'in-progress' } },
    ],
  })
  assert.equal(result.done, false)
  assert.deepEqual(
    result.nodes.map((n) => [n.node, n.state, n.status]),
    [['Miami, US', 'answered', 403], ['Frankfurt, DE', 'answered', 200], ['Tokyo, JP', 'closed', undefined], ['BR', 'closed', undefined], ['probe 5', 'error', undefined], ['Paris, FR', 'pending', undefined]],
  )
  assert.equal(parseGlobalping({ status: 'finished', results: [{ probe: {}, result: { status: 'finished', statusCode: 301 } }] }).done, true)
})

test('hostHeaderOf keeps a fixed host, marks a variable one as forwarded, and drops anything else', () => {
  assert.equal(hostHeaderOf('Edge-API.azion.net'), 'edge-api.azion.net')
  assert.equal(hostHeaderOf('${host}'), 'forward')
  assert.equal(hostHeaderOf(''), null)
  assert.equal(hostHeaderOf(undefined), null)
  assert.equal(hostHeaderOf("x' -H 'y"), null)
})

test('connector and v3 origin targets carry the Host header Azion sends', () => {
  const connector = { type: 'http', attributes: { addresses: [{ address: 'k8s-mia-prod-clients.azion.net' }], connection_options: { host: 'edge-api.azion.net', transport_policy: 'force_https' } } }
  assert.deepEqual(connectorTargets(connector), [{ host: 'k8s-mia-prod-clients.azion.net', scheme: 'https', port: 443, hostHeader: 'edge-api.azion.net' }])
  const origin = { origin_type: 'single_origin', origin_protocol_policy: 'http', host_header: '${host}', addresses: [{ address: '203.0.113.7' }] }
  assert.deepEqual(originTargets(origin), [{ host: '203.0.113.7', scheme: 'http', port: 80, hostHeader: 'forward' }])
})

test('curlFor reproduces the HTTP test', () => {
  assert.equal(curlFor({ url: 'https://k8s-mia-prod-clients.azion.net:443/', hostHeader: 'edge-api.azion.net' }), "curl -sv 'https://k8s-mia-prod-clients.azion.net:443/' -H 'Host: edge-api.azion.net'")
  assert.equal(curlFor({ url: 'http://203.0.113.7:80/', hostHeader: null }), "curl -sv 'http://203.0.113.7:80/'")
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
  let connectorHost

  beforeEach(() => {
    calls = []
    connectorHost = 'edge-api.azion.net'
    globalThis.fetch = async (input, init = {}) => {
      const url = String(input)
      calls.push({ url, init })
      if (url === 'https://api.azion.com/v4/workspace/connectors/5') {
        return Response.json({ data: { id: 5, name: 'edge-api', type: 'http', attributes: { addresses: [{ address: 'k8s-mia-prod-clients.azion.net' }], connection_options: { host: connectorHost, transport_policy: 'force_https' } } } })
      }
      if (url === 'https://api.azion.com/v4/workspace/workloads/77') return Response.json({ data: { id: 77, domains: ['*.shop.example.com', 'shop.example.com'] } })
      if (url === 'https://k8s-mia-prod-clients.azion.net:443/') return new Response('', { status: 200 })
      if (url.startsWith('https://check-host.net/check-tcp?')) return Response.json({ request_id: 'tcp1', nodes: { 'br1.node.check-host.net': ['br', 'Brazil', 'Sao Paulo'] } })
      if (url === 'https://api.globalping.io/v1/measurements' && init.method === 'POST') return Response.json({ id: 'gp1abc', probesCount: 3 }, { status: 202 })
      if (url === 'https://api.globalping.io/v1/measurements/gp1abc') return Response.json({ status: 'finished', results: [{ probe: { city: 'Miami', country: 'US' }, result: { status: 'finished', statusCode: 403, statusCodeName: 'Forbidden' } }] })
      throw new Error(`unexpected upstream call: ${url}`)
    }
    handle = createProbe(createCommunityAuth({ userAgent: 'test/1' }))
  })
  afterEach(() => (globalThis.fetch = realFetch))

  const cookie = 'azc_pt=GOOD'
  const start = (body) => handle(new Request(`${APP}/api/probe`, { method: 'POST', headers: { 'content-type': 'application/json', cookie }, body: JSON.stringify(body) }))
  const globalpingBody = () => JSON.parse(calls.find((c) => c.url === 'https://api.globalping.io/v1/measurements').init.body)

  test('requests the connector address with the Host header the connector sets', async () => {
    const body = await (await start({ kind: 'connector', id: 5 })).json()
    assert.equal(body.skipped, 0)
    assert.equal(body.targets[0].hostHeader, 'edge-api.azion.net')
    assert.equal(body.targets[0].external.requestId, 'tcp1')
    assert.equal(body.targets[0].http.requestId, 'gp1abc')
    assert.deepEqual(globalpingBody(), {
      type: 'http',
      target: 'k8s-mia-prod-clients.azion.net',
      limit: 3,
      measurementOptions: { protocol: 'HTTPS', port: 443, request: { method: 'GET', path: '/', host: 'edge-api.azion.net' } },
    })
  })

  test('a forwarded host uses a domain of the workload, read with the caller credentials', async () => {
    connectorHost = '${host}'
    const body = await (await start({ kind: 'connector', id: 5, workloadId: 77 })).json()
    assert.equal(body.targets[0].hostHeader, 'shop.example.com')
    assert.equal(body.targets[0].hostForwarded, true)
    assert.equal(globalpingBody().measurementOptions.request.host, 'shop.example.com')
  })

  test('a forwarded host without a workload sends the address as Host', async () => {
    connectorHost = '${host}'
    const body = await (await start({ kind: 'connector', id: 5 })).json()
    assert.equal(body.targets[0].hostHeader, null)
    assert.equal(globalpingBody().measurementOptions.request.host, undefined)
  })

  test('external: false starts neither check', async () => {
    const body = await (await start({ kind: 'connector', id: 5, external: false })).json()
    assert.equal(body.targets[0].external, null)
    assert.equal(body.targets[0].http, null)
    assert.ok(!calls.some((c) => c.url.includes('check-host.net') || c.url.includes('globalping')))
  })

  test('polls a Globalping measurement and rejects an unknown kind', async () => {
    const ok = await (await handle(new Request(`${APP}/api/probe/external?id=gp1abc&kind=http`, { headers: { cookie } }))).json()
    assert.deepEqual(ok, { done: true, nodes: [{ node: 'Miami, US', state: 'answered', status: 403, detail: 'Forbidden' }] })
    const bad = await handle(new Request(`${APP}/api/probe/external?id=gp1abc&kind=udp`, { headers: { cookie } }))
    assert.equal(bad.status, 400)
  })
})
