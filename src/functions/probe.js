const AZION_V4 = 'https://api.azion.com/v4'
const AZION_V3 = 'https://api.azionapi.net'
const CHECK_HOST = 'https://check-host.net'
const DIRECT_TIMEOUT_MS = 6000
const EXTERNAL_NODES = 4
const AZION_HOSTS = /(\.azionedge\.net|\.azion\.app|\.azion\.net|\.azioncdn\.net)$/i

function json(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' },
  })
}

async function azionGet(url, headers, accept = 'application/json') {
  const res = await fetch(url, { headers: { ...headers, accept, 'user-agent': 'sec-checks/1' } })
  if (!res.ok) throw Object.assign(new Error(`Azion API returned ${res.status}`), { status: res.status })
  const body = await res.json()
  return body?.data ?? body?.results ?? body
}

function splitHostPort(address) {
  const value = String(address || '').trim()
  const v6 = value.match(/^\[([^\]]+)\](?::(\d+))?$/)
  if (v6) return { host: v6[1], port: v6[2] ? Number(v6[2]) : null }
  const parts = value.split(':')
  if (parts.length === 2 && /^\d+$/.test(parts[1])) return { host: parts[0], port: Number(parts[1]) }
  return { host: value, port: null }
}

function schemesFor(policy) {
  if (policy === 'force_http' || policy === 'http') return ['http']
  if (policy === 'force_https' || policy === 'https') return ['https']
  return ['https', 'http']
}

/** Builds probe targets from a v4 connector, so the Function only probes addresses the caller owns. */
function connectorTargets(connector) {
  if (connector?.type !== 'http' && connector?.type !== 'live_ingest') return []
  const attributes = connector.attributes || {}
  const schemes = schemesFor(attributes.connection_options?.transport_policy)
  const targets = []
  for (const entry of attributes.addresses || []) {
    if (entry.active === false) continue
    const { host, port } = splitHostPort(entry.address)
    for (const scheme of schemes) {
      const fallback = scheme === 'https' ? entry.https_port || 443 : entry.http_port || 80
      targets.push({ host, scheme, port: port || fallback })
    }
  }
  return targets
}

function originTargets(origin) {
  if (origin?.origin_type && !['single_origin', 'load_balancer'].includes(origin.origin_type)) return []
  const schemes = schemesFor(origin.origin_protocol_policy)
  const targets = []
  for (const entry of origin.addresses || []) {
    if (entry.is_active === false) continue
    const { host, port } = splitHostPort(entry.address)
    for (const scheme of schemes) targets.push({ host, scheme, port: port || (scheme === 'https' ? 443 : 80) })
  }
  return targets
}

function urlFor({ host, scheme, port }) {
  const h = host.includes(':') ? `[${host}]` : host
  return `${scheme}://${h}:${port}/`
}

function classifyError(error) {
  const text = `${error?.name || ''} ${error?.message || ''} ${error?.cause?.code || ''} ${error?.cause?.message || ''}`
  if (/abort|timeout/i.test(text)) return { reachable: false, reason: 'timeout' }
  // A TLS failure means the TCP connection was accepted, which is what the firewall decides.
  if (/cert|ssl|tls|handshake|self.signed|altname/i.test(text)) return { reachable: true, reason: 'tls_error' }
  return { reachable: false, reason: text.trim().slice(0, 160) || 'connection_failed' }
}

async function directProbe(target) {
  const started = Date.now()
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), DIRECT_TIMEOUT_MS)
  try {
    const res = await fetch(urlFor(target), { method: 'GET', redirect: 'manual', signal: controller.signal, headers: { 'user-agent': 'sec-checks-probe/1' } })
    res.body?.cancel?.().catch(() => {})
    return { reachable: true, status: res.status, ms: Date.now() - started }
  } catch (error) {
    return { ...classifyError(error), ms: Date.now() - started }
  } finally {
    clearTimeout(timer)
  }
}

async function startExternal(target, kind = 'tcp') {
  const host = kind === 'http' ? urlFor(target) : target.host.includes(':') ? `[${target.host}]:${target.port}` : `${target.host}:${target.port}`
  try {
    const res = await fetch(`${CHECK_HOST}/check-${kind}?host=${encodeURIComponent(host)}&max_nodes=${EXTERNAL_NODES}`, { headers: { accept: 'application/json' } })
    if (!res.ok) return { error: `check-host.net returned ${res.status}` }
    const body = await res.json()
    if (!body?.request_id) return { error: body?.error || 'check-host.net did not start the check' }
    const nodes = Object.fromEntries(Object.entries(body.nodes || {}).map(([node, info]) => [node, { country: info?.[1] || '', city: info?.[2] || '' }]))
    return { requestId: body.request_id, link: body.permanent_link, nodes }
  } catch (error) {
    return { error: `check-host.net unreachable: ${error.message}` }
  }
}

const CONNECTION_FAILED = /refused|timed? ?out|unreachable|no route/i

function tcpNode(node, first) {
  if (first?.error) return { node, state: 'closed', detail: first.error }
  if (first?.time != null) return { node, state: 'open', detail: `${Math.round(first.time * 1000)} ms` }
  return { node, state: 'closed', detail: 'no answer' }
}

// check-http answers [ok, seconds, message, status code or null, address] per node, and never verifies certificates.
function httpNode(node, first) {
  if (!Array.isArray(first)) return { node, state: 'error', detail: 'no answer' }
  const [, , message, code] = first
  if (code != null && /^\d{3}$/.test(String(code))) return { node, state: 'answered', status: Number(code), detail: String(message || '') }
  return { node, state: CONNECTION_FAILED.test(message || '') ? 'closed' : 'error', detail: String(message || 'no answer') }
}

export function parseExternalResult(body, kind = 'tcp') {
  const nodes = Object.entries(body || {}).map(([node, result]) => {
    if (result == null) return { node, state: 'pending' }
    const first = Array.isArray(result) ? result[0] : result
    return kind === 'http' ? httpNode(node, first) : tcpNode(node, first)
  })
  return { done: nodes.length > 0 && nodes.every((n) => n.state !== 'pending'), nodes }
}

async function externalResult(requestId, kind) {
  const res = await fetch(`${CHECK_HOST}/check-result/${requestId}`, { headers: { accept: 'application/json' } })
  if (!res.ok) return { error: `check-host.net returned ${res.status}` }
  return parseExternalResult(await res.json(), kind)
}

async function resolveTargets(input, headers) {
  if (input.kind === 'connector') {
    const connector = await azionGet(`${AZION_V4}/workspace/connectors/${encodeURIComponent(input.id)}`, headers)
    return { name: connector?.name, targets: connectorTargets(connector) }
  }
  if (input.kind === 'origin') {
    const origin = await azionGet(
      `${AZION_V3}/edge_applications/${encodeURIComponent(input.applicationId)}/origins/${encodeURIComponent(input.originKey)}`,
      headers,
      'application/json; version=3',
    )
    return { name: origin?.name, targets: originTargets(origin) }
  }
  throw Object.assign(new Error('kind must be connector or origin'), { status: 400 })
}

/** Handles /api/probe routes for a signed-in caller, or returns null for other paths. */
export function createProbe(auth, { prefix = '/api/probe' } = {}) {
  return async function handle(request) {
    const url = new URL(request.url)
    if (url.pathname !== prefix && !url.pathname.startsWith(prefix + '/')) return null
    let headers
    try {
      headers = await auth.credentials(request)
    } catch {
      return json({ error: 'upstream_error' }, 502)
    }
    if (!headers) return json({ error: 'unauthenticated' }, 401)

    if (request.method === 'GET' && url.pathname === `${prefix}/external`) {
      const id = url.searchParams.get('id') || ''
      const kind = url.searchParams.get('kind') || 'tcp'
      if (!/^[a-z0-9]{4,32}$/i.test(id)) return json({ error: 'invalid_id' }, 400)
      if (kind !== 'tcp' && kind !== 'http') return json({ error: 'invalid_kind' }, 400)
      try {
        return json(await externalResult(id, kind))
      } catch (error) {
        return json({ error: `check-host.net unreachable: ${error.message}` }, 502)
      }
    }

    if (request.method !== 'POST' || url.pathname !== prefix) return json({ error: 'not_found' }, 404)
    const input = await request.json().catch(() => ({}))
    let resolved
    try {
      resolved = await resolveTargets(input, headers)
    } catch (error) {
      return json({ error: error.message }, error.status === 401 ? 401 : error.status === 400 ? 400 : 502)
    }

    const targets = resolved.targets.filter((t) => t.host && !AZION_HOSTS.test(t.host))
    const skipped = resolved.targets.length - targets.length
    const results = await Promise.all(
      targets.map(async (target) => {
        const outside = input.external !== false
        const [direct, external, http] = await Promise.all([directProbe(target), outside ? startExternal(target, 'tcp') : null, outside ? startExternal(target, 'http') : null])
        return { ...target, url: urlFor(target), direct, external, http }
      }),
    )
    return json({ name: resolved.name, skipped, targets: results })
  }
}
