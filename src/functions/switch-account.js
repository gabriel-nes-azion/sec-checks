import { COOKIES } from './community-auth.js'

/*
 * Switch account for users of brand, reseller and group accounts, through the Azion Console session (azsid).
 *
 * Routes, all JSON. None of them proxies a path or a parameter name sent by the browser:
 *   GET  /api/switch-account/status                      { available, types, current, reason? }
 *   GET  /api/switch-account/accounts?type=&q=&page=     Console list of every account the user can reach, by type
 *   GET  /api/switch-account/nested?page=                accounts nested under the current one (API v4 /iam/accounts)
 *   POST /api/switch-account/switch     body { id }      { switched, id }
 * Lists answer { results: [{ id, name, clientId, type, parentId }], count, page, pageSize }.
 *
 * decorateAuth wraps the kit session handler, so a successful sign-in (POST /api/auth/login, /mfa, /token, /azsid)
 * also carries switchAccount: { available, types, current, reason?, atLogin: true }. GET /api/auth/session is left
 * alone, so a page load never waits on Console: the page asks /status in the background.
 *
 * Facts checked against the live Console (December 2026):
 * - The Console list depends on the user, not on the account the session is in, and has no parent filter.
 * - Inside a group, GET /v4/iam/accounts lists exactly the accounts nested under it (parent_id = group).
 * - List ids are account ids, so parent_id can be switched to.
 * - POST /api/switch-account/{id} moves the session server side (the old azsid follows the new account) and also sends
 *   two Set-Cookie azsid lines. The last valid one is kept, with the kit lifetime (8 h) instead of Console's 14 days.
 * - The account_type in that switch answer is not the target's type (entering a group answered "reseller"), so it is
 *   ignored: /status reads the current account from API v4 instead.
 * - SSO client_id is the client_id of the current account, so it cannot tell a staff user from a client user.
 */

const CONSOLE = 'https://console.azion.com'
const API_V4 = 'https://api.azion.com/v4'
const PREFIX = '/api/switch-account'
const TYPES = ['clients', 'groups', 'resellers', 'brands']
// API v4 account_type values to the Console list types above.
const V4_TYPES = { client: 'clients', group: 'groups', reseller: 'resellers', brand: 'brands' }
export const PAGE_SIZE = 20
const TIMEOUT_MS = 10000
// Sign-in waits for the check, so it gets a shorter budget and fails closed (switcher hidden).
const LOGIN_TIMEOUT_MS = 4000
const STATUS_TTL_MS = 5 * 60 * 1000
const STATUS_CACHE_MAX = 500
const LOGIN_ROUTES = ['/login', '/mfa', '/token', '/azsid']
const AZSID_TTL = 8 * 3600
const AZSID = /^[A-Za-z0-9._~%-]{8,1024}$/
const ACCOUNT_ID = /^\d{1,12}$/
const CLIENT_ID = /^[A-Za-z0-9_-]{1,64}$/
const MAX_QUERY = 100
// The kit splits long cookies into numbered chunks. azsid fits in one, so the chunks are always cleared.
const AZSID_CHUNKS = [`${COOKIES.azsid}1`, `${COOKIES.azsid}2`]

class ConsoleError extends Error {
  constructor(status, message) {
    super(message)
    this.status = status
  }
}

function json(body, status = 200, cookies = []) {
  const headers = new Headers({
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
  })
  for (const cookie of cookies) headers.append('set-cookie', cookie)
  return new Response(JSON.stringify(body), { status, headers })
}

const fail = (status, error, message) => json({ error, message }, status)

const cookieLine = (name, value, maxAge) => `${name}=${value}; Max-Age=${maxAge}; Path=/; Secure; HttpOnly; SameSite=Lax`

function azsidOf(request) {
  for (const part of (request.headers.get('cookie') || '').split(';')) {
    const eq = part.indexOf('=')
    if (eq > 0 && part.slice(0, eq).trim() === COOKIES.azsid) {
      const value = part.slice(eq + 1).trim()
      return AZSID.test(value) ? value : null
    }
  }
  return null
}

/**
 * The last well-formed azsid a response sets. Uses getSetCookie when the runtime has it, otherwise the folded
 * set-cookie header (cookie values cannot hold commas or semicolons, so the regex cannot cross into another cookie).
 */
export function lastAzsid(headers) {
  const lines = typeof headers.getSetCookie === 'function' ? headers.getSetCookie() : [headers.get('set-cookie') || '']
  let found = null
  for (const line of lines) {
    for (const match of line.matchAll(/(?:^|,)\s*azsid=([^;,\s]*)/g)) if (AZSID.test(match[1])) found = match[1]
  }
  return found
}

/** A state-changing call must come from this app's own pages: same origin, JSON body (forces a CORS preflight). */
function sameOrigin(request) {
  const site = request.headers.get('sec-fetch-site')
  if (site && site !== 'same-origin') return false
  const origin = request.headers.get('origin')
  if (!origin) return site === 'same-origin'
  let host
  try {
    host = new URL(origin).host
  } catch {
    return false
  }
  return host === new URL(request.url).host || host === request.headers.get('host')
}

async function upstream(url, { method = 'GET', azsid, userAgent, timeout = TIMEOUT_MS, accept, allowEmpty = false }) {
  let res
  try {
    res = await fetch(url, {
      method,
      headers: {
        accept,
        'content-type': 'application/json',
        cookie: `${COOKIES.azsid}=${azsid}`,
        referer: `${CONSOLE}/`,
        'user-agent': userAgent,
      },
      body: method === 'GET' ? undefined : '{}',
      redirect: 'manual',
      signal: AbortSignal.timeout(timeout),
    })
  } catch (error) {
    throw new ConsoleError(502, `Azion is unavailable (${error.name}).`)
  }
  // An expired session answers 401 or a redirect to the login page. Redirects are never followed.
  if (res.status === 401 || (res.status >= 300 && res.status < 400)) throw new ConsoleError(401, 'Console session expired. Sign in again.')
  if (res.status === 403) throw new ConsoleError(403, 'This user cannot switch to that account.')
  if (res.status === 404) throw new ConsoleError(404, 'Account not found.')
  if (res.status === 429) throw new ConsoleError(429, 'Too many requests. Wait a moment and try again.')
  // Some API v4 routes answer 204 (no body) instead of an empty list.
  if (res.status === 204) {
    if (allowEmpty) return null
    throw new ConsoleError(502, 'Azion returned no content.')
  }
  if (!res.ok) throw new ConsoleError(502, `Azion returned ${res.status}.`)
  return res
}

const consoleCall = (path, opts) => upstream(CONSOLE + path, { accept: 'application/json; version=3', ...opts })
const v4Call = (path, opts) => upstream(API_V4 + path, { accept: 'application/json', ...opts })

function readNumber(value, fallback) {
  const n = Number(value)
  return Number.isInteger(n) && n > 0 && n <= 10000 ? n : fallback
}

/** Keeps only the fields the UI shows, so tokens or internal data in upstream answers never reach the browser. */
export function publicAccount(raw, type = null) {
  const id = raw?.id
  if (!ACCOUNT_ID.test(String(id ?? ''))) return null
  const name = raw.name || raw.company_name || `Account ${id}`
  const parent = raw.parent_id
  return {
    id: Number(id),
    name: String(name).slice(0, 200),
    clientId: typeof raw.client_id === 'string' && CLIENT_ID.test(raw.client_id) ? raw.client_id : null,
    type: V4_TYPES[raw.account_type] || (TYPES.includes(raw.account_type) ? raw.account_type : type),
    parentId: ACCOUNT_ID.test(String(parent ?? '')) ? Number(parent) : null,
  }
}

function page(body, rows, pageNumber, type) {
  const count = typeof body?.count === 'number' ? body.count : null
  return { results: rows.map((r) => publicAccount(r, type)).filter(Boolean), count, page: pageNumber, pageSize: PAGE_SIZE }
}

async function listAccounts(azsid, { type, q, page: pageNumber, pageSize = PAGE_SIZE }, userAgent, timeout) {
  const params = new URLSearchParams({ account_type: type, q, page: String(pageNumber), page_size: String(pageSize) })
  const res = await consoleCall(`${PREFIX}?${params}`, { azsid, userAgent, timeout })
  const body = await res.json().catch(() => null)
  return page(body, Array.isArray(body?.results) ? body.results : [], pageNumber, type)
}

async function currentAccount(azsid, userAgent, timeout) {
  const res = await v4Call('/iam/account', { azsid, userAgent, timeout })
  const body = await res.json().catch(() => null)
  return publicAccount(body?.data)
}

async function sha256(value) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value))
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('')
}

/**
 * Creates the switch-account handler. It needs the kit session handler to know who is signed in.
 * Returns { handle, decorateAuth }.
 */
export function createSwitchAccount(auth, { userAgent = 'sec-checks/1' } = {}) {
  // Which Console lists the user may read, per session, keyed by a hash so raw azsid values are not map keys.
  // The lists depend on the user, not on the current account, so a switch does not invalidate them.
  const typesCache = new Map()

  /** Console list types this session can read. [] means the user cannot switch. Throws ConsoleError 401 or 502. */
  async function allowedTypes(azsid, timeout) {
    const key = await sha256(azsid)
    const cached = typesCache.get(key)
    if (cached && cached.expiresAt > Date.now()) return cached.types
    const probes = await Promise.allSettled(TYPES.map((type) => listAccounts(azsid, { type, q: '', page: 1, pageSize: 1 }, userAgent, timeout)))
    const errors = probes.filter((p) => p.status === 'rejected').map((p) => p.reason)
    const unexpected = errors.find((e) => !(e instanceof ConsoleError))
    if (unexpected) throw unexpected
    if (errors.some((e) => e.status === 401)) throw errors.find((e) => e.status === 401)
    const types = TYPES.filter((_, i) => probes[i].status === 'fulfilled')
    // Only a clean answer (every type read or refused with 403) is cached, so an outage is retried next time.
    if (errors.some((e) => e.status !== 403)) {
      if (!types.length) throw new ConsoleError(502, 'Azion Console did not answer.')
      return types
    }
    if (typesCache.size >= STATUS_CACHE_MAX) typesCache.delete(typesCache.keys().next().value)
    typesCache.set(key, { types, expiresAt: Date.now() + STATUS_TTL_MS })
    return types
  }

  /** { available, types, current, reason? } for a Console session. Throws ConsoleError 401. */
  async function statusOf(azsid, timeout = TIMEOUT_MS) {
    const [types, current] = await Promise.allSettled([allowedTypes(azsid, timeout), currentAccount(azsid, userAgent, timeout)])
    for (const r of [types, current]) if (r.status === 'rejected' && r.reason instanceof ConsoleError && r.reason.status === 401) throw r.reason
    for (const r of [types, current]) if (r.status === 'rejected' && !(r.reason instanceof ConsoleError)) throw r.reason
    const cur = current.status === 'fulfilled' ? current.value : null
    if (types.status === 'rejected') return { available: false, types: [], current: cur, reason: 'console_unavailable' }
    const list = types.value
    return list.length ? { available: true, types: list, current: cur } : { available: false, types: [], current: cur, reason: 'not_allowed' }
  }

  async function session(request) {
    const resolved = await auth.resolve(request)
    if (!resolved.user) return { error: fail(401, 'unauthenticated', 'Sign in to continue.') }
    const azsid = azsidOf(request)
    if (resolved.method !== 'azsid' || !azsid) {
      return { error: fail(403, 'console_session_required', 'Switching accounts needs a Console session (azsid) sign-in.') }
    }
    return { azsid }
  }

  async function status(request) {
    const resolved = await auth.resolve(request)
    if (!resolved.user) return fail(401, 'unauthenticated', 'Sign in to continue.')
    const azsid = azsidOf(request)
    if (resolved.method !== 'azsid' || !azsid) return json({ available: false, types: [], current: null, reason: 'console_session_required' })
    return json(await statusOf(azsid))
  }

  /** switchAccount block for a sign-in answer. Never throws: any failure keeps the switcher hidden. */
  async function statusAtSignIn(body, azsid) {
    if (body.method !== 'azsid' || !azsid) return { available: false, types: [], current: null, reason: 'console_session_required', atLogin: true }
    try {
      return { ...(await statusOf(azsid, LOGIN_TIMEOUT_MS)), atLogin: true }
    } catch (error) {
      const expired = error instanceof ConsoleError && error.status === 401
      if (!expired) console.error('switch-account sign-in check failed', error?.message)
      return { available: false, types: [], current: null, reason: expired ? 'session_expired' : 'console_unavailable', atLogin: true }
    }
  }

  /**
   * Wraps the kit session handler (community-auth.js stays untouched). A successful sign-in answer gains switchAccount;
   * status, cookies and every other field pass through unchanged. Other auth routes are returned as they are.
   */
  function decorateAuth(authHandle, prefix = auth.prefix || '/api/auth') {
    return async function handle(request) {
      const sub = new URL(request.url).pathname.replace(/\/+$/, '').slice(prefix.length)
      const atLogin = request.method === 'POST' && LOGIN_ROUTES.includes(sub)
      // The kit reads the body, so keep a copy to learn the azsid the user signed in with.
      const copy = atLogin && sub === '/azsid' ? request.clone() : null
      const response = await authHandle(request)
      if (!atLogin || !response || response.status !== 200) return response
      const body = await response.clone().json().catch(() => null)
      if (!body?.authenticated) return response
      const sent = copy && (await copy.json().catch(() => null))
      const fromBody = typeof sent?.azsid === 'string' && AZSID.test(sent.azsid.trim()) ? sent.azsid.trim() : null
      body.switchAccount = await statusAtSignIn(body, fromBody || lastAzsid(response.headers))
      const headers = new Headers(response.headers)
      headers.delete('content-length')
      return new Response(JSON.stringify(body), { status: response.status, headers })
    }
  }

  async function accounts(request) {
    const { error, azsid } = await session(request)
    if (error) return error
    const url = new URL(request.url)
    const type = url.searchParams.get('type') || 'clients'
    if (!TYPES.includes(type)) return fail(400, 'invalid_request', 'Unknown account type.')
    const q = (url.searchParams.get('q') || '').trim()
    if (q.length > MAX_QUERY || /[\u0000-\u001f\u007f]/.test(q)) return fail(400, 'invalid_request', 'Search text must be up to 100 printable characters.')
    return json(await listAccounts(azsid, { type, q, page: readNumber(url.searchParams.get('page'), 1) }, userAgent))
  }

  async function nested(request) {
    const { error, azsid } = await session(request)
    if (error) return error
    const pageNumber = readNumber(new URL(request.url).searchParams.get('page'), 1)
    const params = new URLSearchParams({ page: String(pageNumber), page_size: String(PAGE_SIZE) })
    // A client account has nothing nested: API v4 answers it with an empty list, or 204.
    const res = await v4Call(`/iam/accounts?${params}`, { azsid, userAgent, allowEmpty: true })
    const body = res ? await res.json().catch(() => null) : { count: 0 }
    return json(page(body, Array.isArray(body?.results) ? body.results : [], pageNumber))
  }

  async function switchTo(request) {
    if (!sameOrigin(request)) return fail(403, 'forbidden', 'Cross-site request refused.')
    if (!(request.headers.get('content-type') || '').startsWith('application/json')) return fail(415, 'unsupported_media_type', 'Send a JSON body.')
    const { error, azsid } = await session(request)
    if (error) return error

    const body = await request.json().catch(() => null)
    const id = typeof body?.id === 'number' || typeof body?.id === 'string' ? String(body.id) : ''
    if (!ACCOUNT_ID.test(id)) return fail(400, 'invalid_request', 'Invalid account id.')

    const res = await consoleCall(`${PREFIX}/${id}`, { method: 'POST', azsid, userAgent })
    const rotated = lastAzsid(res.headers)
    const cookies = rotated ? [cookieLine(COOKIES.azsid, rotated, AZSID_TTL), ...AZSID_CHUNKS.map((n) => cookieLine(n, '', 0))] : []
    console.log(`switch-account: switched to account ${id}${rotated ? ', session rotated' : ''}`)
    return json({ switched: true, id: Number(id) }, 200, cookies)
  }

  const routes = {
    'GET /status': status,
    'GET /accounts': accounts,
    'GET /nested': nested,
    'POST /switch': switchTo,
  }

  /** Handles /api/switch-account/* and returns a Response, or null for any other path. */
  async function handle(request) {
    const pathname = new URL(request.url).pathname.replace(/\/+$/, '')
    if (!pathname.startsWith(PREFIX + '/')) return null
    const route = routes[`${request.method} ${pathname.slice(PREFIX.length)}`]
    if (!route) return fail(404, 'not_found', 'Not found.')
    try {
      return await route(request)
    } catch (error) {
      if (error instanceof ConsoleError) return fail(error.status, 'console_error', error.message)
      // auth.resolve throws UpstreamError when Azion SSO is down.
      console.error('switch-account failed', error?.message)
      return fail(502, 'upstream_error', 'Azion is unavailable. Try again in a moment.')
    }
  }

  return { handle, decorateAuth }
}
