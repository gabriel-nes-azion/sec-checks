import { test, describe, beforeEach, afterEach } from 'node:test'
import assert from 'node:assert/strict'
import { createCommunityAuth } from '../src/functions/community-auth.js'
import { createSwitchAccount, lastAzsid, publicAccount, PAGE_SIZE } from '../src/functions/switch-account.js'

const APP = 'http://localhost:8787'
const CONSOLE_LIST = 'https://console.azion.com/api/switch-account?'
const STAFF = 'GOODSTAFF0001' // reaches every list, session parked in a client account (as the live test cookie)
const GROUP_USER = 'GOODGROUP0001' // customer user of a group: reads clients and groups only
const CLIENT = 'GOODCLIENT001' // client user: Console refuses every list

// Account tree used by the fake: brand 1 > reseller 2 > group 279 > clients 1502, 1503.
const ACCOUNTS = {
  1: { id: 1, name: 'Brand', account_type: 'brand', parent_id: null, client_id: '' },
  2: { id: 2, name: 'Reseller', account_type: 'reseller', parent_id: 1, client_id: '' },
  279: { id: 279, name: 'Group ACME', account_type: 'group', parent_id: 2, client_id: '' },
  1502: { id: 1502, name: 'ACME Store', account_type: 'client', parent_id: 279, client_id: 'acme1', billing_emails: 'must-not-leak' },
  1503: { id: 1503, name: 'ACME Blog', account_type: 'client', parent_id: 279, client_id: 'acme2' },
}
const TYPE_OF = { clients: 'client', groups: 'group', resellers: 'reseller', brands: 'brand' }

/**
 * Fake Azion upstreams that behave like the live ones measured in December 2026: the Console list depends on the user,
 * a switch moves the session server side and answers two Set-Cookie azsid lines, and API v4 /iam/accounts lists the
 * accounts nested under the current one.
 */
function fakeAzion() {
  const fake = {
    calls: [],
    // Which account each session is in, and which Console lists each user may read.
    at: new Map([[STAFF, 1502], [GROUP_USER, 279], [CLIENT, 1502]]),
    readable: new Map([[STAFF, ['clients', 'groups', 'resellers', 'brands']], [GROUP_USER, ['clients', 'groups']], [CLIENT, []]]),
    listStatus: null, // forces a status on every Console list call
    hang: false,
    rotate: true,
    getSetCookie: true,
  }
  const sessionOf = (init) => /azsid=([^;]*)/.exec(init.headers?.cookie || '')?.[1]
  const withCookies = (body, lines) => {
    const headers = new Headers({ 'content-type': 'application/json' })
    for (const line of lines) headers.append('set-cookie', line)
    if (!fake.getSetCookie) Object.defineProperty(headers, 'getSetCookie', { value: undefined })
    return new Response(JSON.stringify(body), { status: 200, headers })
  }
  fake.fetch = async (input, init = {}) => {
    const url = String(input)
    const azsid = sessionOf(init)
    fake.calls.push({ url, init })
    if (url.startsWith('https://sso.azion.com/')) {
      if (!azsid?.startsWith('GOOD')) return new Response('', { status: 401 })
      return Response.json({ results: { first_name: 'Ana', email: 'ana@example.com', client_id: ACCOUNTS[fake.at.get(azsid)]?.client_id || 'x' } })
    }
    if (url === 'https://api.azion.com/v4/iam/user') return Response.json({ data: { email: 'tok@example.com', client_id: 'cli02' } })
    if (url.startsWith('https://api.azion.com/v4/account/auth/revoke')) return Response.json({})
    if (url === 'https://api.azion.com/v4/iam/account') {
      if (fake.hang) return hang(init)
      if (fake.accountStatus) return new Response(null, { status: fake.accountStatus })
      return Response.json({ data: ACCOUNTS[fake.at.get(azsid)] })
    }
    if (url.startsWith('https://api.azion.com/v4/iam/accounts?')) {
      const here = fake.at.get(azsid)
      const rows = Object.values(ACCOUNTS).filter((a) => a.parent_id === here)
      return Response.json({ count: rows.length, results: rows })
    }
    if (url.startsWith(CONSOLE_LIST)) {
      if (fake.hang) return hang(init)
      if (fake.listStatus) return new Response('', { status: fake.listStatus })
      const type = new URL(url).searchParams.get('account_type')
      if (!fake.readable.get(azsid)?.includes(type)) return new Response('', { status: 403 })
      const rows = Object.values(ACCOUNTS).filter((a) => a.account_type === TYPE_OF[type]).map(({ id, name, client_id }) => (type === 'clients' ? { id, name, client_id, secret_token: 'must-not-leak' } : { id, name }))
      return Response.json({ count: rows.length + 1, results: [...rows, { id: 'not-a-number', name: 'Broken' }] })
    }
    const sw = /^https:\/\/console\.azion\.com\/api\/switch-account\/(\d+)$/.exec(url)
    if (sw && init.method === 'POST') {
      const target = ACCOUNTS[sw[1]]
      if (!target || !fake.readable.get(azsid)?.length) return new Response('', { status: 403 })
      fake.at.set(azsid, target.id)
      // Live Console: two azsid lines, the second with a 14-day lifetime, plus other cookies.
      const lines = fake.rotate
        ? ['azsid=ROTATEDFIRST1; Domain=azion.com; Path=/; Secure; HttpOnly; SameSite=lax', 'azsid=ROTATEDLAST01; Path=/; Domain=azion.com; Expires=Sat, 26 Dec 2026 20:02:13 GMT; Max-Age=1209600; HttpOnly; Secure; SameSite=Lax', 'csrftoken=abc; Path=/']
        : []
      return withCookies({ account_type: target.account_type, is_client_only: false, first_login: false, redirect_to: '/' }, lines)
    }
    throw new Error(`unexpected upstream call: ${url}`)
  }
  fake.count = (prefix) => fake.calls.filter((c) => c.url.startsWith(prefix)).length
  return fake
}

// AbortSignal.timeout does not keep Node's event loop alive, so a ref'd timer holds it until the abort fires;
// without it node:test cancels every later test as "Promise resolution is still pending".
function hang(init) {
  return new Promise((_, reject) => {
    const keepAlive = setInterval(() => {}, 1000)
    init.signal?.addEventListener('abort', () => {
      clearInterval(keepAlive)
      reject(Object.assign(new Error('timeout'), { name: 'TimeoutError' }))
    })
  })
}

function app() {
  const auth = createCommunityAuth({ userAgent: 'test/1' })
  const switcher = createSwitchAccount(auth, { userAgent: 'test/1' })
  const authHandle = switcher.decorateAuth(auth.handle)
  return async (request) => (await authHandle(request)) ?? (await switcher.handle(request)) ?? new Response('', { status: 404 })
}

function req(path, { method = 'GET', azsid = STAFF, cookie, headers = {}, body } = {}) {
  const h = { ...headers }
  const c = cookie ?? (azsid ? `azsid=${azsid}` : '')
  if (c) h.cookie = c
  return new Request(APP + path, { method, headers: h, body })
}

function post(path, body, { azsid = STAFF, headers = { origin: APP } } = {}) {
  return req(path, { method: 'POST', azsid, headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify(body) })
}

async function read(response) {
  return { status: response.status, body: await response.json().catch(() => null), cookies: response.headers.getSetCookie() }
}

let fake
let handle
const realFetch = globalThis.fetch
const realLog = console.log
const realError = console.error

beforeEach(() => {
  fake = fakeAzion()
  globalThis.fetch = fake.fetch
  console.log = () => {}
  console.error = () => {}
  handle = app()
})

afterEach(() => {
  globalThis.fetch = realFetch
  console.log = realLog
  console.error = realError
})

describe('GET /api/switch-account/status', () => {
  test('401 without a session', async () => {
    assert.equal((await handle(req('/api/switch-account/status', { azsid: null }))).status, 401)
  })

  test('Personal token sessions cannot switch and never reach Console', async () => {
    const { status, body } = await read(await handle(req('/api/switch-account/status', { cookie: 'azc_pt=TOKENTOKENTOKEN123' })))
    assert.equal(status, 200)
    assert.deepEqual(body, { available: false, types: [], current: null, reason: 'console_session_required' })
    assert.equal(fake.count(CONSOLE_LIST), 0)
  })

  test('staff session parked in a client account can still switch, with every type and the current account', async () => {
    const { body } = await read(await handle(req('/api/switch-account/status')))
    assert.deepEqual(body, {
      available: true,
      types: ['clients', 'groups', 'resellers', 'brands'],
      current: { id: 1502, name: 'ACME Store', clientId: 'acme1', type: 'clients', parentId: 279 },
    })
  })

  test('group user gets only the lists Console allows', async () => {
    const { body } = await read(await handle(req('/api/switch-account/status', { azsid: GROUP_USER })))
    assert.equal(body.available, true)
    assert.deepEqual(body.types, ['clients', 'groups'])
    assert.deepEqual(body.current, { id: 279, name: 'Group ACME', clientId: null, type: 'groups', parentId: 2 })
  })

  test('client user refused by Console is not allowed, and the refusal is cached', async () => {
    const first = await read(await handle(req('/api/switch-account/status', { azsid: CLIENT })))
    assert.equal(first.body.available, false)
    assert.equal(first.body.reason, 'not_allowed')
    const calls = fake.count(CONSOLE_LIST)
    await handle(req('/api/switch-account/status', { azsid: CLIENT }))
    assert.equal(fake.count(CONSOLE_LIST), calls)
  })

  test('Console outage is reported and not cached', async () => {
    fake.listStatus = 500
    const down = await read(await handle(req('/api/switch-account/status')))
    assert.equal(down.body.available, false)
    assert.equal(down.body.reason, 'console_unavailable')
    fake.listStatus = null
    const up = await read(await handle(req('/api/switch-account/status')))
    assert.equal(up.body.available, true)
  })

  test('Console redirect means an expired session (401), and redirects are never followed', async () => {
    fake.listStatus = 302
    assert.equal((await handle(req('/api/switch-account/status'))).status, 401)
    assert.ok(fake.calls.filter((c) => c.url.startsWith('https://')).every((c) => c.init.redirect === 'manual' || c.url.startsWith('https://sso.')))
  })

  test('API v4 answering 204 for the current account: still available, current unknown', async () => {
    fake.accountStatus = 204
    const { status, body } = await read(await handle(req('/api/switch-account/status')))
    assert.equal(status, 200)
    assert.equal(body.available, true)
    assert.equal(body.current, null)
  })

  test('the current account is read again after a switch (not cached)', async () => {
    await handle(post('/api/switch-account/switch', { id: 279 }))
    const { body } = await read(await handle(req('/api/switch-account/status')))
    assert.equal(body.current.id, 279)
  })
})

describe('GET /api/switch-account/accounts', () => {
  test('returns only whitelisted fields, drops malformed rows, reports the page size', async () => {
    const { status, body } = await read(await handle(req('/api/switch-account/accounts?type=clients&q=acme&page=2')))
    assert.equal(status, 200)
    assert.equal(body.pageSize, PAGE_SIZE)
    assert.equal(body.page, 2)
    assert.deepEqual(body.results[0], { id: 1502, name: 'ACME Store', clientId: 'acme1', type: 'clients', parentId: null })
    assert.equal(body.results.length, 2)
    assert.ok(!JSON.stringify(body).includes('must-not-leak'))
  })

  test('sends fixed Console parameters', async () => {
    await handle(req('/api/switch-account/accounts?type=groups&q=acme&page=3'))
    const url = new URL(fake.calls.at(-1).url)
    assert.equal(url.origin + url.pathname, 'https://console.azion.com/api/switch-account')
    assert.deepEqual(Object.fromEntries(url.searchParams), { account_type: 'groups', q: 'acme', page: '3', page_size: String(PAGE_SIZE) })
  })

  test('search text cannot inject Console parameters', async () => {
    await handle(req('/api/switch-account/accounts?q=' + encodeURIComponent('x&account_type=brands&page_size=9999')))
    const params = new URL(fake.calls.at(-1).url).searchParams
    assert.equal(params.get('account_type'), 'clients')
    assert.equal(params.get('page_size'), String(PAGE_SIZE))
    assert.equal(params.get('q'), 'x&account_type=brands&page_size=9999')
  })

  for (const [name, query] of [
    ['unknown account type', 'type=admins'],
    ['search over 100 characters', 'q=' + 'a'.repeat(101)],
    ['control characters in search', 'q=a%0Ab'],
    ['DEL character in search', 'q=a%7Fb'],
  ]) {
    test(`400 for ${name}`, async () => {
      assert.equal((await handle(req(`/api/switch-account/accounts?${query}`))).status, 400)
      assert.equal(fake.count(CONSOLE_LIST), 0)
    })
  }

  test('invalid page falls back to 1', async () => {
    const { body } = await read(await handle(req('/api/switch-account/accounts?page=-5')))
    assert.equal(body.page, 1)
  })

  test('Console refusal of a list the user cannot read becomes 403', async () => {
    assert.equal((await handle(req('/api/switch-account/accounts?type=brands', { azsid: GROUP_USER }))).status, 403)
  })

  test('403 for token sessions', async () => {
    assert.equal((await handle(req('/api/switch-account/accounts', { cookie: 'azc_pt=TOKENTOKENTOKEN123' }))).status, 403)
  })
})

describe('GET /api/switch-account/nested (group navigation)', () => {
  test('inside a group: lists the accounts nested under it, whitelisted', async () => {
    const { status, body } = await read(await handle(req('/api/switch-account/nested', { azsid: GROUP_USER })))
    assert.equal(status, 200)
    assert.deepEqual(body.results.map((a) => [a.id, a.type, a.parentId]), [[1502, 'clients', 279], [1503, 'clients', 279]])
    assert.equal(body.count, 2)
    assert.ok(!JSON.stringify(body).includes('must-not-leak'))
    const url = new URL(fake.calls.at(-1).url)
    assert.equal(url.origin + url.pathname, 'https://api.azion.com/v4/iam/accounts')
    assert.deepEqual(Object.fromEntries(url.searchParams), { page: '1', page_size: String(PAGE_SIZE) })
  })

  test('inside a client: nothing nested', async () => {
    const { body } = await read(await handle(req('/api/switch-account/nested')))
    assert.deepEqual(body.results, [])
    assert.equal(body.count, 0)
  })

  test('walks down and up the tree: group -> client -> parent group', async () => {
    await handle(post('/api/switch-account/switch', { id: 1503 }, { azsid: GROUP_USER }))
    let status = (await read(await handle(req('/api/switch-account/status', { azsid: GROUP_USER })))).body
    assert.deepEqual([status.current.id, status.current.parentId], [1503, 279])
    await handle(post('/api/switch-account/switch', { id: status.current.parentId }, { azsid: GROUP_USER }))
    status = (await read(await handle(req('/api/switch-account/status', { azsid: GROUP_USER })))).body
    assert.equal(status.current.id, 279)
    const nested = (await read(await handle(req('/api/switch-account/nested', { azsid: GROUP_USER })))).body
    assert.equal(nested.results.length, 2)
  })

  test('403 for token sessions', async () => {
    assert.equal((await handle(req('/api/switch-account/nested', { cookie: 'azc_pt=TOKENTOKENTOKEN123' }))).status, 403)
  })
})

describe('POST /api/switch-account/switch', () => {
  test('keeps the LAST azsid Console sets, with the kit lifetime, and forwards no other cookie', async () => {
    const { status, body, cookies } = await read(await handle(post('/api/switch-account/switch', { id: 279 })))
    assert.equal(status, 200)
    assert.deepEqual(body, { switched: true, id: 279 })
    const call = fake.calls.at(-1)
    assert.equal(call.url, 'https://console.azion.com/api/switch-account/279')
    assert.equal(call.init.method, 'POST')
    const azsids = cookies.filter((c) => c.startsWith('azsid='))
    assert.deepEqual(azsids, ['azsid=ROTATEDLAST01; Max-Age=28800; Path=/; Secure; HttpOnly; SameSite=Lax'])
    assert.ok(cookies.includes('azsid1=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=Lax'))
    assert.ok(!cookies.some((c) => c.startsWith('csrftoken=')))
    assert.ok(!cookies.some((c) => /Domain=|1209600/.test(c)), 'no Console domain or 14-day lifetime')
  })

  test('works when the runtime has no Headers.getSetCookie', async () => {
    fake.getSetCookie = false
    const { cookies } = await read(await handle(post('/api/switch-account/switch', { id: 279 })))
    assert.equal(cookies[0], 'azsid=ROTATEDLAST01; Max-Age=28800; Path=/; Secure; HttpOnly; SameSite=Lax')
  })

  test('keeps the current session when Console does not rotate it', async () => {
    fake.rotate = false
    const { status, cookies } = await read(await handle(post('/api/switch-account/switch', { id: 279 })))
    assert.equal(status, 200)
    assert.deepEqual(cookies, [])
  })

  for (const [name, headers] of [
    ['another origin', { origin: 'https://evil.example' }],
    ['a cross-site fetch', { origin: APP, 'sec-fetch-site': 'cross-site' }],
    ['a same-site (sibling subdomain) fetch', { origin: APP, 'sec-fetch-site': 'same-site' }],
    ['no origin and no fetch metadata', {}],
    ['a malformed origin', { origin: 'not a url' }],
    ['the null origin', { origin: 'null' }],
  ]) {
    test(`403 for ${name}`, async () => {
      assert.equal((await handle(post('/api/switch-account/switch', { id: 279 }, { headers }))).status, 403)
      assert.equal(fake.calls.length, 0, 'refused before any upstream call')
    })
  }

  test('accepts same-origin fetch metadata without an Origin header', async () => {
    assert.equal((await handle(post('/api/switch-account/switch', { id: 279 }, { headers: { 'sec-fetch-site': 'same-origin' } }))).status, 200)
  })

  test('415 for a non-JSON body', async () => {
    const r = req('/api/switch-account/switch', { method: 'POST', headers: { origin: APP, 'content-type': 'text/plain' }, body: '{"id":279}' })
    assert.equal((await handle(r)).status, 415)
  })

  for (const id of ['42/../../admin', '-1', '1e3', '', null, 1234567890123, [279], { id: 279 }, true]) {
    test(`400 for account id ${JSON.stringify(id)}`, async () => {
      assert.equal((await handle(post('/api/switch-account/switch', { id }))).status, 400)
      assert.ok(!fake.calls.some((c) => c.url.includes('/switch-account/')), 'no Console call')
    })
  }

  test('Console refusal becomes 403', async () => {
    assert.equal((await handle(post('/api/switch-account/switch', { id: 279 }, { azsid: CLIENT }))).status, 403)
  })

  test('GET is not a switch', async () => {
    assert.equal((await handle(req('/api/switch-account/switch'))).status, 404)
  })
})

describe('sign-in answers carry switchAccount; page loads never wait on Console', () => {
  const signIn = (path, body) => req(`/api/auth${path}`, { method: 'POST', azsid: null, headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) })

  test('azsid sign-in into a group: available, current account, flagged as sign-in, kit cookies intact', async () => {
    const { status, body, cookies } = await read(await handle(signIn('/azsid', { azsid: GROUP_USER })))
    assert.equal(status, 200)
    assert.equal(body.authenticated, true)
    assert.equal(body.switchAccount.available, true)
    assert.equal(body.switchAccount.atLogin, true)
    assert.equal(body.switchAccount.current.type, 'groups')
    assert.ok(cookies.some((c) => c.startsWith(`azsid=${GROUP_USER};`)))
    assert.ok(cookies.some((c) => c.startsWith('azc_pt=;')))
  })

  test('the check uses the azsid from the sign-in body, even if the runtime hides response cookies', async () => {
    // A runtime that cannot read Set-Cookie back from a Response: no getSetCookie, and get('set-cookie') is null.
    const { getSetCookie, get } = Headers.prototype
    Headers.prototype.getSetCookie = undefined
    Headers.prototype.get = function (name) {
      return String(name).toLowerCase() === 'set-cookie' ? null : get.call(this, name)
    }
    try {
      const response = await handle(signIn('/azsid', { azsid: STAFF }))
      const body = await response.json()
      assert.equal(body.switchAccount.available, true)
      assert.equal(body.switchAccount.current.id, 1502)
    } finally {
      Headers.prototype.getSetCookie = getSetCookie
      Headers.prototype.get = get
    }
  })

  test('azsid sign-in of a client user: not allowed', async () => {
    const { body } = await read(await handle(signIn('/azsid', { azsid: CLIENT })))
    assert.equal(body.switchAccount.available, false)
    assert.equal(body.switchAccount.reason, 'not_allowed')
  })

  test('Personal token sign-in: console session required, no Console call', async () => {
    const { body } = await read(await handle(signIn('/token', { token: 'TOKENTOKENTOKEN123' })))
    assert.deepEqual(body.switchAccount, { available: false, types: [], current: null, reason: 'console_session_required', atLogin: true })
    assert.equal(fake.count(CONSOLE_LIST), 0)
  })

  test('slow Console does not block sign-in: it fails closed within the budget', async () => {
    fake.hang = true
    const started = Date.now()
    const { status, body } = await read(await handle(signIn('/azsid', { azsid: STAFF })))
    assert.equal(status, 200)
    assert.equal(body.authenticated, true)
    assert.equal(body.switchAccount.available, false)
    assert.equal(body.switchAccount.reason, 'console_unavailable')
    assert.ok(Date.now() - started < 6000)
  })

  test('expired Console session at sign-in is reported as session_expired', async () => {
    fake.listStatus = 302
    const { body } = await read(await handle(signIn('/azsid', { azsid: STAFF })))
    assert.equal(body.switchAccount.reason, 'session_expired')
  })

  test('GET /api/auth/session answers without calling Console or API v4', async () => {
    const { body } = await read(await handle(req('/api/auth/session')))
    assert.equal(body.authenticated, true)
    assert.equal(body.switchAccount, undefined)
    assert.equal(fake.count('https://console.azion.com'), 0)
    assert.equal(fake.count('https://api.azion.com'), 0)
  })

  test('failed sign-in, signed-out session and logout pass through untouched', async () => {
    const failed = await read(await handle(signIn('/azsid', { azsid: 'BADSESSION001' })))
    assert.equal(failed.status, 401)
    assert.equal(failed.body.switchAccount, undefined)
    assert.deepEqual((await read(await handle(req('/api/auth/session', { azsid: null })))).body, { authenticated: false })
    const logout = await read(await handle(req('/api/auth/logout', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' })))
    assert.equal(logout.body.switchAccount, undefined)
  })
})

describe('helpers', () => {
  test('lastAzsid takes the last valid azsid from separate or folded Set-Cookie headers', () => {
    const live = ['azsid=FIRSTVALUE01; Domain=azion.com; Path=/', 'azsid=LASTVALUE001; Expires=Sat, 26 Dec 2026 20:02:13 GMT; Max-Age=1209600']
    assert.equal(lastAzsid({ getSetCookie: () => live }), 'LASTVALUE001')
    const folded = { get: () => live.join(', ') }
    assert.equal(lastAzsid(folded), 'LASTVALUE001')
    assert.equal(lastAzsid({ get: () => 'csrftoken=x, azsid=bad value; Path=/' }), null)
    assert.equal(lastAzsid({ get: () => 'notazsid=GOODVALUE0001; Path=/' }), null)
    assert.equal(lastAzsid({ get: () => null }), null)
  })

  test('publicAccount whitelists fields and rejects bad ids', () => {
    assert.deepEqual(publicAccount(ACCOUNTS[1502]), { id: 1502, name: 'ACME Store', clientId: 'acme1', type: 'clients', parentId: 279 })
    assert.equal(publicAccount({ id: '1;drop' }), null)
    assert.equal(publicAccount({ id: 5, client_id: '<script>' }).clientId, null)
    assert.equal(publicAccount({ id: 5, name: 'x'.repeat(500) }).name.length, 200)
  })
})

test('unknown paths under the prefix answer 404 and other paths are left to the next handler', async () => {
  const { handle: switchHandle } = createSwitchAccount(createCommunityAuth({ userAgent: 'test/1' }))
  assert.equal((await switchHandle(req('/api/switch-account/nope'))).status, 404)
  assert.equal(await switchHandle(req('/api/switch-accountX')), null)
  assert.equal(await switchHandle(req('/api/azion/v4/x')), null)
})
