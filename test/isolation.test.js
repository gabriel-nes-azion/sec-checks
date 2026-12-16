/*
 * Data isolation contract. These tests guard the incident of December 2026: after switching from one customer's
 * Personal token to another's, the page kept showing the first customer. Any change that breaks one of these rules
 * fails `npm test`, and scripts/deploy.sh refuses to deploy.
 */
import { test, describe, beforeEach, afterEach } from 'node:test'
import assert from 'node:assert/strict'
import { createSessionGuard } from '../public/session-guard.js'

const { handle } = await import('../src/functions/main.js')

describe('page: one page serves exactly one session (public/session-guard.js)', () => {
  let log, guard, sids
  beforeEach(() => {
    log = []
    sids = {}
    guard = createSessionGuard({
      currentSid: async (s) => s.sid ?? sids.server ?? null,
      claim: (sid) => log.push(`claim:${sid}`),
      load: async (s) => log.push(`load:${s.user}`),
      signedOut: () => log.push('signed-out'),
      restart: () => log.push('restart'),
    })
  })

  test('switching to another token restarts the page before anything of the new session loads', async () => {
    assert.equal(await guard.onSession({ authenticated: true, sid: 'VIVARA', user: 'vivara' }), 'loaded')
    assert.equal(await guard.onSession({ authenticated: true, sid: 'CEF', user: 'cef' }), 'restart')
    assert.deepEqual(log, ['claim:VIVARA', 'load:vivara', 'restart'], 'the CEF session is never loaded into the Vivara page')
  })

  test('the same user name with another credential still restarts (identity is the sid, not the user)', async () => {
    await guard.onSession({ authenticated: true, sid: 'A', user: 'artur' })
    assert.equal(await guard.onSession({ authenticated: true, sid: 'B', user: 'artur' }), 'restart')
  })

  test('the same session announced again does nothing', async () => {
    await guard.onSession({ authenticated: true, sid: 'A', user: 'x' })
    assert.equal(await guard.onSession({ authenticated: true, sid: 'A', user: 'x' }), 'same')
    assert.deepEqual(log, ['claim:A', 'load:x'])
  })

  test('sign-out after a session restarts; sign-out before any session shows the signed-out page', async () => {
    assert.equal(await guard.onSession({ authenticated: false }), 'signed-out')
    await guard.onSession({ authenticated: true, sid: 'A', user: 'x' })
    assert.equal(await guard.onSession({ authenticated: false }), 'restart')
  })

  test('a session without sid is never loaded (fail closed)', async () => {
    assert.equal(await guard.onSession({ authenticated: true, user: 'x' }), 'signed-out')
    assert.ok(!log.some((l) => l.startsWith('load')))
  })

  test('a session echoed by another tab without sid is checked against the server sid', async () => {
    await guard.onSession({ authenticated: true, sid: 'A', user: 'x' })
    sids.server = 'B'
    assert.equal(await guard.onSession({ authenticated: true, user: 'x' }), 'restart')
  })

  test('another tab claiming the storage for another sid restarts this tab', async () => {
    await guard.onSession({ authenticated: true, sid: 'A', user: 'x' })
    assert.equal(guard.onOwnerChange('A'), 'same')
    assert.equal(guard.onOwnerChange('B'), 'restart')
  })

  test('after a restart every later event is ignored and restart runs once', async () => {
    await guard.onSession({ authenticated: true, sid: 'A', user: 'x' })
    await guard.onSession({ authenticated: true, sid: 'B', user: 'y' })
    assert.equal(await guard.onSession({ authenticated: true, sid: 'C', user: 'z' }), 'ignored')
    guard.restart()
    assert.equal(log.filter((l) => l === 'restart').length, 1)
  })

  test('a sid change while the first session is still resolving its sid never loads the stale one', async () => {
    let release
    const slow = createSessionGuard({
      currentSid: (s) => (s.sid ? s.sid : new Promise((r) => (release = r))),
      claim: (sid) => log.push(`claim:${sid}`),
      load: async (s) => log.push(`load:${s.user}`),
      signedOut: () => log.push('signed-out'),
      restart: () => log.push('restart'),
    })
    const first = slow.onSession({ authenticated: true, user: 'old' })
    await slow.onSession({ authenticated: true, sid: 'NEW', user: 'new' })
    await slow.onSession({ authenticated: false })
    release('OLD')
    await first
    assert.ok(!log.includes('load:old'))
  })
})

describe('Function: no answer of one caller can reach another (src/functions/main.js)', () => {
  const realFetch = globalThis.fetch
  let upstream
  beforeEach(() => {
    upstream = []
    globalThis.fetch = async (url, init = {}) => {
      const h = new Headers(init.headers)
      const who = h.get('authorization') || h.get('cookie') || 'anonymous'
      upstream.push({ url: String(url), who })
      if (String(url).endsWith('/iam/user')) return Response.json({ data: { email: `${who}@x.test`, client_id: 'same' } })
      return Response.json({ results: [{ owner: who }], count: 1 })
    }
  })
  afterEach(() => (globalThis.fetch = realFetch))

  const get = (path, cookie) => handle(new Request(`https://app.test${path}`, { headers: cookie ? { cookie } : {} }))
  const post = (path, body, cookie) =>
    handle(
      new Request(`https://app.test${path}`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin: 'https://app.test', 'sec-fetch-site': 'same-origin', ...(cookie ? { cookie } : {}) },
        body: JSON.stringify(body),
      }),
    )

  const ROUTES = [
    ['GET', '/api/auth/session'],
    ['GET', '/api/azion/workspace/workloads'],
    ['GET', '/api/azion-v3/domains'],
    ['GET', '/api/switch-account/status'],
    ['GET', '/api/probe/external?host=example.com'],
    ['POST', '/api/probe'],
    ['POST', '/api/site-check'],
    ['POST', '/api/surface'],
    ['GET', '/api/does-not-exist'],
  ]

  test('every /api/* answer is no-store, signed in or not, so neither the edge nor the browser can cache it', async () => {
    for (const cookie of [null, 'azc_pt=TOKEN-A-000000000000']) {
      for (const [method, path] of ROUTES) {
        const res = method === 'GET' ? await get(path, cookie) : await post(path, {}, cookie)
        assert.equal(res.headers.get('cache-control'), 'no-store', `${method} ${path} (${cookie ? 'signed in' : 'signed out'})`)
      }
    }
  })

  test('without a credential no data route answers with data or calls upstream as anyone', async () => {
    for (const [method, path] of ROUTES.filter(([, p]) => !p.startsWith('/api/auth') && p !== '/api/does-not-exist')) {
      const res = method === 'GET' ? await get(path) : await post(path, {})
      assert.ok([401, 403, 404].includes(res.status), `${method} ${path} answered ${res.status} without a session`)
    }
    assert.ok(upstream.every((u) => u.who === 'anonymous' || !u.url.includes('api.azion')), 'no upstream call carried a credential')
  })

  test('interleaved callers each reach the Azion API with their own credential only', async () => {
    const calls = await Promise.all(
      Array.from({ length: 20 }, (_, i) => {
        const token = i % 2 ? 'TOKEN-CEF-0000000000000' : 'TOKEN-VIVARA-0000000000'
        return get('/api/azion/workspace/workloads', `azc_pt=${token}`).then(async (r) => ({ token, body: await r.json() }))
      }),
    )
    for (const { token, body } of calls) assert.equal(body.results[0].owner, `Token ${token}`)
  })

  test('two tokens get two sids even for the same user, and the sid follows the cookie', async () => {
    const a = await (await get('/api/auth/session', 'azc_pt=TOKEN-VIVARA-0000000000')).json()
    const b = await (await get('/api/auth/session', 'azc_pt=TOKEN-CEF-0000000000000')).json()
    assert.ok(a.sid && b.sid && a.sid !== b.sid)
  })
})
