import { test } from 'node:test'
import assert from 'node:assert/strict'
import { withSessionId, credentialFromSetCookie, credentialFromRequest } from '../src/functions/session-id.js'

const json = (body, cookies = []) => {
  const headers = new Headers({ 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' })
  for (const c of cookies) headers.append('set-cookie', c)
  return new Response(JSON.stringify(body), { headers })
}
const req = (cookie = '') => new Request('https://app.test/api/auth/session', { headers: cookie ? { cookie } : {} })
const line = (name, value, maxAge = 28800) => `${name}=${value}; Max-Age=${maxAge}; Path=/; Secure; HttpOnly; SameSite=Lax`

test('two different tokens get different sids, the same token the same sid', async () => {
  const handle = withSessionId(async () => json({ authenticated: true, method: 'token', user: { name: 'Ana' } }))
  const a1 = await (await handle(req('azc_pt=TOKEN-VIVARA'))).json()
  const a2 = await (await handle(req('azc_pt=TOKEN-VIVARA'))).json()
  const b = await (await handle(req('azc_pt=TOKEN-CEF'))).json()
  assert.match(a1.sid, /^[0-9a-f]{32}$/)
  assert.equal(a1.sid, a2.sid)
  assert.notEqual(a1.sid, b.sid)
})

test('a sign-in answer is fingerprinted by the credential it sets, not the old one in the request', async () => {
  const cookies = [line('azc_pt', 'TOKEN-CEF'), line('azc_pt1', '', 0), line('azsid', '', 0), line('azc_rt', '', 0)]
  const signIn = withSessionId(async () => json({ authenticated: true, method: 'token', user: {} }, cookies))
  const res = await signIn(req('azc_pt=TOKEN-VIVARA'))
  const fromSignIn = (await res.json()).sid
  const session = withSessionId(async () => json({ authenticated: true, method: 'token', user: {} }))
  assert.equal(fromSignIn, (await (await session(req('azc_pt=TOKEN-CEF'))).json()).sid, 'matches the next /session')
  assert.equal(res.headers.getSetCookie().length, 4, 'every set-cookie line is kept')
})

test('the credential order matches the kit: token, then azsid, then refresh token', () => {
  assert.deepEqual(credentialFromRequest(req('azc_rt=R; azsid=S; azc_pt=T')), { name: 'azc_pt', value: 'T' })
  assert.deepEqual(credentialFromRequest(req('azc_rt=R; azsid=S')), { name: 'azsid', value: 'S' })
  assert.deepEqual(credentialFromRequest(req('azc_rt=R1; azc_rt1=R2')), { name: 'azc_rt', value: 'R1R2' })
  assert.equal(credentialFromRequest(req('other=x')), null)
  const h = new Headers()
  h.append('set-cookie', line('azc_pt', '', 0))
  h.append('set-cookie', line('azsid', 'NEW'))
  assert.deepEqual(credentialFromSetCookie(h), { name: 'azsid', value: 'NEW' })
})

test('signed-out and error answers pass through untouched', async () => {
  const out = json({ authenticated: false })
  assert.equal(await withSessionId(async () => out)(req()), out)
  assert.equal(await withSessionId(async () => null)(req()), null)
  const anon = await withSessionId(async () => json({ authenticated: true }))(req())
  assert.equal((await anon.json()).sid, undefined, 'no credential, no sid')
})
