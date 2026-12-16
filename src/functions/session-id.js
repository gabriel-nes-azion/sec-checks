import { COOKIES, readCookies } from './community-auth.js'

/*
 * Session fingerprint. Every authenticated answer of /api/auth/* gains sid: a hash of the credential that signs the
 * caller in (Personal token, Console azsid or refresh token). The cookies are HttpOnly, so the page cannot see the
 * credential itself; sid is how it tells one session from another. The page serves exactly one sid: when the sid
 * changes (another token, sign-out, account switch, sign-in in another tab) it forgets every saved result and reloads,
 * so nothing loaded or saved under one credential is ever shown under another.
 */

// Same order as the kit resolves the session: token, then azsid, then refresh token.
const ORDER = [COOKIES.token, COOKIES.azsid, COOKIES.refresh]
const CHUNKS = 3

async function fingerprint(name, value) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`sec-assessment:${name}:${value}`))
  return [...new Uint8Array(digest)]
    .slice(0, 16)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')
}

function setCookieLines(headers) {
  if (typeof headers.getSetCookie === 'function') return headers.getSetCookie()
  const folded = headers.get('set-cookie')
  return folded ? folded.split(/,(?=\s*[A-Za-z0-9_-]+=)/) : []
}

/** The credential a sign-in answer sets (name and first chunk), or null. */
export function credentialFromSetCookie(headers) {
  const set = new Map()
  for (const line of setCookieLines(headers)) {
    const match = /^\s*([^=;\s]+)=([^;]*)/.exec(line)
    if (!match) continue
    const maxAge = /;\s*max-age=(-?\d+)/i.exec(line)
    if (match[2] && !(maxAge && Number(maxAge[1]) <= 0)) set.set(match[1], match[2])
  }
  for (const name of ORDER) if (set.has(name)) return { name, value: set.get(name) }
  return null
}

/** The credential the request carries (name and full value across chunks), or null. */
export function credentialFromRequest(request) {
  const cookies = readCookies(request)
  for (const name of ORDER) {
    let value = cookies.get(name) || ''
    for (let i = 1; i < CHUNKS && cookies.has(`${name}${i}`); i++) value += cookies.get(`${name}${i}`)
    if (value) return { name, value }
  }
  return null
}

/** Wraps the auth handler so every authenticated JSON answer carries sid. */
export function withSessionId(handle) {
  return async function (request) {
    const response = await handle(request)
    if (!response || !(response.headers.get('content-type') || '').includes('application/json')) return response
    const body = await response
      .clone()
      .json()
      .catch(() => null)
    if (!body || body.authenticated !== true) return response
    // A sign-in answer sets the new credential; /session reads the one the request carries. The new one wins.
    const credential = credentialFromSetCookie(response.headers) || credentialFromRequest(request)
    if (!credential) return response
    // Only the first chunk of a set cookie is visible here, so the request side hashes the same span.
    const value = credential.value.slice(0, 3800)
    const headers = new Headers()
    for (const [name, v] of response.headers) if (name.toLowerCase() !== 'set-cookie') headers.set(name, v)
    for (const line of setCookieLines(response.headers)) headers.append('set-cookie', line)
    return new Response(JSON.stringify({ ...body, sid: await fingerprint(credential.name, value) }), { status: response.status, headers })
  }
}
