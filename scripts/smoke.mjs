// Post-deploy check of the live app, run by scripts/deploy.sh. Usage: node scripts/smoke.mjs <host>
// Exit 2: a data isolation rule is broken on the live app (deploy.sh then deactivates the domain).
// Exit 1: the live app is not the code that was tested yet (propagation still running after the retries).
import { readFile } from 'node:fs/promises'
import { createHash } from 'node:crypto'

const host = process.argv[2]
if (!host) {
  console.error('usage: node scripts/smoke.mjs <host>')
  process.exit(1)
}
const base = `https://${host}`
const sha = (buf) => createHash('sha256').update(buf).digest('hex')
const sleep = (ms) => new Promise((r) => setTimeout(r, ms))

// Signed-out calls: each must refuse with no-store, never answer data.
const DATA_ROUTES = [
  ['GET', '/api/azion/workspace/workloads'],
  ['GET', '/api/azion/iam/account'],
  ['GET', '/api/azion-v3/domains'],
  ['POST', '/api/probe'],
  ['POST', '/api/site-check'],
  ['POST', '/api/surface'],
]

async function call(method, path) {
  const init = { method, headers: { accept: 'application/json', origin: base, 'sec-fetch-site': 'same-origin' }, redirect: 'manual' }
  if (method === 'POST') Object.assign(init, { body: '{}', headers: { ...init.headers, 'content-type': 'application/json' } })
  // A unique query string keeps the edge from answering from a cached copy of an earlier call.
  const res = await fetch(`${base}${path}${path.includes('?') ? '&' : '?'}smoke=${Date.now()}`, init)
  return { status: res.status, cache: res.headers.get('cache-control'), body: await res.text() }
}

async function isolation() {
  const broken = []
  const session = await call('GET', '/api/auth/session')
  if (session.cache !== 'no-store') broken.push(`/api/auth/session cache-control is "${session.cache}", expected no-store`)
  if (!/"authenticated":false/.test(session.body)) broken.push(`/api/auth/session without cookies answered ${session.body.slice(0, 120)}`)
  for (const [method, path] of DATA_ROUTES) {
    const r = await call(method, path)
    if (r.cache !== 'no-store') broken.push(`${method} ${path} cache-control is "${r.cache}", expected no-store`)
    if (r.status < 400) broken.push(`${method} ${path} answered ${r.status} without a session: ${r.body.slice(0, 120)}`)
  }
  return broken
}

// The live page must be the code that passed the tests: same bytes as public/ for the files that hold the guard.
async function sameCode() {
  const diff = []
  for (const file of ['app.js', 'store.js', 'session-guard.js']) {
    const local = sha(await readFile(new URL(`../public/${file}`, import.meta.url)))
    const res = await fetch(`${base}/${file}?smoke=${Date.now()}`)
    const live = res.ok ? sha(Buffer.from(await res.arrayBuffer())) : `HTTP ${res.status}`
    if (live !== local) diff.push(`${file}: live ${live.slice(0, 12)} != tested ${local.slice(0, 12)}`)
  }
  return diff
}

const broken = await isolation()
if (broken.length) {
  console.error('\n✗ DATA ISOLATION BROKEN ON THE LIVE APP:\n  ' + broken.join('\n  '))
  process.exit(2)
}
console.log('✓ isolation: every signed-out /api/* call refused with no-store')

for (let attempt = 1; attempt <= 12; attempt++) {
  const diff = await sameCode()
  if (!diff.length) {
    console.log('✓ live page is the tested code (app.js, store.js, session-guard.js)')
    process.exit(0)
  }
  if (attempt === 12) {
    console.error('✗ live page still differs from the tested code after 3 minutes:\n  ' + diff.join('\n  '))
    process.exit(1)
  }
  await sleep(15000)
}
