const PREFIX = 'sec-checks.v1'
const MAX_SCANS = 30
const SETTINGS_KEY = `${PREFIX}.settings`

let accountKey = `${PREFIX}.anonymous`

function read(key, fallback) {
  try {
    const raw = localStorage.getItem(key)
    return raw ? JSON.parse(raw) : fallback
  } catch {
    return fallback
  }
}

function write(key, value) {
  try {
    localStorage.setItem(key, JSON.stringify(value))
    return true
  } catch {
    return false
  }
}

const OWNER_KEY = `${PREFIX}.owner`

/**
 * Binds the saved results to one session. sid is the credential fingerprint the Function answers with the session.
 * Results saved under any other sid (another token, another user, a session from before this guard) are deleted
 * before anything reads them. Returns true when results from another session were found and deleted.
 */
export function claim(sid) {
  let current = null
  try {
    current = localStorage.getItem(OWNER_KEY)
  } catch {}
  if (current === sid) return false
  const hadOther = hasSavedResults()
  forgetAll()
  try {
    localStorage.setItem(OWNER_KEY, sid)
  } catch {}
  return hadOther
}

/** The sid the saved results belong to, or null. */
export function owner() {
  try {
    return localStorage.getItem(OWNER_KEY)
  } catch {
    return null
  }
}

export const OWNER_STORAGE_KEY = OWNER_KEY

function hasSavedResults() {
  try {
    for (let i = 0; i < localStorage.length; i++) {
      const key = localStorage.key(i)
      if (key && key.startsWith(`${PREFIX}.`) && key !== SETTINGS_KEY && key !== OWNER_KEY) return true
    }
  } catch {}
  return false
}

/**
 * Scopes saved results to the account the session is in, so switching accounts never mixes reports.
 * account is the current account ({ id }) from API v4 /iam/account. Without an account (API unavailable) nothing is
 * kept across page loads: results go to a key that forgetAll clears on the next session change, and no name, email or
 * client_id is ever used as a key, because those can repeat across accounts.
 */
export function useAccount(_user, account = null) {
  accountKey = account?.id != null ? `${PREFIX}.account.${account.id}` : `${PREFIX}.unresolved`
  return accountKey
}

export function loadAll() {
  return read(accountKey, { targets: {} })
}

export function targetHistory(id) {
  return loadAll().targets[id] || null
}

export function saveScan(workload, scan) {
  const data = loadAll()
  const entry = data.targets[workload.id] || { id: workload.id, scans: [] }
  entry.name = workload.name
  entry.domains = scan.links?.domains || entry.domains || []
  entry.scans = [...entry.scans, scan].slice(-MAX_SCANS)
  data.targets[workload.id] = entry
  if (!write(accountKey, data)) {
    entry.scans = entry.scans.slice(-5)
    write(accountKey, data)
  }
  return entry
}

/** The user's choice for a workload: true (static only), false (dynamic) or null (not set, use the name guess). */
export function staticChoice(id) {
  const value = loadAll().static?.[id]
  return typeof value === 'boolean' ? value : null
}

export function setStaticChoice(id, value) {
  const data = loadAll()
  data.static = { ...(data.static || {}) }
  if (typeof value === 'boolean') data.static[id] = value
  else delete data.static[id]
  write(accountKey, data)
}

/** Account-wide scans (Data Stream, DNSSEC, unused resources), kept apart from the workload targets. */
export function accountHistory() {
  return loadAll().account || null
}

export function saveAccountScan(scan) {
  const data = loadAll()
  const entry = data.account || { id: 'account', name: 'Account', scans: [] }
  entry.scans = [...entry.scans, scan].slice(-MAX_SCANS)
  data.account = entry
  write(accountKey, data)
  return entry
}

export function clearAll() {
  try {
    localStorage.removeItem(accountKey)
  } catch {}
}

/**
 * Deletes the saved results of every account from this browser, keeping only the settings. Called whenever there is
 * no session (sign-out, expired session, page opened signed out), so the next person on a shared computer finds nothing.
 */
export function forgetAll() {
  try {
    const keys = []
    for (let i = 0; i < localStorage.length; i++) {
      const key = localStorage.key(i)
      if (key && key.startsWith(`${PREFIX}.`) && key !== SETTINGS_KEY) keys.push(key)
    }
    for (const key of keys) localStorage.removeItem(key)
  } catch {}
  accountKey = `${PREFIX}.anonymous`
}

export function loadSettings() {
  return { external: true, ...read(SETTINGS_KEY, {}) }
}

export function saveSettings(settings) {
  write(SETTINGS_KEY, settings)
}

/** Compares the open risks of two scans by finding key. */
export function diffScans(previous, current) {
  const open = (scan) => new Map((scan?.findings || []).filter((f) => f.status === 'fail').map((f) => [f.key, f]))
  const before = open(previous)
  const after = open(current)
  return {
    added: [...after.values()].filter((f) => !before.has(f.key)),
    resolved: [...before.values()].filter((f) => !after.has(f.key)),
    persisting: [...after.values()].filter((f) => before.has(f.key)),
  }
}
