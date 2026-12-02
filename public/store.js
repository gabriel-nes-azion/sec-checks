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

/** Scopes saved results to the signed-in account, so switching accounts never mixes reports. */
export function useAccount(user) {
  accountKey = `${PREFIX}.${user?.clientId || user?.email || 'anonymous'}`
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

export function clearAll() {
  try {
    localStorage.removeItem(accountKey)
  } catch {}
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
