import { getOne, getOptional, getAll, getAllOptional, startProbe, probeResult } from './api.js'

export const SEVERITIES = ['critical', 'high', 'medium', 'low']
export const WEIGHTS = { critical: 25, high: 10, medium: 5, low: 2 }

const EXCEPTIONS_MEDIUM = 10
const EXCEPTIONS_HIGH = 25
const PROBE_POLLS = 8
const PROBE_INTERVAL_MS = 2500

/** Every risk the scanner reports, keyed by check id. Severity may be overridden per finding. */
export const CHECKS = {
  'ORG-REACH': {
    control: 'Origin Shield',
    severity: 'critical',
    title: 'Origin reachable directly from the Internet',
    pass: 'Origin refuses connections from outside Azion',
    recommendation:
      'Allow on the origin firewall only the IPv4 and IPv6 prefixes of the Azion Origin Shield network list and deny every other source. Apply the same rule to security groups, network ACLs and load balancers, and remove old rules that allow public access.',
  },
  'ORG-SHIELD': {
    control: 'Origin Shield',
    severity: 'high',
    title: 'Origin Shield disabled on the connector',
    pass: 'Origin Shield enabled on the connector',
    recommendation:
      'Enable the Origin Shield module on the connector, then restrict the origin firewall to its prefixes. Enabling the module alone does not block direct access to the origin.',
  },
  'ORG-ACL': {
    control: 'Origin Shield',
    severity: 'medium',
    title: 'Origin IP ACL disabled in Origin Shield',
    pass: 'Origin IP ACL enabled in Origin Shield',
    recommendation:
      'Enable the Origin IP ACL and automate the allowlist sync with the Azion Origin Shield network list through the API or CLI, including IPv6 prefixes. Do not rely on manual updates after an email notice.',
  },
  'ORG-HTTP': {
    control: 'Origin Shield',
    severity: 'medium',
    title: 'Traffic to the origin may use plain HTTP',
    pass: 'Traffic to the origin uses HTTPS only',
    recommendation: 'Set the transport policy to force HTTPS (connectors) or the origin protocol policy to HTTPS (origins) and close the plain HTTP port on the origin.',
  },
  'FW-MISSING': {
    control: 'Firewall',
    severity: 'critical',
    title: 'No firewall attached to the workload',
    pass: 'Firewall attached to the workload',
    recommendation: 'Attach a Firewall to the workload deployment with WAF in Blocking, rate limiting and Bot Manager rules.',
  },
  'FW-INACTIVE': {
    control: 'Firewall',
    severity: 'critical',
    title: 'Firewall is inactive',
    pass: 'Firewall is active',
    recommendation: 'Activate the Firewall so its rules run for every request.',
  },
  'FW-RATE': {
    control: 'Firewall',
    severity: 'high',
    title: 'No rate limiting rule',
    pass: 'Rate limiting applied',
    recommendation: 'Add Firewall rules with Set Rate Limit on sensitive endpoints such as login, sign-up, password recovery, search, checkout and public APIs.',
  },
  'FW-NETPROT': {
    control: 'Firewall',
    severity: 'medium',
    title: 'Network Protection module disabled',
    pass: 'Network Protection module enabled',
    recommendation: 'Enable the Network Protection module to evaluate network lists, geolocation and known sources before the request reaches the application.',
  },
  'FW-NETLIST': {
    control: 'Firewall',
    severity: 'low',
    title: 'No network list blocks traffic',
    pass: 'Network lists used to block traffic',
    recommendation: 'Centralize threat intelligence indicators in Network Lists and use them in Deny or Drop rules.',
  },
  'WAF-MODULE': {
    control: 'WAF',
    severity: 'critical',
    title: 'WAF module disabled on the firewall',
    pass: 'WAF module enabled on the firewall',
    recommendation: 'Enable the WAF module on the Firewall. Without it, Set WAF behaviors do not inspect requests.',
  },
  'WAF-NONE': {
    control: 'WAF',
    severity: 'critical',
    title: 'No active rule applies a WAF',
    pass: 'WAF applied by an active rule',
    recommendation: 'Associate a WAF rule set with the Firewall rules that protect the application paths. Start in Logging, calibrate and move to Blocking.',
  },
  'WAF-MODE': {
    control: 'WAF',
    severity: 'critical',
    title: 'WAF not in Blocking mode',
    pass: 'WAF in Blocking mode',
    recommendation:
      'Logging only records threats and lets requests reach the application. After at least three days without false positives on legitimate traffic, switch the Set WAF behavior to Blocking.',
  },
  'WAF-SCOPE': {
    control: 'WAF',
    severity: 'medium',
    title: 'WAF does not cover every path',
    pass: 'WAF covers every path',
    recommendation:
      'Apply the WAF to every path that receives user-controlled data. Excluding traditional static files (images, fonts, CSS, JS) is fine, but extensions served by handlers or services, such as .ashx, .asmx and .svc in ASP.NET, must stay under inspection. Do not leave admin endpoints or APIs out of inspection without a technical reason.',
  },
  'WAF-EXC-COUNT': {
    control: 'WAF',
    severity: 'medium',
    title: 'High number of WAF exceptions',
    pass: 'WAF exceptions within the expected volume',
    recommendation: 'Review every exception. Keep only specific, documented exceptions and remove the ones created during calibration that are no longer needed.',
  },
  'WAF-EXC-BROAD': {
    control: 'WAF',
    severity: 'high',
    title: 'Broad WAF exception',
    pass: 'No broad WAF exceptions',
    recommendation: 'Replace exceptions that cover every rule or every path with exceptions scoped to one rule, one path and the specific field that caused the false positive.',
  },
  'WAF-SENS': {
    control: 'WAF',
    severity: 'medium',
    title: 'Lowest WAF sensitivity on threat families',
    pass: 'WAF sensitivity above the lowest level',
    recommendation: 'Raise the sensitivity of the threat families set to the lowest level, using the profile of the application and the false positives seen in Logging.',
  },
  'BOT-NONE': {
    control: 'Bot Manager',
    severity: 'high',
    title: 'Bot Manager not detected',
    pass: 'Bot Manager running on the firewall',
    recommendation:
      'Install Bot Manager and run it from Firewall rules on critical endpoints (login, sign-up, password recovery, search, checkout, public APIs) with block actions for malicious bots.',
  },
  'TLS-MIN': {
    control: 'TLS',
    severity: 'medium',
    title: 'Minimum TLS version below 1.2',
    pass: 'Minimum TLS version is 1.2 or higher',
    recommendation: 'Set the workload minimum TLS version to TLS 1.2 or TLS 1.3.',
  },
  'TLS-REDIRECT': {
    control: 'TLS',
    severity: 'medium',
    title: 'HTTP accepted without redirect to HTTPS',
    pass: 'HTTP redirected to HTTPS',
    recommendation: 'Add an Application rule with Redirect HTTP to HTTPS, or remove the HTTP ports from the workload.',
  },
  'WL-DOMAIN': {
    control: 'Attack surface',
    severity: 'low',
    title: 'Default workload domain also serves the application',
    pass: 'Default workload domain access disabled',
    recommendation: 'Disable access through the default workload domain when custom domains are configured, to reduce the surface discovered by reconnaissance.',
  },
  'SCAN-ERROR': {
    control: 'Scan',
    severity: 'low',
    title: 'Check could not run',
    pass: 'Check ran',
    recommendation: 'Scan again. If the error persists, check that the signed-in user can read this resource.',
  },
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))

function memo(cache, key, fn) {
  if (!cache.has(key)) cache.set(key, fn().catch((error) => (cache.delete(key), Promise.reject(error))))
  return cache.get(key)
}

function idOf(value) {
  if (value == null) return null
  if (typeof value === 'object') return value.id ?? null
  return value
}

export function workloadDomains(w) {
  const list = [].concat(w.domains || [], w.alternate_domains || [])
  return list.map((d) => (typeof d === 'string' ? d : d?.domain || d?.name)).filter(Boolean)
}

function activeRules(rules) {
  return (rules || []).filter((r) => r.active !== false).sort((a, b) => (a.order ?? 0) - (b.order ?? 0))
}

function behaviorsOf(rules, ...types) {
  const out = []
  for (const rule of rules) for (const b of rule.behaviors || []) if (types.includes(b?.type)) out.push({ rule, behavior: b })
  return out
}

function conditions(rule) {
  const groups = Array.isArray(rule.criteria) ? rule.criteria : []
  return groups.map((g) => (Array.isArray(g) ? g : [g]))
}

const URI_VARIABLES = /\$\{?(uri|request_uri|request)\}?/
const EXTENSION_GROUP = /\\\.\((?:\?:)?([\w|]+)\)/
const STATIC_EXTENSIONS = new Set(['css', 'js', 'mjs', 'map', 'png', 'jpg', 'jpeg', 'gif', 'ico', 'svg', 'webp', 'avif', 'bmp', 'woff', 'woff2', 'ttf', 'otf', 'eot', 'swf', 'mp4', 'webm', 'mp3'])

function isBroadCondition(c) {
  if (!c) return true
  if (c.operator === 'exists') return true
  if (!URI_VARIABLES.test(c.variable || '')) return false
  const arg = String(c.argument ?? '').trim()
  if (c.operator === 'starts_with') return arg === '/' || arg === ''
  if (c.operator === 'matches') return ['', '.*', '^/', '/', '^/.*', '^.*$', '.+', '^/.*$'].includes(arg)
  return false
}

/** Extensions a URI condition keeps out of the rule, from a does_not_match pattern like \.(png|css|js)$. */
function excludedExtensions(c) {
  if (c?.operator !== 'does_not_match' || !URI_VARIABLES.test(c.variable || '')) return []
  const match = String(c.argument ?? '').match(EXTENSION_GROUP)
  return match ? match[1].toLowerCase().split('|').filter(Boolean) : []
}

function isStaticExclusion(c) {
  const extensions = excludedExtensions(c)
  return extensions.length > 0 && extensions.every((e) => STATIC_EXTENSIONS.has(e))
}

function isCatchAll(rule) {
  const groups = conditions(rule)
  return groups.length === 0 || groups.some((group) => group.every((c) => isBroadCondition(c) || isStaticExclusion(c)))
}

function nonStaticExclusions(rules) {
  const extensions = rules.flatMap((rule) => conditions(rule).flat().flatMap(excludedExtensions))
  return [...new Set(extensions.filter((e) => !STATIC_EXTENSIONS.has(e)))]
}

function describeCriteria(rule) {
  return conditions(rule)
    .map((group) => group.map((c) => `${c.variable} ${c.operator}${c.argument != null ? ` ${c.argument}` : ''}`).join(' and '))
    .join(' or ')
}

function usesNetworkList(rule) {
  return conditions(rule).some((group) => group.some((c) => /network/.test(c.variable || '') && /in_list/.test(c.operator || '')))
}

function isBroadException(e) {
  if (e.active === false) return false
  const ruleId = e.rule_id ?? e.ruleId
  const path = String(e.path ?? e.uri ?? '').trim()
  const conds = e.conditions ?? e.matches_on ?? []
  if (Number(ruleId) === 0) return true
  if ((!path || ['/', '.*', '^/', '^/.*', '/*'].includes(path)) && (!Array.isArray(conds) || conds.length === 0)) return true
  return false
}

function finding(id, resource, extra = {}) {
  const check = CHECKS[id]
  const status = extra.status || 'fail'
  return {
    key: `${id}|${resource.type}:${resource.id}${extra.suffix ? `:${extra.suffix}` : ''}`,
    id,
    control: check.control,
    severity: extra.severity || check.severity,
    status,
    title: extra.title || (status === 'pass' ? check.pass : check.title),
    detail: extra.detail || '',
    evidence: extra.evidence || [],
    recommendation: check.recommendation,
    resource,
  }
}

const pass = (id, resource, extra = {}) => finding(id, resource, { ...extra, status: 'pass' })
const check = (failed, id, resource, extra = {}) => (failed ? finding(id, resource, extra) : pass(id, resource, extra.passExtra || {}))

/** Score is the severity-weighted share of evaluated checks that passed, so each fix moves it. */
export function summarize(findings) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, pass: 0, inconclusive: 0 }
  let passed = 0
  let evaluated = 0
  for (const f of findings) {
    if (f.status === 'inconclusive') {
      counts.inconclusive++
      continue
    }
    const weight = WEIGHTS[f.severity] || 0
    evaluated += weight
    if (f.status === 'pass') {
      counts.pass++
      passed += weight
    } else counts[f.severity]++
  }
  return { counts, score: evaluated ? Math.round((passed / evaluated) * 100) : 100 }
}

function brief(f) {
  return { status: f.status, severity: f.severity, title: f.title, resource: f.resource.name }
}

function directText(direct) {
  if (!direct) return 'not tested'
  if (direct.reachable) return direct.status ? `reachable (HTTP ${direct.status})` : `reachable (${direct.reason})`
  return `not reachable (${direct.reason || 'error'})`
}

function externalText(ext, enabled) {
  if (!enabled) return 'external probe disabled'
  if (!ext) return 'not tested'
  if (ext.error) return `failed: ${ext.error}`
  const nodes = ext.nodes || []
  const open = nodes.filter((n) => n.state === 'open').length
  const closed = nodes.filter((n) => n.state === 'closed').length
  if (open) return `reachable from ${open}/${nodes.length} nodes`
  if (nodes.length && closed === nodes.length) return `blocked on ${nodes.length}/${nodes.length} nodes`
  return 'did not finish'
}

/**
 * Creates a scanner that shares API lookups and origin probes across the workloads of one scan run.
 * scanWorkload(workload, emit) reports progress as { type: 'step', id, label, status, results?, error? } and { type: 'log', id, key, text }.
 */
export function createScanner({ external = true } = {}) {
  const cache = new Map()
  const probes = new Map()

  const waf = (id) => memo(cache, `waf:${id}`, () => getOne(`/v4/workspace/wafs/${id}`))
  const wafExceptions = (id) => memo(cache, `wafexc:${id}`, () => getAllOptional(`/v4/workspace/wafs/${id}/exceptions`))
  const connector = (id) => memo(cache, `conn:${id}`, () => getOptional(`/v4/workspace/connectors/${id}`))
  const fn = (id) => memo(cache, `fn:${id}`, () => getOptional(`/v4/workspace/functions/${id}`))
  const v3Origins = (appId) => memo(cache, `v3org:${appId}`, () => getAllOptional(`/v3/edge_applications/${appId}/origins`))

  function probe(key, input, log) {
    if (probes.has(key)) log('Reusing the probe already run in this scan for another workload', 'reuse')
    else probes.set(key, runProbe(input, log).catch((error) => (probes.delete(key), Promise.reject(error))))
    return probes.get(key)
  }

  async function runProbe(input, log) {
    log(external ? 'Connecting from Azion and starting check-host.net TCP checks' : 'Connecting from Azion (external probe disabled)', 'start')
    const started = await startProbe({ ...input, external })
    const targets = started.targets || []
    if (started.skipped) log(`${started.skipped} Azion-hosted address skipped`, 'skipped')
    if (!targets.length) log('No probeable HTTP address', 'none')
    for (const t of targets) log(`${t.url} from Azion: ${directText(t.direct)}`, `direct:${t.url}`)
    for (const target of targets) {
      const key = `ext:${target.url}`
      if (!target.external?.requestId) {
        log(`${target.url} from check-host.net: ${externalText(target.external, external)}`, key)
        continue
      }
      const total = Object.keys(target.external.nodes || {}).length
      let result = null
      for (let i = 0; i < PROBE_POLLS; i++) {
        await sleep(PROBE_INTERVAL_MS)
        result = await probeResult(target.external.requestId).catch((error) => ({ error: error.message }))
        if (result.error || result.done) break
        const answered = (result.nodes || []).filter((n) => n.state !== 'pending').length
        log(`${target.url} from check-host.net: ${answered}/${total} nodes answered`, key)
      }
      target.external = { ...target.external, ...result }
      log(`${target.url} from check-host.net: ${externalText(target.external, external)}`, key)
    }
    return { ...started, targets }
  }

  function probeVerdict(resource, result) {
    const evidence = []
    let reachable = 0
    let blocked = 0
    for (const t of result.targets) {
      const nodes = t.external?.nodes || []
      const open = nodes.filter((n) => n.state === 'open').length
      const closed = nodes.filter((n) => n.state === 'closed').length
      evidence.push(`${t.url}: from Azion ${directText(t.direct)}, from check-host.net ${externalText(t.external, external)}`)
      if (open) reachable++
      else if (nodes.length && closed === nodes.length && t.direct?.reachable) blocked++
    }
    if (!result.targets.length) {
      return finding('ORG-REACH', resource, { status: 'inconclusive', title: 'Origin not probed', detail: 'No probeable HTTP address (Azion-hosted or storage origin).', evidence })
    }
    if (reachable) return finding('ORG-REACH', resource, { detail: `${reachable} of ${result.targets.length} origin endpoints accept connections from outside Azion.`, evidence })
    if (blocked === result.targets.length) return pass('ORG-REACH', resource, { detail: 'Reachable from Azion and blocked from public Internet nodes.', evidence })
    return finding('ORG-REACH', resource, {
      status: 'inconclusive',
      title: 'Origin probe inconclusive',
      detail: 'The origin did not answer from outside Azion, but the Azion-side test did not confirm it is up either. Check that the origin is online.',
      evidence,
    })
  }

  async function currentDeployment(workload) {
    const list = (await getAllOptional(`/v4/workspace/workloads/${workload.id}/deployments`)) || workload.deployments || []
    return list.find((d) => d.current && d.active !== false) || list.find((d) => d.active !== false) || list[0] || null
  }

  /** Runs every check on one workload and returns { findings, summary, links }. */
  async function scanWorkload(workload, emit = () => {}) {
    const findings = []
    const wlRes = { type: 'workload', id: workload.id, name: workload.name }
    let seq = 0

    async function step(label, run) {
      const id = ++seq
      const before = findings.length
      emit({ type: 'step', id, label, status: 'running' })
      const log = (text, key) => emit({ type: 'log', id, key: key || `${Date.now()}:${Math.random()}`, text })
      try {
        const out = await run(log)
        emit({ type: 'step', id, label, status: 'done', results: findings.slice(before).map(brief) })
        return out
      } catch (error) {
        emit({ type: 'step', id, label, status: 'error', error: error.message })
        if (error.sessionExpired) throw error
        findings.push(finding('SCAN-ERROR', { type: 'step', id: label, name: label }, { status: 'inconclusive', title: `${label} could not run`, detail: error.message }))
        return undefined
      }
    }

    const detail =
      (await step('Workload settings', async (log) => {
        const d = (await getOptional(`/v4/workspace/workloads/${workload.id}`)) || workload
        const minimum = d.tls?.minimum_version
        log(`Minimum TLS: ${minimum || 'not reported'} · HTTP ports: ${(d.protocols?.http?.http_ports || []).join(', ') || 'none'}`)
        if (minimum) findings.push(check(['tls_1_0', 'tls_1_1'].includes(minimum), 'TLS-MIN', wlRes, { detail: `Minimum version: ${minimum}.` }))
        if (workloadDomains(d).length && typeof d.workload_domain_allow_access === 'boolean') {
          findings.push(check(d.workload_domain_allow_access, 'WL-DOMAIN', wlRes, { detail: d.workload_domain ? `Default domain: ${d.workload_domain}.` : '' }))
        }
        return d
      })) || workload
    const domains = workloadDomains(detail)

    const { appId = null, fwId = null } =
      (await step('Deployment', async (log) => {
        const deployment = await currentDeployment(detail)
        const attrs = deployment?.strategy?.attributes || {}
        const links = { appId: idOf(attrs.application), fwId: idOf(attrs.firewall) }
        log(`Application: ${links.appId ?? 'none'} · Firewall: ${links.fwId ?? 'none'}`)
        if (links.fwId == null) {
          findings.push(finding('FW-MISSING', wlRes))
          for (const id of ['WAF-NONE', 'BOT-NONE', 'FW-RATE']) findings.push(finding(id, wlRes, { detail: 'The workload has no firewall.' }))
        } else findings.push(pass('FW-MISSING', wlRes))
        return links
      })) || {}

    if (fwId != null) {
      const fwRes = { type: 'firewall', id: fwId, name: `Firewall #${fwId}` }

      await step('Firewall modules', async (log) => {
        const fw = await getOne(`/v4/workspace/firewalls/${fwId}`)
        fwRes.name = fw?.name || fwRes.name
        const modules = fw?.modules || {}
        const onOff = (v) => (v === false ? 'off' : 'on')
        log(`${fwRes.name}: firewall ${onOff(fw?.active)} · WAF module ${onOff(modules.waf?.enabled)} · Network Protection ${onOff(modules.network_protection?.enabled)}`)
        findings.push(check(fw?.active === false, 'FW-INACTIVE', fwRes))
        findings.push(check(modules.network_protection?.enabled === false, 'FW-NETPROT', fwRes))
        findings.push(check(modules.waf?.enabled === false, 'WAF-MODULE', fwRes))
      })

      const rules =
        (await step('Firewall rules', async (log) => {
          const list = activeRules(await getAll(`/v4/workspace/firewalls/${fwId}/request_rules`))
          const wafRules = behaviorsOf(list, 'set_waf', 'set_waf_ruleset')
          log(`${list.length} active rules · ${wafRules.length} apply a WAF · ${behaviorsOf(list, 'set_rate_limit').length} rate limit`)
          findings.push(check(wafRules.length === 0, 'WAF-NONE', fwRes))
          for (const { rule, behavior } of wafRules) {
            const mode = behavior.attributes?.mode || 'unknown'
            const ruleRes = { type: 'firewall_rule', id: `${fwId}/${rule.id}`, name: rule.name || `Rule #${rule.id}` }
            findings.push(check(mode !== 'blocking', 'WAF-MODE', ruleRes, { title: `WAF in ${mode} mode`, detail: `Rule "${ruleRes.name}" applies WAF #${behavior.attributes?.waf_id} in ${mode} mode.` }))
          }
          if (wafRules.length) {
            const scope = wafRules.map(({ rule }) => describeCriteria(rule) || 'always').join(' | ')
            const unreviewed = nonStaticExclusions(wafRules.map(({ rule }) => rule))
            const review = unreviewed.length ? ` Excluded extensions that are not static files: ${unreviewed.map((e) => `.${e}`).join(', ')}.` : ''
            findings.push(
              check(!wafRules.some(({ rule }) => isCatchAll(rule)), 'WAF-SCOPE', fwRes, {
                detail: `WAF runs only when: ${scope}.${review}`,
                passExtra: { detail: `WAF runs when: ${scope}.` },
              }),
            )
          }
          findings.push(check(behaviorsOf(list, 'set_rate_limit').length === 0, 'FW-RATE', fwRes))
          findings.push(check(!list.some((r) => usesNetworkList(r) && (r.behaviors || []).some((b) => ['deny', 'drop'].includes(b?.type))), 'FW-NETLIST', fwRes))
          return list
        })) || []

      const wafIds = [...new Set(behaviorsOf(rules, 'set_waf', 'set_waf_ruleset').map(({ behavior }) => behavior.attributes?.waf_id).filter((id) => id != null))]
      for (const wid of wafIds) {
        await step(`WAF #${wid} thresholds and exceptions`, async (log) => {
          const detail = await waf(wid)
          const wafRes = { type: 'waf', id: wid, name: detail?.name || `WAF #${wid}` }
          const thresholds = detail?.engine_settings?.attributes?.thresholds || []
          const lowest = thresholds.filter((t) => t.sensitivity === 'lowest').map((t) => t.threat)
          log(`${wafRes.name}: ${thresholds.length} threat families configured, ${lowest.length} at lowest sensitivity`)
          findings.push(check(lowest.length > 0, 'WAF-SENS', wafRes, { detail: `Lowest sensitivity: ${lowest.join(', ')}.` }))
          const exceptions = await wafExceptions(wid)
          if (exceptions == null) return log('Exceptions not available for this WAF')
          const active = exceptions.filter((e) => e.active !== false)
          const broad = active.filter(isBroadException)
          log(`${active.length} active exceptions, ${broad.length} broad`)
          findings.push(
            check(active.length >= EXCEPTIONS_MEDIUM, 'WAF-EXC-COUNT', wafRes, {
              severity: active.length >= EXCEPTIONS_HIGH ? 'high' : 'medium',
              title: `${active.length} active WAF exceptions`,
              detail: `Thresholds: ${EXCEPTIONS_MEDIUM} or more is medium, ${EXCEPTIONS_HIGH} or more is high.`,
              passExtra: { detail: `${active.length} active exceptions.` },
            }),
          )
          for (const e of broad) {
            findings.push(
              finding('WAF-EXC-BROAD', wafRes, {
                suffix: e.id,
                detail: `Exception "${e.name || e.id}" covers ${Number(e.rule_id) === 0 ? 'every WAF rule' : `rule ${e.rule_id}`} ${e.path ? `on ${e.path}` : 'on every path'} without field conditions.`,
              }),
            )
          }
          if (!broad.length) findings.push(pass('WAF-EXC-BROAD', wafRes))
        })
      }

      await step('Bot Manager', async (log) => {
        const instances = (await getAllOptional(`/v4/workspace/firewalls/${fwId}/functions`)) || []
        const executed = new Set(behaviorsOf(rules, 'run_function').map(({ behavior }) => String(behavior.attributes?.value)))
        const botInstances = []
        for (const inst of instances) {
          const fnId = idOf(inst.function)
          const fnDetail = fnId != null ? await fn(fnId).catch(() => null) : null
          if (/bot/i.test(`${inst.name || ''} ${fnDetail?.name || ''}`)) botInstances.push(inst)
        }
        const running = botInstances.filter((inst) => inst.active !== false && executed.has(String(inst.id)))
        log(`${instances.length} function instances on the firewall · ${botInstances.length} related to Bot Manager · ${running.length} run by an active rule`)
        let botDetail = 'No function instance related to Bot Manager on the firewall.'
        if (botInstances.length && !running.length) botDetail = `Bot Manager instance "${botInstances[0].name}" exists but no active rule runs it.`
        findings.push(check(running.length === 0, 'BOT-NONE', fwRes, { detail: botDetail, passExtra: { detail: `Running instance: ${running[0]?.name}.` } }))
      })
    }

    if (appId != null) {
      const appRules =
        (await step('Application rules', async (log) => {
          const app = await getOptional(`/v4/workspace/applications/${appId}`)
          const appRes = { type: 'application', id: appId, name: app?.name || `Application #${appId}` }
          const list = activeRules((await getAllOptional(`/v4/workspace/applications/${appId}/request_rules`)) || [])
          const redirects = behaviorsOf(list, 'redirect_http_to_https').length > 0
          log(`${appRes.name}: ${list.length} active request rules · redirect to HTTPS ${redirects ? 'present' : 'absent'}`)
          const httpPorts = detail.protocols?.http?.http_ports
          if (httpPorts?.length) findings.push(check(!redirects, 'TLS-REDIRECT', wlRes, { detail: `HTTP ports: ${httpPorts.join(', ')}.` }))
          else if (Array.isArray(httpPorts)) findings.push(pass('TLS-REDIRECT', wlRes, { title: 'Only HTTPS ports enabled' }))
          return list
        })) || []

      const connectorIds = [...new Set(behaviorsOf(appRules, 'set_connector').map(({ behavior }) => idOf(behavior.attributes?.value)).filter((v) => v != null))]
      for (const cid of connectorIds) {
        const c = await step(`Connector #${cid} settings`, async (log) => {
          const data = await connector(cid)
          if (!data) return log('Connector not found'), null
          const attrs = data.attributes || {}
          const res = { type: 'connector', id: cid, name: data.name || `Connector #${cid}` }
          if (data.type === 'storage') return log(`${res.name}: storage connector, served by Azion`), null
          const shield = attrs.modules?.origin_shield
          const policy = attrs.connection_options?.transport_policy
          log(`${res.name} (${data.type}): ${(attrs.addresses || []).map((a) => a.address).join(', ') || 'no address'} · Origin Shield ${shield?.enabled ? 'on' : 'off'} · transport ${policy || 'not set'}`)
          findings.push(check(!shield?.enabled, 'ORG-SHIELD', res))
          if (shield?.enabled) findings.push(check(!shield.config?.origin_ip_acl?.enabled, 'ORG-ACL', res))
          findings.push(check(policy !== 'force_https', 'ORG-HTTP', res, { detail: `Transport policy: ${policy || 'not set'}.` }))
          return res
        })
        if (c) await step(`Origin probe: ${c.name}`, async (log) => findings.push(probeVerdict(c, await probe(`c:${cid}`, { kind: 'connector', id: cid }, log))))
      }

      const legacyOrigins = !connectorIds.length || behaviorsOf(appRules, 'set_origin').length > 0
      const origins = !legacyOrigins
        ? []
        : (await step('Origins (API v3)', async (log) => {
          const list = await v3Origins(appId)
          if (list == null) return log('Origins API v3 not available for this account'), []
          const probeable = list.filter((o) => ['single_origin', 'load_balancer'].includes(o.origin_type || 'single_origin'))
          log(list.length ? `${list.length} origins · ${probeable.length} HTTP origins to probe` : 'No v3 origins for this application')
          return probeable
        })) || []
      for (const origin of origins) {
        const res = { type: 'origin', id: `${appId}/${origin.origin_key || origin.origin_id}`, name: origin.name || `Origin #${origin.origin_id}` }
        await step(`Origin probe: ${res.name}`, async (log) => {
          log(`${(origin.addresses || []).map((a) => a.address).join(', ')} · protocol policy ${origin.origin_protocol_policy || 'preserve'}`)
          findings.push(check(origin.origin_protocol_policy !== 'https', 'ORG-HTTP', res, { detail: `Origin protocol policy: ${origin.origin_protocol_policy || 'preserve'}.` }))
          findings.push(probeVerdict(res, await probe(`o:${appId}:${origin.origin_key}`, { kind: 'origin', applicationId: appId, originKey: origin.origin_key }, log)))
        })
      }
    }

    return { findings, summary: summarize(findings), links: { applicationId: appId, firewallId: fwId, domains } }
  }

  return { scanWorkload }
}
