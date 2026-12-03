# Security Checks

Audits the workloads of an Azion account against the hardening checklist for AI-driven automated attacks (`blog-post.md`): Origin Shield, WAF in Blocking, Bot Manager, rate limiting, network lists and TLS. Each condition that fails becomes a risk with a severity and a recommendation.

The workload list (domains on v3 accounts) loads one page of 25 at a time from the API, with Previous and Next. The search box queries the API (`search`), so it finds workloads on pages not loaded yet. Pick workloads across pages and scan them, or use "Scan all", which fetches the full list only when the scan starts. Results are saved in `localStorage`, scoped to the signed-in account, and every new scan is compared with the previous one, so the UI and the PDF report show what was resolved, what is new and how the score evolved.

## Layout

```
DESIGN.md                        kit design rules
README.md
azion.config.mjs                 Storage, connector, Function, Application rules, Workload
package.json
public/
  index.html
  app.js                         workload table, drawer, scan queue and progress, report view
  api.js                         Azion API v4 and v3 calls through the Function, pagination
  checks.js                      check catalog and scanner
  store.js                       localStorage history and scan diff
  report.js                      report markup
  ui.js                          DOM, tags, state icons, sparkline and chart helpers
  app.css
scripts/
  dev.mjs                        local server, statics + Function on one origin
  deploy.sh
src/functions/
  main.js                        routes
  probe.js                       origin reachability probe
  community-auth.js              kit session handler, never edit
```

## Checks

| Id | Severity | Risk | Source |
|---|---|---|---|
| `ORG-REACH` | critical | Origin accepts connections from outside Azion | probe |
| `ORG-SHIELD` | high | Origin Shield module disabled on the connector | v4 connector |
| `ORG-ACL` | medium | Origin IP ACL disabled in Origin Shield | v4 connector |
| `ORG-HTTP` | medium | Transport policy or origin protocol policy is not HTTPS only | v4 connector, v3 origin |
| `FW-MISSING` | critical | Workload deployment has no firewall | v4 deployment |
| `FW-INACTIVE` | critical | Firewall inactive | v4 firewall |
| `FW-RATE` | high | No active rule with `set_rate_limit` | firewall rules |
| `FW-NETPROT` | medium | Network Protection module disabled | v4 firewall |
| `FW-NETLIST` | low | No Deny or Drop rule matching a network list | firewall rules |
| `WAF-MODULE` | critical | WAF module disabled on the firewall | v4 firewall |
| `WAF-NONE` | critical | No active rule applies a WAF | firewall rules |
| `WAF-MODE` | critical | A rule applies the WAF in a mode other than `blocking` | firewall rules |
| `WAF-SCOPE` | medium | No WAF rule matches every path (excluding only static extensions still counts as every path) | firewall rules |
| `WAF-EXC-COUNT` | medium at 10, high at 25 | Active WAF exceptions | WAF exceptions |
| `WAF-EXC-BROAD` | high | Exception for every rule (`rule_id` 0) or every path without conditions | WAF exceptions |
| `WAF-SENS` | medium | Threat family at `lowest` sensitivity | WAF thresholds |
| `BOT-NONE` | high | No active firewall rule runs a function instance whose name contains `bot` | firewall functions |
| `TLS-MIN` | medium | Workload minimum TLS below 1.2 | v4 workload |
| `TLS-REDIRECT` | medium | HTTP ports open without a `redirect_http_to_https` rule | workload, application rules |
| `WL-DOMAIN` | low | Default workload domain serves the app while custom domains exist | v4 workload |

Score: severity-weighted share of evaluated checks that passed (critical 25, high 10, medium 5, low 2). Inconclusive checks are left out.

## Origin probe

Origins come from the `set_connector` behaviors of the application request rules (v4 connectors). Every application is also checked for v3 origins (`/v3/edge_applications/{id}/origins`), which is where v3 accounts keep them. Storage, live ingest, object storage and Azion-hosted addresses are skipped.

For each address and scheme allowed by the transport policy, `POST /api/probe` runs two tests:

| Test | From | Expected |
|---|---|---|
| Direct | the Function, on Azion infrastructure (`fetch`, 6 s timeout) | any HTTP answer or TLS error |
| External | 4 public check-host.net nodes (`check-tcp`) | connection refused or timed out |

| Direct | External | Result |
|---|---|---|
| any | open on any node | `ORG-REACH` fails, critical |
| reachable | closed on every node | pass |
| unreachable | closed | inconclusive, origin may be down |
| any | error or unfinished | inconclusive |

The Function never probes a URL sent by the browser: it receives a connector id or an application id and origin key, reads the resource with the caller's credentials and probes only its addresses. The external test sends origin hosts and ports to check-host.net. Users turn it off with the "External origin probe" checkbox.

## API

| Route | Behavior |
|---|---|
| `POST /api/auth/*`, `GET /api/auth/session` | Kit session handler |
| `* /api/azion/*` | Azion API v4 as the signed-in user |
| `* /api/azion-v3/*` | Azion API v3 (`api.azionapi.net`) as the signed-in user, used for origins |
| `POST /api/probe` | Body `{ kind: "connector", id }` or `{ kind: "origin", applicationId, originKey }`, plus `external: false` to skip check-host.net. Returns `{ name, skipped, targets: [{ url, direct, external: { requestId, nodes } }] }` |
| `GET /api/probe/external?id=` | Polls a check-host.net request. Returns `{ done, nodes: [{ node, state: open\|closed\|pending, detail }] }` |

## Storage

| Key | Content |
|---|---|
| `sec-checks.v1.<clientId>` | `{ targets: { [workloadId]: { name, domains, scans: [{ at, summary, findings, links, external }] } } }`, last 30 scans per workload |
| `sec-checks.v1.settings` | `{ external }` |

The diff between two scans compares open risks by `key` (`<check id>\|<resource type>:<resource id>`).

## Scan progress

While a scan runs, a progress panel above the table lists each workload (queued, running, done or failed) with a progress bar. Each workload expands into its steps: workload settings, deployment, firewall modules, firewall rules, each WAF, Bot Manager, application rules, each connector, each origin probe and the v3 origins. A step shows what it read (log lines) and the result of every check it ran, as soon as it finishes. Origin probes log the Azion-side result and the check-host.net nodes as they answer. A step that fails records an inconclusive `SCAN-ERROR` and the scan continues. A `401` stops the run.

## Report

"Report" (page actions, drawer or user menu) opens the report at `#report`, in the page. It covers the selected workloads, the drawer workload, or every scanned workload when none is selected. It shows the executive summary, account score evolution, top risks, per-workload evolution, changes since the previous scan, open risks with recommendations, inconclusive checks and passed controls. "Print" uses the browser print dialog with the light theme.

## Deploy

Live at <https://sec-check.azion.app> (map domain `https://wjv6wsvlng4.map.azionedge.net`). `azion/azion.json` holds the resource ids, so keep it with the project. Deleting it makes the next deploy create a second set of resources.

| Resource | Name |
|---|---|
| Storage bucket | `sec-checks` |
| Connector | `sec-checks-site` |
| Function | `sec-checks-api` |
| Application | `sec-checks` |
| Workload | `sec-checks`, domain `sec-check.azion.app` |

`npm run deploy` rotates the storage prefix, uploads `public/`, updates the Function and rules, then purges both domains.

## Commands

```sh
npm install
npm run dev        # http://localhost:8787, PORT to change
npm run deploy     # see the azion-community-deploy skill for the first deploy
```

Locally the direct probe runs from your machine, not from Azion. Deploy to test it from Azion infrastructure.

## License

[MIT](LICENSE). Fork, change and redistribute freely, keeping the copyright notice.
