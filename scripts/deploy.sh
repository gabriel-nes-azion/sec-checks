#!/bin/sh
# The edge keeps static assets for an hour, so every deploy purges each domain or pages and their scripts drift apart.
set -e

export DOMAINS="sec-check.azion.app"

cd "$(dirname "$0")/.."

# Gate: nothing ships unless every test passes, including test/isolation.test.js (data isolation contract).
echo "Running tests..."
if ! npm test --silent > .deploy-test.log 2>&1; then
  grep -E "(tests|pass|fail|cancelled) [0-9]+|not ok|✖" .deploy-test.log || tail -30 .deploy-test.log
  echo "✗ Tests failed: deploy aborted. Full log in .deploy-test.log"
  exit 1
fi
grep -E "(tests|pass|fail) [0-9]+" .deploy-test.log || true

azion deploy --local --auto --no-prompt -y
MAP_DOMAIN=$(node -e 'const u=require("./azion/azion.json").workloads?.url; if (u) console.log(new URL(u).host)')
for domain in $DOMAINS $MAP_DOMAIN; do
  azion purge --wildcard "$domain/*"
done

# Post-deploy check on the live app. A broken isolation rule takes the workload off the air at once.
for domain in $DOMAINS $MAP_DOMAIN; do
  set +e
  node scripts/smoke.mjs "$domain"
  code=$?
  set -e
  if [ "$code" = "2" ]; then
    WORKLOAD_ID=$(node -e 'const j=require("./azion/azion.json"); if (j.workloads?.id) console.log(j.workloads.id)')
    if [ -n "$WORKLOAD_ID" ]; then
      azion update workload --workload-id "$WORKLOAD_ID" --active false
      echo "✗ Workload $WORKLOAD_ID deactivated. Fix the issue, deploy again, then reactivate: azion update workload --workload-id $WORKLOAD_ID --active true"
    else
      echo "✗ Take the app off the air now (no workload id in azion/azion.json)."
    fi
    exit 2
  fi
  [ "$code" = "0" ] || echo "! $domain: live code not confirmed yet, run: node scripts/smoke.mjs $domain"
done
