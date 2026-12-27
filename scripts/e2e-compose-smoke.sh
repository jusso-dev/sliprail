#!/usr/bin/env bash
set -euo pipefail

PROJECT="sliprail-e2e-smoke"
export COMPOSE_PROFILES=demo # the suite connects to the practice SSH server
DOCKER_CMD=(docker)
if [[ -n "${DOCKER_CONTEXT:-}" ]]; then
  DOCKER_CMD=(docker --context "$DOCKER_CONTEXT")
fi

cleanup() {
  if [[ $? -ne 0 ]]; then # look at this before the stack is gone
    "${DOCKER_CMD[@]}" compose -p "$PROJECT" ps -a || true
    "${DOCKER_CMD[@]}" compose -p "$PROJECT" logs --no-color --tail 200 || true
  fi
  "${DOCKER_CMD[@]}" compose -p "$PROJECT" down -v >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "==> Building and starting Sliprail with Docker Compose ($PROJECT)..."
"${DOCKER_CMD[@]}" compose -p "$PROJECT" down -v >/dev/null 2>&1 || true
"${DOCKER_CMD[@]}" compose -p "$PROJECT" up -d --build --wait

echo "==> Running the end-to-end suite against it..."
SLIPRAIL_E2E_URL="http://127.0.0.1:8080" go test -v -count=1 ./cmd/sliprail -run TestLiveDockerComposeStackE2E

echo "==> Using the command line as an operator..."
"${DOCKER_CMD[@]}" compose -p "$PROJECT" exec -T sliprail /usr/local/bin/sliprail cli login --server http://127.0.0.1:8080 --email alice.operator@acme.demo --demo --session-file /tmp/smoke-cli.json
"${DOCKER_CMD[@]}" compose -p "$PROJECT" exec -T sliprail /usr/local/bin/sliprail cli whoami --session-file /tmp/smoke-cli.json
"${DOCKER_CMD[@]}" compose -p "$PROJECT" exec -T sliprail /usr/local/bin/sliprail cli targets --session-file /tmp/smoke-cli.json
"${DOCKER_CMD[@]}" compose -p "$PROJECT" exec -T sliprail /usr/local/bin/sliprail cli completion bash >/dev/null
"${DOCKER_CMD[@]}" compose -p "$PROJECT" exec -T sliprail /usr/local/bin/sliprail cli completion zsh >/dev/null
"${DOCKER_CMD[@]}" compose -p "$PROJECT" exec -T sliprail /usr/local/bin/sliprail cli logout --session-file /tmp/smoke-cli.json

echo "==> Using the command line as an auditor and as an administrator..."
"${DOCKER_CMD[@]}" compose -p "$PROJECT" exec -T sliprail /usr/local/bin/sliprail cli login --server http://127.0.0.1:8080 --email dave.auditor@acme.demo --demo --session-file /tmp/smoke-aud.json
"${DOCKER_CMD[@]}" compose -p "$PROJECT" exec -T sliprail /usr/local/bin/sliprail cli posture --session-file /tmp/smoke-aud.json >/dev/null
"${DOCKER_CMD[@]}" compose -p "$PROJECT" exec -T sliprail /usr/local/bin/sliprail cli audit --severity critical --limit 5 --session-file /tmp/smoke-aud.json >/dev/null
"${DOCKER_CMD[@]}" compose -p "$PROJECT" exec -T sliprail /usr/local/bin/sliprail cli krl --out /tmp/smoke-krl.spec --session-file /tmp/smoke-aud.json
"${DOCKER_CMD[@]}" compose -p "$PROJECT" exec -T sliprail /usr/local/bin/sliprail cli verify-recordings --session-file /tmp/smoke-aud.json
"${DOCKER_CMD[@]}" compose -p "$PROJECT" exec -T sliprail /usr/local/bin/sliprail cli checkpoint --out /tmp/smoke-cp.json --session-file /tmp/smoke-aud.json
"${DOCKER_CMD[@]}" compose -p "$PROJECT" exec -T sliprail /usr/local/bin/sliprail verify-checkpoint --checkpoint /tmp/smoke-cp.json --db /data/sliprail.db
"${DOCKER_CMD[@]}" compose -p "$PROJECT" exec -T sliprail /usr/local/bin/sliprail cli archive --since 2020-01-01 --until 2030-12-31 --out /tmp/smoke-archive.zip --session-file /tmp/smoke-aud.json
"${DOCKER_CMD[@]}" compose -p "$PROJECT" exec -T sliprail /usr/local/bin/sliprail verify-archive --file /tmp/smoke-archive.zip
"${DOCKER_CMD[@]}" compose -p "$PROJECT" exec -T sliprail /usr/local/bin/sliprail cli audit-export --format jsonl --out /tmp/smoke-audit.jsonl --session-file /tmp/smoke-aud.json
"${DOCKER_CMD[@]}" compose -p "$PROJECT" exec -T sliprail /usr/local/bin/sliprail verify-audit --file /tmp/smoke-audit.jsonl
"${DOCKER_CMD[@]}" compose -p "$PROJECT" exec -T sliprail /usr/local/bin/sliprail cli audit-export --format cef --out /tmp/smoke-audit.cef --session-file /tmp/smoke-aud.json
"${DOCKER_CMD[@]}" compose -p "$PROJECT" exec -T sliprail /usr/local/bin/sliprail cli audit-export --format csv --out /tmp/smoke-audit.csv --session-file /tmp/smoke-aud.json
SMOKE_SID=$("${DOCKER_CMD[@]}" compose -p "$PROJECT" exec -T sliprail /usr/local/bin/sliprail cli sessions --json --session-file /tmp/smoke-aud.json | sed -n 's/.*"id":"\([^"]*\)".*/\1/p' | head -n 1)
if [[ -n "${SMOKE_SID:-}" ]]; then
  "${DOCKER_CMD[@]}" compose -p "$PROJECT" exec -T sliprail /usr/local/bin/sliprail cli evidence --session "$SMOKE_SID" --out /tmp/smoke-evidence.zip --session-file /tmp/smoke-aud.json
  "${DOCKER_CMD[@]}" compose -p "$PROJECT" exec -T sliprail /usr/local/bin/sliprail verify-bundle --file /tmp/smoke-evidence.zip
fi
"${DOCKER_CMD[@]}" compose -p "$PROJECT" exec -T sliprail /usr/local/bin/sliprail cli compliance --days 30 --session-file /tmp/smoke-aud.json >/dev/null
"${DOCKER_CMD[@]}" compose -p "$PROJECT" exec -T sliprail /usr/local/bin/sliprail cli compliance --days 30 --format html --out /tmp/smoke-compliance.html --session-file /tmp/smoke-aud.json
"${DOCKER_CMD[@]}" compose -p "$PROJECT" exec -T sliprail /usr/local/bin/sliprail cli compliance --days 30 --format csv --out /tmp/smoke-compliance.csv --session-file /tmp/smoke-aud.json
"${DOCKER_CMD[@]}" compose -p "$PROJECT" exec -T sliprail /usr/local/bin/sliprail cli targets-export --out /tmp/smoke-targets.json --session-file /tmp/smoke-aud.json
"${DOCKER_CMD[@]}" compose -p "$PROJECT" exec -T sliprail /usr/local/bin/sliprail cli policies-export --out /tmp/smoke-policies.json --session-file /tmp/smoke-aud.json
"${DOCKER_CMD[@]}" compose -p "$PROJECT" exec -T sliprail /usr/local/bin/sliprail cli credentials --provider local --session-file /tmp/smoke-aud.json >/dev/null
"${DOCKER_CMD[@]}" compose -p "$PROJECT" exec -T sliprail /usr/local/bin/sliprail cli ssh-ca --out /tmp/smoke-ca.pub --session-file /tmp/smoke-aud.json
"${DOCKER_CMD[@]}" compose -p "$PROJECT" exec -T sliprail /usr/local/bin/sliprail cli sessions-export --out /tmp/smoke-sessions.csv --session-file /tmp/smoke-aud.json
"${DOCKER_CMD[@]}" compose -p "$PROJECT" exec -T sliprail /usr/local/bin/sliprail cli requests-export --out /tmp/smoke-requests.csv --session-file /tmp/smoke-aud.json
"${DOCKER_CMD[@]}" compose -p "$PROJECT" exec -T sliprail /usr/local/bin/sliprail cli users --role admin --session-file /tmp/smoke-aud.json >/dev/null
"${DOCKER_CMD[@]}" compose -p "$PROJECT" exec -T sliprail /usr/local/bin/sliprail cli token-create --name smoke-siem-collector --scopes audit:read,compliance:read --days 7 --out /tmp/smoke-siem.token --session-file /tmp/smoke-aud.json
"${DOCKER_CMD[@]}" compose -p "$PROJECT" exec -T sliprail /usr/local/bin/sliprail cli tokens --active --session-file /tmp/smoke-aud.json >/dev/null
"${DOCKER_CMD[@]}" compose -p "$PROJECT" exec -T sliprail /usr/local/bin/sliprail cli token-revoke --id smoke-siem-collector --session-file /tmp/smoke-aud.json
"${DOCKER_CMD[@]}" compose -p "$PROJECT" exec -T sliprail /usr/local/bin/sliprail cli logout --session-file /tmp/smoke-aud.json
"${DOCKER_CMD[@]}" compose -p "$PROJECT" exec -T sliprail /usr/local/bin/sliprail cli login --server http://127.0.0.1:8080 --email carol.admin@acme.demo --demo --session-file /tmp/smoke-adm.json
# The SSH servers of the demo answer. Its Windows server does not exist, so the check finds that problem and ends with exit code 1.
HEALTH="$("${DOCKER_CMD[@]}" compose -p "$PROJECT" exec -T sliprail /usr/local/bin/sliprail cli health-check --session-file /tmp/smoke-adm.json)" && HEALTH_CODE=0 || HEALTH_CODE=$?
echo "$HEALTH"
[[ "$HEALTH_CODE" -eq 1 && "$HEALTH" == *"2 of 3 targets are ready, 1 have a problem, 0 of them another host key"* ]]
"${DOCKER_CMD[@]}" compose -p "$PROJECT" exec -T sliprail /usr/local/bin/sliprail cli targets-import --file /tmp/smoke-targets.json --dry-run --session-file /tmp/smoke-adm.json
"${DOCKER_CMD[@]}" compose -p "$PROJECT" exec -T sliprail /usr/local/bin/sliprail cli policies-import --file /tmp/smoke-policies.json --dry-run --session-file /tmp/smoke-adm.json
"${DOCKER_CMD[@]}" compose -p "$PROJECT" exec -T sliprail /usr/local/bin/sliprail cli policy-test --cmd "uptime" --tier 0 --fail-on-match --session-file /tmp/smoke-adm.json
"${DOCKER_CMD[@]}" compose -p "$PROJECT" exec -T sliprail /usr/local/bin/sliprail cli target-maintenance --target syd-staging-app-02 --pause --reason "Docker Compose smoke drill" --session-file /tmp/smoke-adm.json
"${DOCKER_CMD[@]}" compose -p "$PROJECT" exec -T sliprail /usr/local/bin/sliprail cli target-maintenance --target syd-staging-app-02 --resume --reason "Docker Compose smoke drill complete" --session-file /tmp/smoke-adm.json
"${DOCKER_CMD[@]}" compose -p "$PROJECT" exec -T sliprail /usr/local/bin/sliprail cli freeze status --session-file /tmp/smoke-adm.json
"${DOCKER_CMD[@]}" compose -p "$PROJECT" exec -T sliprail /usr/local/bin/sliprail cli freeze enable --reason "Docker Compose smoke drill" --session-file /tmp/smoke-adm.json
"${DOCKER_CMD[@]}" compose -p "$PROJECT" exec -T sliprail /usr/local/bin/sliprail cli freeze lift --reason "Docker Compose smoke drill complete" --session-file /tmp/smoke-adm.json
"${DOCKER_CMD[@]}" compose -p "$PROJECT" exec -T sliprail /usr/local/bin/sliprail cli logout --session-file /tmp/smoke-adm.json

echo "==> Checking the audit log, a backup, a restore, and the settings in the running container..."
"${DOCKER_CMD[@]}" compose -p "$PROJECT" exec -T sliprail /usr/local/bin/sliprail verify-audit --db /data/sliprail.db
"${DOCKER_CMD[@]}" compose -p "$PROJECT" exec -T sliprail /usr/local/bin/sliprail backup --db /data/sliprail.db --out /tmp/sliprail-smoke-backup.db --overwrite
"${DOCKER_CMD[@]}" compose -p "$PROJECT" exec -T sliprail /usr/local/bin/sliprail backup --to /data/backup
"${DOCKER_CMD[@]}" compose -p "$PROJECT" exec -T sliprail /usr/local/bin/sliprail restore-check --db /tmp/sliprail-smoke-backup.db --recordings-dir /data/recordings --vault-key-file /data/vault.key --require-vault-key
"${DOCKER_CMD[@]}" compose -p "$PROJECT" exec -T sliprail /usr/local/bin/sliprail prune-recordings --db /data/sliprail.db --recordings-dir /data/recordings --older-than-days 90 --dry-run
"${DOCKER_CMD[@]}" compose -p "$PROJECT" exec -T sliprail /usr/local/bin/sliprail db-stats --db /data/sliprail.db
"${DOCKER_CMD[@]}" compose -p "$PROJECT" exec -T sliprail /usr/local/bin/sliprail doctor --db /data/sliprail.db --recordings-dir /data/recordings | tee /tmp/sliprail-doctor.txt
grep -E 'PASS.*backup\.recent' /tmp/sliprail-doctor.txt >/dev/null

echo "==> All of it works."
