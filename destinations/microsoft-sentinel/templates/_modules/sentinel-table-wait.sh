#!/usr/bin/env bash
# =============================================================================
#  Abstract Security - wait until a new workspace's Microsoft tables accept a Data Collection Rule
#
#  Runs inside Microsoft.Resources/deploymentScripts (AzureCLI) as a user-assigned identity with Monitoring
#  Contributor on the resource group, between Microsoft Sentinel's onboarding and the Data Collection Rules.
#
#  Why: on a workspace created in the same deployment, Microsoft's tables (CommonSecurityLog, SecurityEvent, Syslog,
#  AWSCloudTrail, the ASim* tables) appear one to two minutes after Sentinel is switched on. A rule that writes to one
#  of them before then fails with InvalidOutputTable ("Table for output stream 'Microsoft-CommonSecurityLog' is not
#  available"). Creating the table explicitly does not help: the PUT succeeds and the rule is still refused for about
#  a minute (measured 2026-12-04, round 3 probe). So the script asks the one service that decides: it creates a
#  throwaway rule (no endpoint, an empty transformation per stream, nothing is ever sent to it) that writes to every
#  stream the real rules write to, retries with backoff until Azure accepts it, and deletes it.
#
#  Rerunning is safe: on a workspace whose tables exist the first attempt succeeds.
#
#  Environment (set by the template):
#    SUBSCRIPTION_ID, RESOURCE_GROUP  where the throwaway rule goes
#    LOCATION                         the workspace's region (a rule must sit in its workspace's region)
#    WORKSPACE_ID                     resource ID of the workspace
#    STREAMS                          space-separated Microsoft-* output streams the real rules write to
#    PROBE_NAME                       name of the throwaway rule (unique per deployment)
#    MAX_MINUTES                      give up after this long (default 20)
#    ARM_ENDPOINT                     the cloud's Resource Manager endpoint (environment().resourceManager)
# =============================================================================
set -euo pipefail

log()  { printf '==> %s\n' "$*"; }
warn() { printf '    ! %s\n' "$*"; }
die()  { printf '    X %s\n' "$*" >&2; exit 1; }

: "${SUBSCRIPTION_ID:?SUBSCRIPTION_ID not set}"
: "${RESOURCE_GROUP:?RESOURCE_GROUP not set}"
: "${LOCATION:?LOCATION not set}"
: "${WORKSPACE_ID:?WORKSPACE_ID not set}"
: "${STREAMS:?STREAMS not set}"
: "${PROBE_NAME:?PROBE_NAME not set}"
: "${MAX_MINUTES:=20}"
: "${ARM_ENDPOINT:?ARM_ENDPOINT not set}"

URL="${ARM_ENDPOINT%/}/subscriptions/${SUBSCRIPTION_ID}/resourceGroups/${RESOURCE_GROUP}/providers/Microsoft.Insights/dataCollectionRules/${PROBE_NAME}?api-version=2023-03-11"
WORK="$(mktemp -d)"
START=$(date +%s)
DEADLINE=$(( START + MAX_MINUTES * 60 ))

python3 - "$LOCATION" "$WORKSPACE_ID" $STREAMS > "$WORK/body.json" <<'PY'
import json, sys
location, workspace, streams = sys.argv[1], sys.argv[2], sys.argv[3:]
print(json.dumps({"location": location, "tags": {"abstract-purpose": "table-readiness-probe"}, "properties": {
    "description": "Abstract Security: temporary readiness probe, deleted by the deployment script that made it.",
    "streamDeclarations": {"Custom-AbstractTableCheck": {"columns": [{"name": "TimeGenerated", "type": "datetime"}]}},
    "destinations": {"logAnalytics": [{"workspaceResourceId": workspace, "name": "la"}]},
    "dataFlows": [{"streams": ["Custom-AbstractTableCheck"], "destinations": ["la"], "transformKql": "source | where false",
                   "outputStream": s} for s in streams]}}))
PY

# arm ARGS...: az rest with a token of its own. The container signs in while the identity's role assignment is still
# propagating, so az's cached account list can lack the subscription. az rest looks the subscription of the URL up in that
# list and fails with "Subscription '...' not found" before it sends anything, on every retry. A token asked for without a
# subscription comes from the tenant-level account, and Azure then decides what the identity may do.
arm() {
  local token
  token=$(az account get-access-token --query accessToken -o tsv) && [ -n "$token" ] || return 1
  az rest --skip-authorization-header --headers "Authorization=Bearer $token" "$@"
}

log "waiting for $(echo "$STREAMS" | wc -w | tr -d ' ') Microsoft table(s) to accept a Data Collection Rule (up to ${MAX_MINUTES} min)"
attempt=0; delay=10; last=""
while true; do
  attempt=$((attempt + 1))
  if arm --method put --url "$URL" --body @"$WORK/body.json" -o none 2> "$WORK/err"; then
    break
  fi
  last=$(grep -oE "Table for output stream '[^']+'|AuthorizationFailed|InvalidAuthenticationToken|TooManyRequests|InternalServerError|ServiceUnavailable|Conflict" "$WORK/err" | head -1 || true)
  [ -z "$last" ] && last=$(tr '\n' ' ' < "$WORK/err" | cut -c1-300)
  if [ "$(date +%s)" -ge "$DEADLINE" ]; then
    die "the tables were still not accepted after ${MAX_MINUTES} min (attempt ${attempt}): ${last}"
  fi
  # Retried: a table not yet available, the identity's role still propagating, throttling and transient server errors.
  case "$last" in
    "Table for output stream"*|AuthorizationFailed|InvalidAuthenticationToken|TooManyRequests|InternalServerError|ServiceUnavailable|Conflict) ;;
    *) warn "unexpected error (retrying): ${last}" ;;
  esac
  warn "attempt ${attempt}: ${last}; retrying in ${delay}s"
  sleep "$delay"
  delay=$(( delay * 2 )); [ "$delay" -gt 60 ] && delay=60
done
WAITED=$(( $(date +%s) - START ))
log "accepted after ${WAITED}s (${attempt} attempt(s))"

# Delete the probe, with retries; a leftover probe stores nothing, but it is not left on purpose.
deleted=false
for i in 1 2 3 4 5; do
  if arm --method delete --url "$URL" -o none 2> "$WORK/err"; then deleted=true; break; fi
  warn "delete attempt ${i} failed, retrying in $(( i * 10 ))s"; sleep $(( i * 10 ))
done

printf '{"ready": true, "attempts": %d, "waitedSeconds": %d, "probeDeleted": %s}' "$attempt" "$WAITED" "$deleted" \
  > "${AZ_SCRIPTS_OUTPUT_PATH:-/dev/stdout}"
