#!/usr/bin/env bash
# =============================================================================
#  Abstract Security - Azure log streams at scale
#  Deploy / grant / remediate driver for main.bicep (one folder up)
#
#  Three things have to happen for at-scale onboarding to actually work, and
#  only the first is a template. This script does all three.
#
#    Deploy     assign the policies at a management group
#    Grant      give each assignment identity a custom role that lists the keys of
#               the namespace's authorization rules (no DataActions), on the
#               namespace - the template cannot: it sits outside the group
#    Remediate  backfill EXISTING resources. DeployIfNotExists fires on create
#               or update only; without a remediation task your current estate
#               stays non-compliant forever and the hub looks mysteriously quiet
#    Status     compliance summary - how many subscriptions and resources are on
#
#  Usage
#    ./deploy-log-streams.sh -a Deploy    -m <mg-id> -p params.json [-l eastus]
#    ./deploy-log-streams.sh -a Grant     -m <mg-id> -n <eh-namespace-resource-id> [-t <defender-hub-id>]
#    ./deploy-log-streams.sh -a Remediate -m <mg-id> [-s <subscription-id>] [-c <max resources per task>]
#    ./deploy-log-streams.sh -a Status    -m <mg-id>
#    ./deploy-log-streams.sh -a All       -m <mg-id> -p params.json -n <ns-id>
#
#  Requires: az CLI, logged in, with Owner (or Resource Policy Contributor +
#  User Access Administrator) on the target management group, and User Access
#  Administrator in the namespace's subscription (Grant creates a custom role).
#  Reads no secrets and writes none.
# =============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# This script lives in <template folder>/scripts; the template is one folder up.
TEMPLATE="${SCRIPT_DIR}/../main.bicep"

ACTION=""
MG_ID=""
PARAM_FILE=""
NAMESPACE_ID=""
SUBSCRIPTION_ID=""
RESOURCE_COUNT=50000
LOCATION="eastus"
PREFIX="abs"
DEPLOYMENT_NAME="abstract-logstreams"

EH_DATA_SENDER="2b629674-e913-4c01-ae53-ef4638d8f975"  # Azure Event Hubs Data Sender (trusted-service Defender export)
LISTKEYS_ROLE_NAME="Abstract Event Hubs authorization rule key reader"  # ../../_modules/eventhub-listkeys-role.json
TRUSTED_HUB_ID=""

usage() { sed -n '2,32p' "$0" | sed 's/^# \{0,1\}//'; exit 1; }

while getopts "a:m:p:n:l:x:d:s:c:t:h" opt; do
  case "$opt" in
    a) ACTION="$OPTARG" ;;
    m) MG_ID="$OPTARG" ;;
    p) PARAM_FILE="$OPTARG" ;;
    n) NAMESPACE_ID="$OPTARG" ;;
    l) LOCATION="$OPTARG" ;;
    x) PREFIX="$OPTARG" ;;
    d) DEPLOYMENT_NAME="$OPTARG" ;;
    s) SUBSCRIPTION_ID="$OPTARG" ;;
    c) RESOURCE_COUNT="$OPTARG" ;;
    t) TRUSTED_HUB_ID="$OPTARG" ;;
    h|*) usage ;;
  esac
done

[[ -z "$ACTION" || -z "$MG_ID" ]] && usage
command -v az >/dev/null || { echo "ERROR: az CLI not found." >&2; exit 1; }
az account show >/dev/null 2>&1 || { echo "ERROR: not logged in. Run 'az login'." >&2; exit 1; }

say()  { printf '\n\033[1;35m==> %s\033[0m\n' "$*"; }
warn() { printf '\033[1;33m  ! %s\033[0m\n' "$*"; }
ok()   { printf '\033[0;32m  + %s\033[0m\n' "$*"; }

# -----------------------------------------------------------------------------
# Deploy - assign the policies at the management group
# -----------------------------------------------------------------------------
do_deploy() {
  [[ -z "$PARAM_FILE" ]] && { echo "ERROR: -p <parameters.json> is required for Deploy." >&2; exit 1; }
  [[ -f "$PARAM_FILE" ]] || { echo "ERROR: parameter file not found: $PARAM_FILE" >&2; exit 1; }

  say "Validating against management group $MG_ID"
  az deployment mg validate \
    --management-group-id "$MG_ID" \
    --location "$LOCATION" \
    --name "$DEPLOYMENT_NAME" \
    --template-file "$TEMPLATE" \
    --parameters "@$PARAM_FILE" \
    --output none
  ok "template validates"

  say "Previewing changes (what-if)"
  az deployment mg what-if \
    --management-group-id "$MG_ID" \
    --location "$LOCATION" \
    --name "$DEPLOYMENT_NAME" \
    --template-file "$TEMPLATE" \
    --parameters "@$PARAM_FILE" || warn "what-if unavailable at this scope; continuing"

  read -r -p "Proceed with the deployment? [y/N] " reply
  [[ "$reply" =~ ^[Yy]$ ]] || { warn "aborted by user"; exit 0; }

  say "Deploying"
  az deployment mg create \
    --management-group-id "$MG_ID" \
    --location "$LOCATION" \
    --name "$DEPLOYMENT_NAME" \
    --template-file "$TEMPLATE" \
    --parameters "@$PARAM_FILE" \
    --query "properties.outputs" -o json
  ok "policies assigned at $MG_ID"
  warn "Not finished: run -a Grant, then -a Remediate."
}

# -----------------------------------------------------------------------------
# Grant - the key-reader role for every assignment identity
# -----------------------------------------------------------------------------
do_grant() {
  [[ -z "$NAMESPACE_ID" ]] && { echo "ERROR: -n <event-hubs-namespace-resource-id> is required for Grant." >&2; exit 1; }

  say "Collecting policy assignment identities under $MG_ID"
  local scope="/providers/Microsoft.Management/managementGroups/${MG_ID}"
  local principals
  principals=$(az policy assignment list --scope "$scope" \
    --query "[?starts_with(name, '${PREFIX}-')].{name:name, pid:identity.principalId}" -o json)

  local count
  count=$(echo "$principals" | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))')
  [[ "$count" == "0" ]] && { warn "no assignments found with prefix '${PREFIX}-' - did Deploy run?"; exit 1; }
  ok "found $count assignment(s)"

  # The identities need to list the keys of the hub's authorization rule, and nothing more (Azure Monitor
  # roles page: ListKeys is what setting a diagnostic setting to an event hub requires). A custom role with
  # those actions and no DataActions replaces Azure Event Hubs Data Owner, which also grants Microsoft.EventHub/*
  # as DataActions. It is created once per tenant and made assignable in the namespace's subscription.
  local role_id
  role_id=$(_listkeys_role "/subscriptions/$(cut -d/ -f3 <<<"$NAMESPACE_ID")") || exit 1

  echo "$principals" | python3 -c 'import json,sys
for a in json.load(sys.stdin):
    if a.get("pid"): print(a["name"], a["pid"])' | while read -r name pid; do
    say "Granting '$LISTKEYS_ROLE_NAME' to $name ($pid)"
    _assign "$pid" ServicePrincipal "$role_id" "$NAMESPACE_ID"
  done

  # Defender for Cloud export as a trusted service (defenderExportAsTrustedService): Defender's own service
  # principal sends to the hub, and needs Azure Event Hubs Data Sender on it (Learn, continuous export to an
  # event hub behind a firewall).
  if [[ -n "$TRUSTED_HUB_ID" ]]; then
    local sp
    sp=$(az ad sp list --display-name "Windows Azure Security Resource Provider" --query "[0].id" -o tsv 2>&1) || sp=""
    if [[ -z "$sp" || "$sp" == *ERROR* ]]; then
      warn "FAILED: could not find the 'Windows Azure Security Resource Provider' service principal: $sp"
    else
      say "Granting Azure Event Hubs Data Sender to Windows Azure Security Resource Provider on the Defender hub"
      _assign "$sp" ServicePrincipal "$EH_DATA_SENDER" "$TRUSTED_HUB_ID"
    fi
  fi
}

# Create the key-reader role, or add this subscription to its assignable scopes; print its id.
_listkeys_role() {  # <assignable scope>
  local scope="$1" existing def
  existing=$(az role definition list --custom-role-only true --name "$LISTKEYS_ROLE_NAME" \
    --query "[0].{id:name, scopes:assignableScopes}" -o json 2>&1) || { warn "FAILED to read roles: $existing" >&2; return 1; }
  def=$(python3 - "$SCRIPT_DIR/../../_modules/eventhub-listkeys-role.json" "$scope" "$existing" <<'PY'
import json, sys
role = json.load(open(sys.argv[1]))
found = json.loads(sys.argv[3] or "null")
scopes = list((found or {}).get("scopes") or [])
if sys.argv[2] not in scopes:
    scopes.append(sys.argv[2])
role["AssignableScopes"] = scopes
if found:
    role["Id"] = found["id"]
print(json.dumps(role))
PY
)
  local verb=create
  [[ "$existing" != "null" && -n "$existing" ]] && verb=update
  local out
  if ! out=$(az role definition "$verb" --role-definition "$def" --query name -o tsv 2>&1); then
    warn "FAILED to $verb '$LISTKEYS_ROLE_NAME': $(tr -d '\n' <<<"$out" | head -c 300)" >&2
    return 1
  fi
  ok "role '$LISTKEYS_ROLE_NAME' ${verb}d (assignable in $scope)" >&2
  echo "$out"
}

# One role assignment; an existing one counts as present, any other error is printed, never swallowed.
# A just-created custom role can take a minute to replicate, so a RoleDefinitionDoesNotExist is retried.
_assign() {  # <principal-id> <principal-type> <role> <scope>
  local err try
  for try in 1 2 3 4 5 6; do
    if err=$(az role assignment create --assignee-object-id "$1" --assignee-principal-type "$2" \
        --role "$3" --scope "$4" --output none 2>&1); then
      ok "granted"; return 0
    elif grep -qiE 'RoleAssignmentExists|already exists' <<<"$err"; then
      ok "already present"; return 0
    elif grep -qiE 'RoleDefinitionDoesNotExist|does not exist' <<<"$err" && [[ $try -lt 6 ]]; then
      sleep "${GRANT_RETRY_SECONDS:-10}"
    else
      break
    fi
  done
  warn "FAILED: $(tr -d '\n' <<<"$err" | head -c 300)"
}

# -----------------------------------------------------------------------------
# Remediate - backfill existing resources
# -----------------------------------------------------------------------------
do_remediate() {
  local mg_scope="/providers/Microsoft.Management/managementGroups/${MG_ID}"
  # Where the remediation tasks live, and so which resources they reach: the whole management group,
  # or with -s one subscription inside it (a subscription just moved into the group keeps its existing
  # resources non-compliant until a task reaches them; new resources are remediated on create).
  local task_scope="$mg_scope"
  [[ -n "$SUBSCRIPTION_ID" ]] && task_scope="/subscriptions/${SUBSCRIPTION_ID}"

  # NOTE: 'az policy state trigger-scan' has no management-group scope - it scans the
  # CURRENT subscription only. Remediation below uses resourceDiscoveryMode
  # ReEvaluateCompliance, which re-evaluates in scope on its own, so this is a
  # convenience for the logged-in subscription rather than an estate-wide scan.
  say "Triggering a compliance scan for the current subscription (estate-wide re-evaluation is handled by ReEvaluateCompliance below)"
  az policy state trigger-scan --no-wait 2>/dev/null || warn "scan trigger skipped; continuing"

  say "Creating remediation tasks at $task_scope (up to $RESOURCE_COUNT resources each)"
  local assignments stamp
  stamp=$(date -u +%Y%m%d%H%M)
  assignments=$(az policy assignment list --scope "$mg_scope" \
    --query "[?starts_with(name, '${PREFIX}-')].{name:name, id:id, def:policyDefinitionId}" -o json)

  # One remediation task through the REST API rather than 'az policy remediation create': the CLI has no
  # resource-count option, and a task without resourceCount stops at 500 resources (Learn, remediation
  # task structure: default 500, maximum 50,000). Errors are printed, never swallowed.
  # The URL has no host, so az rest prefixes the active cloud's Resource Manager endpoint
  # (public, Government or China).
  _remediate() {  # <task-name> <assignment-id> [<definition-reference-id>]
    local body
    body=$(python3 -c 'import json,sys
p={"policyAssignmentId":sys.argv[1],"resourceDiscoveryMode":"ReEvaluateCompliance","resourceCount":int(sys.argv[3])}
if sys.argv[2]: p["policyDefinitionReferenceId"]=sys.argv[2]
print(json.dumps({"properties":p}))' "$2" "${3:-}" "$RESOURCE_COUNT")
    az rest --method PUT \
      --url "${task_scope}/providers/Microsoft.PolicyInsights/remediations/${1}?api-version=2021-10-01" \
      --body "$body" --output none 2>&1
  }

  echo "$assignments" | python3 -c 'import json,sys
for a in json.load(sys.stdin): print(a["name"], a["id"], a["def"])' | while read -r name aid defid; do
    if [[ "$defid" == *"policySetDefinitions"* ]]; then
      # Initiative: one remediation task per child policy, keyed by policyDefinitionReferenceId
      refs=$(az policy set-definition show --name "$(basename "$defid")" \
        --query "policyDefinitions[].policyDefinitionReferenceId" -o tsv 2>/dev/null || true)
      if [[ -z "$refs" ]]; then
        warn "$name: could not enumerate initiative members; remediate from the portal"
        continue
      fi
      n=0; failed=0
      while read -r ref; do
        [[ -z "$ref" ]] && continue
        if err=$(_remediate "rem-${name}-${ref:0:40}-${stamp}" "$aid" "$ref"); then
          n=$((n+1))
        else
          failed=$((failed+1)); warn "$name/$ref: $(tr -d '\n' <<<"$err" | head -c 300)"
        fi
      done <<< "$refs"
      ok "$name: $n remediation task(s) created, $failed failed"
    else
      if err=$(_remediate "rem-${name}-${stamp}" "$aid"); then
        ok "$name: remediation task created"
      else
        warn "$name: remediation task FAILED: $(tr -d '\n' <<<"$err" | head -c 300)"
      fi
    fi
  done

  warn "Remediation runs asynchronously. Track it under Policy > Remediation in the portal, or:"
  warn "  az policy remediation list --management-group $MG_ID -o table"
}

# -----------------------------------------------------------------------------
# Status - what is actually onboarded
# -----------------------------------------------------------------------------
do_status() {
  local scope="/providers/Microsoft.Management/managementGroups/${MG_ID}"

  say "Assignments under $MG_ID"
  az policy assignment list --scope "$scope" \
    --query "[?starts_with(name, '${PREFIX}-')].{name:name, displayName:displayName, enforcement:enforcementMode, identity:identity.principalId}" \
    -o table

  say "Subscriptions in scope"
  az account management-group show --name "$MG_ID" --expand --recurse \
    --query "children[?type=='/subscriptions'].{name:displayName, id:name}" -o table 2>/dev/null \
    || warn "could not enumerate child subscriptions"

  say "Compliance summary"
  az policy state summarize --management-group "$MG_ID" \
    --query "value[0].results.{nonCompliantResources:nonCompliantResources, nonCompliantPolicies:nonCompliantPolicies}" \
    -o json 2>/dev/null || warn "compliance data not yet available - allow ~30 minutes after assignment"
}

case "$ACTION" in
  Deploy|deploy)       do_deploy ;;
  Grant|grant)         do_grant ;;
  Remediate|remediate) do_remediate ;;
  Status|status)       do_status ;;
  All|all)             do_deploy; do_grant; do_remediate; do_status ;;
  *) echo "ERROR: unknown action '$ACTION'." >&2; usage ;;
esac
