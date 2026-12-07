#!/usr/bin/env bash
# =============================================================================
#  Abstract Security - install Microsoft Sentinel Content hub solutions, the way the portal does
#
#  Runs inside Microsoft.Resources/deploymentScripts (AzureCLI) as a user-assigned identity that holds Microsoft
#  Sentinel Contributor on the resource group. For each Content hub solution id it does what the portal's Install
#  button does (measured: the lab's hub-* deployments, evidence content-hub-install.json):
#
#    1. finds the solution in the workspace's Content hub catalog (contentProductPackages, filtered by contentId);
#    2. reads that package's packagedContent, the solution's own ARM template;
#    3. deploys it into this resource group as hub-<first 50 characters of the package id, dots as hyphens>, with
#       the workspace, its region, and every Deploy* switch the package declares set as the portal sets them:
#       true, except DeployCustomDetection and DeployDefenderWorkbook (Defender portal content), which the portal
#       left false.
#
#  Why a script and not a pure ARM resource: the catalog addresses a package by contentProductId, which is the
#  contentId plus -sl- plus uniqueString(contentId, 'Solution', contentId, version). The version is part of the name,
#  so a template could reach a package only by pinning a version, and would break the day Microsoft publishes the
#  next one (GET by contentId: 404, measured 2026-12-02).
#
#  What an install creates: connector PAGES (StaticUI, GenericUI tiles and Customizable definitions), rule, hunting,
#  workbook, parser and playbook TEMPLATES, parsers (saved searches), and the contentPackages record. It deploys no
#  Data Collection Rule, no table and no polling connector (RestApiPoller): those exist only inside connector templates
#  that someone must open and connect. So installing a solution never starts Microsoft's own collection for the vendor.
#
#  A solution already installed at the catalog's version is left alone, so re-running the deployment is safe.
#
#  Environment (set by the template):
#    WORKSPACE         Log Analytics workspace name (Microsoft Sentinel on), in RESOURCE_GROUP
#    RESOURCE_GROUP    resource group of the workspace; the solution deployments go here
#    SUBSCRIPTION_ID   its subscription
#    WORKSPACE_REGION  the workspace's region
#    CONTENT_IDS       space-separated Content hub solution ids (contentId)
#    RBAC_WAIT_MINUTES how long to retry while the identity's role assignment propagates
# =============================================================================
set -euo pipefail

log()  { printf '==> %s\n' "$*"; }
ok()   { printf '    + %s\n' "$*"; }
warn() { printf '    ! %s\n' "$*"; }
die()  { printf '    X %s\n' "$*" >&2; exit 1; }

: "${WORKSPACE:?WORKSPACE not set}"
: "${RESOURCE_GROUP:?RESOURCE_GROUP not set}"
: "${SUBSCRIPTION_ID:?SUBSCRIPTION_ID not set}"
: "${WORKSPACE_REGION:?WORKSPACE_REGION not set}"
: "${CONTENT_IDS:=}"
: "${RBAC_WAIT_MINUTES:=20}"
API="2024-09-01"
SI="https://management.azure.com/subscriptions/${SUBSCRIPTION_ID}/resourceGroups/${RESOURCE_GROUP}/providers/Microsoft.OperationalInsights/workspaces/${WORKSPACE}/providers/Microsoft.SecurityInsights"
WORK="$(mktemp -d)"
RESULTS="$WORK/results.jsonl"; : > "$RESULTS"

# arm ARGS...: az rest with a token of its own. The container signs in while the identity's role assignment is still
# propagating, so az's cached account list can lack the subscription. az rest looks the subscription of the URL up in that
# list and fails with "Subscription '...' not found" before it sends anything, on every retry. A token asked for without a
# subscription comes from the tenant-level account, and Azure then decides what the identity may do.
arm() {
  local token
  token=$(az account get-access-token --query accessToken -o tsv) && [ -n "$token" ] || return 1
  az rest --skip-authorization-header --headers "Authorization=Bearer $token" "$@"
}

# GET with retries: a role assignment made in the same deployment reaches the identity's token after minutes, so 401,
# 403 and AuthorizationFailed are retried for up to RBAC_WAIT_MINUTES; throttling, server errors and dropped
# connections are retried with exponential backoff (10, 20, 40, 60 s; 5 tries); anything else fails at once.
TRANSIENT='TooManyRequests|429|InternalServerError|ServiceUnavailable|GatewayTimeout|BadGateway|50[0234]|timed out|Connection (reset|aborted|refused)|RetryableError'
get() {
  local url="$1" out="$2" deadline=$(( $(date +%s) + RBAC_WAIT_MINUTES * 60 )) tries=0 delay=10
  while true; do
    if arm --method get --url "$url" -o json > "$out" 2> "$WORK/err"; then return 0; fi
    if grep -qiE 'AuthorizationFailed|Forbidden|401|403|InvalidAuthenticationToken' "$WORK/err" && [ "$(date +%s)" -lt "$deadline" ]; then
      warn "not authorised yet (role assignment propagating), retrying in 30s"; sleep 30; continue
    fi
    tries=$((tries + 1))
    if grep -qiE "$TRANSIENT" "$WORK/err" && [ "$tries" -lt 5 ]; then
      warn "transient error (try $tries/5), retrying in ${delay}s"; sleep "$delay"; delay=$(( delay * 2 )); [ "$delay" -gt 60 ] && delay=60; continue
    fi
    cat "$WORK/err" >&2; return 1
  done
}

# Runs $WORK/deployment.json as deployment $DEPLOYMENT and waits for it, through arm() for the same reason (az deployment
# needs the cached subscription). The end state goes to $WORK/state; on failure the reason is in $WORK/err.
deploy() {
  local url="https://management.azure.com/subscriptions/${SUBSCRIPTION_ID}/resourceGroups/${RESOURCE_GROUP}/providers/Microsoft.Resources/deployments/${DEPLOYMENT}?api-version=2022-09-01" misses=0
  arm --method put --url "$url" --body "@$WORK/deployment.json" -o none 2> "$WORK/err" || return 1
  while true; do
    if arm --method get --url "$url" --query properties.provisioningState -o tsv > "$WORK/state" 2> "$WORK/err"; then
      misses=0
      case "$(cat "$WORK/state")" in
        Succeeded) return 0 ;;
        Failed|Canceled) arm --method get --url "$url" --query properties.error -o json > "$WORK/err" 2>&1 || true; return 1 ;;
      esac
    else
      misses=$((misses + 1)); [ "$misses" -ge 5 ] && return 1
    fi
    sleep 10
  done
}

record() {  # contentId status [contentProductId version deployment]
  python3 - "$@" >> "$RESULTS" <<'PY'
import json, sys
a = sys.argv[1:] + [""] * 5
print(json.dumps({"contentId": a[0], "status": a[1], "contentProductId": a[2], "version": a[3], "deployment": a[4]}))
PY
}

[ -n "$CONTENT_IDS" ] || warn "no Content hub solution ids given"
for CID in $CONTENT_IDS; do
  log "Content hub solution $CID"
  get "${SI}/contentProductPackages?api-version=${API}&\$filter=properties/contentId%20eq%20'${CID}'" "$WORK/list.json" \
    || die "cannot read the Content hub catalog of ${WORKSPACE}: does the identity hold Microsoft Sentinel Contributor on ${RESOURCE_GROUP}?"
  read -r PID VERSION <<<"$(python3 - "$WORK/list.json" <<'PY'
import json, sys
v = [p for p in (json.load(open(sys.argv[1])).get("value") or []) if (p.get("properties") or {}).get("contentKind", "Solution") == "Solution"]
def key(p):
    return [int(x) if x.isdigit() else 0 for x in str((p.get("properties") or {}).get("version", "0")).split(".")]
v.sort(key=key, reverse=True)
print((v[0]["name"] + " " + v[0]["properties"].get("version", "")) if v else "- -")
PY
)"
  if [ "$PID" = "-" ]; then
    warn "not in this workspace's Content hub catalog - skipped"
    record "$CID" "not-in-catalog"; continue
  fi
  INSTALLED=""
  if get "${SI}/contentPackages?api-version=${API}&\$filter=properties/contentId%20eq%20'${CID}'" "$WORK/installed.json"; then
    INSTALLED="$(python3 -c "import json,sys; v=json.load(open(sys.argv[1])).get('value') or []; print(v[0]['properties'].get('version','') if v else '')" "$WORK/installed.json")"
  fi
  DEPLOYMENT="hub-$(printf '%s' "$PID" | tr '.' '-' | cut -c1-50)"
  if [ "$INSTALLED" = "$VERSION" ]; then
    ok "already installed at $VERSION - left alone"
    record "$CID" "already-installed" "$PID" "$VERSION" "$DEPLOYMENT"; continue
  fi
  get "${SI}/contentProductPackages/${PID}?api-version=${API}" "$WORK/pkg.json" || die "cannot read package $PID"
  python3 - "$WORK/pkg.json" "$WORK/deployment.json" "$WORKSPACE" "$WORKSPACE_REGION" "$RESOURCE_GROUP" "$SUBSCRIPTION_ID" <<'PY'
import json, sys
pkg, out, ws, region, rg, sub = sys.argv[1:7]
tpl = json.load(open(pkg))["properties"]["packagedContent"]
declared = {k.lower(): k for k in tpl.get("parameters") or {}}
want = {"workspace": ws, "workspace-location": region, "location": region, "resourcegroupname": rg, "subscription": sub}
params = {declared[k]: {"value": v} for k, v in want.items() if k in declared}
for low, name in declared.items():
    if low.startswith("deploy"):
        params[name] = {"value": low not in ("deploycustomdetection", "deploydefenderworkbook")}
json.dump({"properties": {"mode": "Incremental", "template": tpl, "parameters": params}}, open(out, "w"))
PY
  log "Installing $PID $VERSION (installed: ${INSTALLED:-none}) as deployment $DEPLOYMENT"
  deadline=$(( $(date +%s) + RBAC_WAIT_MINUTES * 60 )); tries=0; delay=10
  until deploy; do
    if grep -qiE 'AuthorizationFailed|Forbidden|LinkedAuthorizationFailed' "$WORK/err" && [ "$(date +%s)" -lt "$deadline" ]; then
      warn "deployment not authorised yet, retrying in 30s"; sleep 30; continue
    fi
    # A deployment of the same name still running (DeploymentActive) or a transient error: back off and retry; the
    # install is a redeploy of the same package, so a retry is safe.
    tries=$((tries + 1))
    if grep -qiE "DeploymentActive|Conflict|$TRANSIENT" "$WORK/err" && [ "$tries" -lt 5 ]; then
      warn "deployment busy or transient error (try $tries/5), retrying in ${delay}s"; sleep "$delay"; delay=$(( delay * 2 )); [ "$delay" -gt 60 ] && delay=60; continue
    fi
    head -c 2000 "$WORK/err" >&2
    die "installing $PID failed (deployment $DEPLOYMENT in $RESOURCE_GROUP has the details)"
  done
  ok "installed: $(cat "$WORK/state")"
  record "$CID" "installed" "$PID" "$VERSION" "$DEPLOYMENT"
done

python3 - "$RESULTS" > "$AZ_SCRIPTS_OUTPUT_PATH" <<'PY'
import json, sys
rows = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
print(json.dumps({"solutions": rows,
                  "installed": [r["contentId"] for r in rows if r["status"] == "installed"],
                  "alreadyInstalled": [r["contentId"] for r in rows if r["status"] == "already-installed"],
                  "notInCatalog": [r["contentId"] for r in rows if r["status"] == "not-in-catalog"]}))
PY
ok "done"
