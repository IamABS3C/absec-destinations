#!/usr/bin/env bash
# Preview with what-if, then deploy with --yes. Run it signed in to the tenant that OWNS the subscription,
# as an Owner of that subscription (Microsoft.Authorization/roleAssignments/write is needed to delegate).
# Parameters come from parameters.example.json (copy it and edit, or pass --parameters key=value after
# the region). managingTenantId and operatorsPrincipalId have no default: pass them.
# Microsoft.ManagedServices must be registered on the subscription first:
#   az provider register --namespace Microsoft.ManagedServices --wait
set -euo pipefail
cd "$(dirname "$0")"
MODE=what-if; ARGS=()
for a in "$@"; do [ "$a" = "--yes" ] && MODE=create || ARGS+=("$a"); done
# A fixed deployment name per template keeps each template's outputs in its own history; a later --name wins.
az deployment sub "$MODE" --name azure-access-lighthouse-delegation --location "${ARGS[0]:?location}" \
  --template-file azuredeploy.json --parameters @parameters.example.json "${ARGS[@]:1}"
