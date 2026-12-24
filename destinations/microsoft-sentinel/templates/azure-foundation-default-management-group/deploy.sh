#!/usr/bin/env bash
# Preview with what-if, then deploy with --yes. Parameters come from parameters.example.json
# (copy it and edit, or pass --parameters key=value after the region). Both parameters are required.
# Read the tenant's current settings first, so requireAuthorizationForGroupCreation keeps its value:
#   az account management-group hierarchy-settings list --name <tenant-id> -o json
# The deployer needs Hierarchy Settings Administrator on the root management group and rights to run
# a tenant-scope deployment (Microsoft.Resources/deployments/* at "/").
set -euo pipefail
cd "$(dirname "$0")"
MODE=what-if; ARGS=()
for a in "$@"; do [ "$a" = "--yes" ] && MODE=create || ARGS+=("$a"); done
# Validate first: on a missing right at "/", az 2.87 what-if dies in a Python traceback that hides
# the AuthorizationFailed message, while validate prints it plainly.
# A fixed deployment name per template keeps each template's outputs in its own history; a later --name wins.
az deployment tenant validate --name azure-foundation-default-management-group --location "${ARGS[0]:?location}" \
  --template-file azuredeploy.json --parameters @parameters.example.json "${ARGS[@]:1}" --output none
az deployment tenant "$MODE" --name azure-foundation-default-management-group --location "${ARGS[0]}" \
  --template-file azuredeploy.json --parameters @parameters.example.json "${ARGS[@]:1}"
