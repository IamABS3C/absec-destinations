# Read access to a Key Vault: one role assignment

<!-- Generated from template.yml by `python -m tools.templates generate`. Do not edit. -->

<picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/IamABS3C/absec-destinations/main/shared/brand/abstract-logo-white.svg"><img src="https://raw.githubusercontent.com/IamABS3C/absec-destinations/main/shared/brand/abstract-logo-black.svg" alt="Abstract Security" height="40"></picture>

A small helper that grants one role to one principal on an existing Key Vault. The Sentinel destination templates call it as a module to give their identities Key Vault Secrets Officer or Secrets User on the vault that holds the client secret.

**Cloud:** azure · **Role:** access · **Scope:** resource-group

![How Read access to a Key Vault: one role assignment fits together](diagram.png)

Editable source: [diagram.drawio](diagram.drawio)

Not sure this is the right one, or what to deploy before it? Answer a few questions in [the setup guide](https://github.com/IamABS3C/absec-destinations/blob/main/destinations/microsoft-sentinel/guides/azure/GUIDE.md).

## Deploy

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2FIamABS3C%2Fabsec-destinations%2Fmain%2Fdestinations%2Fmicrosoft-sentinel%2Ftemplates%2Fazure-access-key-vault-secrets-reader%2Fazuredeploy.json/createUIDefinitionUri/https%3A%2F%2Fraw.githubusercontent.com%2FIamABS3C%2Fabsec-destinations%2Fmain%2Fdestinations%2Fmicrosoft-sentinel%2Ftemplates%2Fazure-access-key-vault-secrets-reader%2FcreateUiDefinition.json)

Or from a shell, in this folder:

```bash
az group create -n RESOURCE_GROUP -l LOCATION   # skip if it exists
./deploy.sh RESOURCE_GROUP
./deploy.sh RESOURCE_GROUP --yes
```

`./deploy.sh RESOURCE_GROUP` previews the change with what-if and changes nothing; adding `--yes` deploys. Add `--parameters NAME=VALUE` after the scope to override a parameter.

## Prerequisites

- An existing Key Vault in the target resource group
- The principal's object ID and the role definition ID; set principalType for a freshly created identity to avoid PrincipalNotFound

## Parameters

| Name | Type | Required | Description | Find it |
|---|---|---|---|---|
| `keyVaultName` | string | yes | Name of the existing Key Vault the role is granted on, in the deployment resource group. | `az keyvault list -g <resource-group> --query [].name -o tsv` |
| `principalId` | string | yes | Object ID of the identity receiving the role (a service principal, user or group), not its application (client) ID. | `az ad sp show --id <application-client-id> --query id -o tsv` |
| `roleDefinitionId` | string | yes | Full resource ID of the role definition to grant, for example the built-in Key Vault Secrets User or Key Vault Secrets Officer role. | `az role definition list --name "Key Vault Secrets User" --query [].id -o tsv` |
| `principalType` | string | no | Principal type of principalId. Set it for a freshly created identity to avoid PrincipalNotFound while the directory replicates; leave empty when the type is not known (for example a user or group supplied by the deployer). |  |

## Permissions

- **Owner, or Contributor plus User Access Administrator (or Role Based Access Control Administrator)** on The resource group the template is deployed to: Deployer: Running the deployment needs Microsoft.Resources/deployments/*, which Contributor and Owner include; the role assignment needs a role-assignment role. User Access Administrator and Role Based Access Control Administrator alone do not include Microsoft.Resources/deployments/*, so on their own the deploy fails validation with AuthorizationFailed.
- **Rights to create role assignments on the vault** on The Key Vault's resource group: Deployer: For a vault in another resource group, the deployer needs role-assignment rights there too.

## Creates

- One role assignment scoped to the named Key Vault, with a deterministic name derived from the vault, principal and role

## Never touches

- The Key Vault itself, its secrets, keys, access policies and network rules (it is referenced as an existing resource)
- Any other role assignment on the vault or anywhere else

## Outputs

