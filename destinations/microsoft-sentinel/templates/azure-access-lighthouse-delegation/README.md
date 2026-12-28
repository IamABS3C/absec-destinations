# Central operations access: one subscription, by Lighthouse

<!-- Generated from template.yml by `python -m tools.templates generate`. Do not edit. -->

<picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/IamABS3C/absec-destinations/main/shared/brand/abstract-logo-white.svg"><img src="https://raw.githubusercontent.com/IamABS3C/absec-destinations/main/shared/brand/abstract-logo-black.svg" alt="Abstract Security" height="40"></picture>

For organizations with more than one Microsoft Entra tenant. Delegates one subscription to your own central operations tenant (never an Abstract tenant) with Azure Lighthouse, so that tenant's team can assign the log-streaming policies, grant their remediation identities, and run remediation tasks without guest accounts. Abstract does not use this delegation; it reads each Event Hub with its own Listen rule or app registration.

**Cloud:** azure · **Role:** access · **Scope:** subscription

![How Central operations access: one subscription, by Lighthouse fits together](diagram.png)

Editable source: [diagram.drawio](diagram.drawio)

## When to use

Your Azure estate spans more than one Microsoft Entra tenant and one central team operates log onboarding for all of them.

**Not for:** A single tenant: assign the management-group policy directly. Also not a way to give Abstract access; Abstract reads each Event Hub with its own rule or app registration.

Not sure this is the right one, or what to deploy before it? Answer a few questions in [the setup guide](https://github.com/IamABS3C/absec-destinations/blob/main/destinations/microsoft-sentinel/guides/azure/GUIDE.md).

## Deploy

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2FIamABS3C%2Fabsec-destinations%2Fmain%2Fdestinations%2Fmicrosoft-sentinel%2Ftemplates%2Fazure-access-lighthouse-delegation%2Fazuredeploy.json/uiFormDefinitionUri/https%3A%2F%2Fraw.githubusercontent.com%2FIamABS3C%2Fabsec-destinations%2Fmain%2Fdestinations%2Fmicrosoft-sentinel%2Ftemplates%2Fazure-access-lighthouse-delegation%2FuiFormDefinition.json)

Or from a shell, in this folder:

```bash
./deploy.sh LOCATION
./deploy.sh LOCATION --yes
```

`./deploy.sh LOCATION` previews the change with what-if and changes nothing; adding `--yes` deploys. Add `--parameters NAME=VALUE` after the scope to override a parameter.

## Prerequisites

- The managing tenant ID, and the object ID of a security group (not an individual user) in that tenant
- Microsoft.ManagedServices registered on the subscription
- The managing tenant must be a different tenant from the subscription's own tenant
- Decide whether the managing tenant may remove the delegation (allowManagingTenantToRemove); if not, only this tenant can remove it

## Cost

Azure Lighthouse has no charge.

## Parameters

| Name | Type | Required | Description | Find it |
|---|---|---|---|---|
| `managingTenantId` | string | yes | Tenant ID of the managing tenant, your own organization's central operations tenant. It is never an Abstract tenant; Abstract does not use this delegation. It must differ from this subscription's own tenant. | `az account show --query tenantId -o tsv` |
| `offerName` | string | no | Name shown for this delegation in both tenants (Service providers and My customers pages). |  |
| `offerDescription` | string | no | Description shown with the delegation. |  |
| `operatorsPrincipalId` | string | yes | Object ID of a security group (recommended) or service principal in the managing tenant that operates the log onboarding. | `az ad group show --group "<group name>" --query id -o tsv` |
| `operatorsDisplayName` | string | no | Display name for operatorsPrincipalId, shown on the delegation. |  |
| `allowManagingTenantToRemove` | bool | no | Give the operators group the Managed Services Registration assignment Delete Role so the managing tenant can remove this delegation itself. Without it only this tenant can remove it. |  |
| `remediationPrincipalId` | string | no | Object ID of a principal in the managing tenant that may assign roles to the policy assignments' managed identities in this tenant (User Access Administrator, limited by Lighthouse to delegatedRoleDefinitionIds). Leave empty to grant those roles locally instead. |  |
| `remediationDisplayName` | string | no | Display name for remediationPrincipalId. |  |
| `delegatedRoleDefinitionIds` | array | no | Built-in role IDs remediationPrincipalId may assign to managed identities in this tenant. The default, Monitoring Contributor, is what the Activity Log policy needs. Add Contributor (b24988ac-6180-42a0-ab88-20f7382dd24c) for the Defender for Cloud export policy. User Access Administrator and Owner are refused by Lighthouse. |  |

## Permissions

- **Owner (or any role with Microsoft.Authorization/roleAssignments/write)** on The subscription being delegated, in its own tenant: Deployer: Creating a Lighthouse registration assignment is a delegation of access, which Azure requires an Owner-level right for.
- **Microsoft.ManagedServices resource provider registered** on The subscription being delegated: Deployer: Register it once with az provider register --namespace Microsoft.ManagedServices --wait (needs the /register/action right, which Contributor and Owner hold).
- **Reader, Monitoring Contributor and Resource Policy Contributor (built-in, delegated)** on The delegated subscription, from the managing tenant: Operators group: Read resources, create and read diagnostic settings, create policy assignments and remediation tasks at subscription scope. Lighthouse accepts only built-in roles without DataActions.
- **Managed Services Registration assignment Delete Role (optional, delegated)** on The delegated subscription, from the managing tenant: Operators group: Lets the managing tenant remove this delegation itself (allowManagingTenantToRemove).
- **User Access Administrator limited to delegatedRoleDefinitionIds (optional, delegated)** on The delegated subscription, from the managing tenant: Remediation principal: Assigns only the listed built-in roles, and only to managed identities in this tenant, which is what a DeployIfNotExists assignment created from the managing tenant needs.

## Creates

- One Azure Lighthouse registration definition naming the managing tenant and the authorizations
- One registration assignment that applies it to this subscription

## Never touches

- Any other subscription; delegate each one, or use the management-group policy route described in the design
- Resources, diagnostic settings and policy assignments in the subscription; it only grants access to manage them
- Microsoft Entra ID, users and groups in either tenant
- Event Hubs and their keys; roles with DataActions, such as Azure Event Hubs Data Owner, cannot be delegated

## Outputs

- `registrationDefinitionId`
- `registrationAssignmentId`
- `subscriptionId`
- `managingTenantId`

## Verify

| Check | Command | Healthy when |
|---|---|---|
| The delegation exists in this tenant | `az managedservices assignment list --include-definition true --query "[].{name:properties.registrationDefinition.properties.registrationDefinitionName,managedBy:properties.registrationDefinition.properties.managedByTenantId,state:properties.provisioningState}" -o table` | One row with the offer name, the managing tenant ID and state Succeeded. |
| The managing tenant sees the subscription | `az account list --refresh --query "[?id=='<subscription-id>'].{name:name,tenant:tenantId,home:homeTenantId}" -o table` | The subscription is listed; tenantId is the managing tenant and homeTenantId is the subscription's own tenant. |
