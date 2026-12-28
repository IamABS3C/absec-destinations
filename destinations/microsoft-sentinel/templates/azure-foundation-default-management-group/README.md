# New subscriptions land in your onboarding management group

<!-- Generated from template.yml by `python -m tools.templates generate`. Do not edit. -->

<picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/IamABS3C/absec-destinations/main/shared/brand/abstract-logo-white.svg"><img src="https://raw.githubusercontent.com/IamABS3C/absec-destinations/main/shared/brand/abstract-logo-black.svg" alt="Abstract Security" height="40"></picture>

A brand-new subscription lands in the root management group by default, outside the group the log-streaming policies are assigned to, so it misses them. This sets the tenant's default management group for new subscriptions to that group. Policy then evaluates each new subscription as it arrives and turns on its Activity Log stream and Defender for Cloud export without anyone running a template for it.

**Cloud:** azure · **Role:** foundation · **Scope:** tenant

![How New subscriptions land in your onboarding management group fits together](diagram.png)

Editable source: [diagram.drawio](diagram.drawio)

## When to use

You assigned the log-streaming policies at a management group below the root, and subscriptions are created in the portal or by teams who do not pick a management group.

**Not for:** The policies are assigned at the root management group (new subscriptions are already in scope), or every subscription is created by a vending process that places it in the right group.

Not sure this is the right one, or what to deploy before it? Answer a few questions in [the setup guide](https://github.com/IamABS3C/absec-destinations/blob/main/destinations/microsoft-sentinel/guides/azure/GUIDE.md).

## Deploy

From a shell, in this folder:

```bash
./deploy.sh LOCATION
./deploy.sh LOCATION --yes
```

`./deploy.sh LOCATION` previews the change with what-if and changes nothing; adding `--yes` deploys. Add `--parameters NAME=VALUE` after the scope to override a parameter.

## Prerequisites

- The target management group exists and the log-streaming policies are assigned to it (azure-source-all-logs-management-group-policy)
- Read the current settings first, and pass requireAuthorizationForGroupCreation unchanged unless you mean to change it: az account management-group hierarchy-settings list --name &lt;tenant-id&gt; -o json

## Cost

No charge for the setting. Each new subscription starts streaming its Activity Log, which adds Event Hubs volume.

## Parameters

| Name | Type | Required | Description | Find it |
|---|---|---|---|---|
| `defaultManagementGroupId` | string | yes | ID (not display name) of the management group new subscriptions should land in, the group the log-streaming policies are assigned to. To undo, pass the tenant ID, which is the root management group's ID. | `az account management-group list --query "[].{id:name,name:displayName}" -o table` |
| `requireAuthorizationForGroupCreation` | bool | yes | Current value of the tenant's "require write permissions for creating new management groups" setting. It is written together with the default group, so pass what the tenant has today unless you mean to change it. | `az account management-group hierarchy-settings list --name <tenant-id> --query "value[0].requireAuthorizationForGroupCreation"` |

## Permissions

- **Hierarchy Settings Administrator** on The root management group (Tenant Root Group): Deployer: Holds Microsoft.Management/managementgroups/settings/write and /read, which is all that changing the hierarchy settings needs. Owner on the root management group also works.
- **Microsoft.Resources/deployments/* at tenant scope** on The tenant root scope "/": Deployer: Any tenant-scope deployment needs it. A Global Administrator can elevate, grant it, and remove it again afterwards, as for the Entra ID logs template. Not needed for the portal path (Management groups, root group, Settings, Change default management group).

## Creates

- The root management group's hierarchy settings (resource default): the default management group for new subscriptions, and the existing requireAuthorizationForGroupCreation value written back

## Never touches

- Existing subscriptions; they stay where they are, and only subscriptions created afterwards land in the new group
- Policy assignments, role assignments and the management groups themselves
- Subscriptions created through a process that names its own management group, such as a subscription-vending pipeline

## Outputs

- `rootManagementGroupId`
- `defaultManagementGroup`
- `requireAuthorizationForGroupCreation`

## Verify

| Check | Command | Healthy when |
|---|---|---|
| The setting points at your group | `az account management-group hierarchy-settings list --name <tenant-id> --query "value[0].{default:defaultManagementGroup,requireAuth:requireAuthorizationForGroupCreation}" -o json` | default is /providers/Microsoft.Management/managementGroups/&lt;your mg-id&gt; and requireAuth is unchanged. |
| A new subscription is covered | `az account management-group subscription show-sub-under-mg --name <mg-id> --subscription <new-subscription-id>; az monitor diagnostic-settings subscription list --subscription <new-subscription-id> -o table` | The new subscription sits under your group, and within about 30 minutes of its creation it carries the policy's Activity Log diagnostic setting. |
