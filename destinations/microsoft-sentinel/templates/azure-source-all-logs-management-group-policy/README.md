# Activity and resource logs to Abstract: management group, by Policy

<!-- Generated from template.yml by `python -m tools.templates generate`. Do not edit. -->

<picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/IamABS3C/absec-destinations/main/shared/brand/abstract-logo-white.svg"><img src="https://raw.githubusercontent.com/IamABS3C/absec-destinations/main/shared/brand/abstract-logo-black.svg" alt="Abstract Security" height="40"></picture>

Assign once at a management group and every subscription in it, today's and every one added later, streams to the Abstract Event Hub and drifts back into compliance if a setting is removed. Covers the Activity Log, resource logs, Azure SQL auditing and Defender for Cloud export, each a separate Azure mechanism.

**Cloud:** azure · **Role:** source · **Scope:** management-group

![How Activity and resource logs to Abstract: management group, by Policy fits together](diagram.png)

Editable source: [diagram.drawio](diagram.drawio)

## When to use

Any estate with more than about three subscriptions, or any estate that will grow.

**Not for:** A genuine single-subscription estate or short pilot (use the Activity Log template), and Entra ID identity logs, which are tenant-scope.

Not sure this is the right one, or what to deploy before it? Answer a few questions in [the setup guide](https://github.com/IamABS3C/absec-destinations/blob/main/destinations/microsoft-sentinel/guides/azure/GUIDE.md).

## Deploy

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2FIamABS3C%2Fabsec-destinations%2Fmain%2Fdestinations%2Fmicrosoft-sentinel%2Ftemplates%2Fazure-source-all-logs-management-group-policy%2Fazuredeploy.json/uiFormDefinitionUri/https%3A%2F%2Fraw.githubusercontent.com%2FIamABS3C%2Fabsec-destinations%2Fmain%2Fdestinations%2Fmicrosoft-sentinel%2Ftemplates%2Fazure-source-all-logs-management-group-policy%2FuiFormDefinition.json)

Or from a shell, in this folder:

```bash
./deploy.sh MANAGEMENT_GROUP_ID LOCATION
./deploy.sh MANAGEMENT_GROUP_ID LOCATION --yes
```

`./deploy.sh MANAGEMENT_GROUP_ID LOCATION` previews the change with what-if and changes nothing; adding `--yes` deploys. Add `--parameters NAME=VALUE` after the scope to override a parameter.

## Prerequisites

- A management group that holds the subscriptions to cover: pick one (./deploy.sh access Check lists them), or create one (./deploy.sh access MgCreate -m &lt;mg-id&gt;) and move subscriptions in (./deploy.sh access MgAddSub -m &lt;mg-id&gt; -s &lt;subscription-id&gt;). A deployer without Owner on it gets the two roles from ./deploy.sh access Grant --for log-policy --assignee &lt;user&gt; -m &lt;mg-id&gt;; ./deploy.sh access Revoke undoes what access recorded
- Deploy the Event Hub source stack first; one namespace per region that holds regional resources, each with a Send-capable rule
- Hub names passed here must match hubs the source stack actually created; add resource to its hubSources for a resource-log hub
- Decide report-only versus enforce before assigning. Copy examples/default.parameters.json (effect AuditIfNotExists, enforcementMode DoNotEnforce: it writes no diagnostic settings, though it still creates the assignments and their identities' role assignments), put in your Send rule IDs and one regions row per region, and run scripts/deploy-log-streams.sh -a Deploy -m &lt;mg-id&gt; -p &lt;your copy&gt;. Read the compliance counts, then set effect DeployIfNotExists and enforcementMode Default in the same copy and deploy again, which writes settings everywhere. ./deploy.sh --enforce on its own reads the empty parameters.example.json, so it assigns no Event Hub rule and no regions: always pass your own values
- Enforcing is not the end: run -a Grant once per namespace, then -a Remediate, or existing subscriptions and resources never send
- At most 5 diagnostic settings per resource; existing exports count

## Cost

Azure Policy and diagnostic settings are free; the volume they switch on is not. Run report-only first and read the resource counts before enforcing, because allLogs across an uninventoried estate is the surprise.

## Parameters

| Name | Type | Required | Description | Find it |
|---|---|---|---|---|
| `assignmentLocation` | string | no | Region the policy assignments' managed identities are created in. Unrelated to where logs are collected - any region you operate in is fine. |  |
| `namePrefix` | string | no | Prefix for every policy assignment name created here. Capped at 6: management-group policy assignment names have a 24-character limit (verified in the Azure resource naming rules), and the longest name built here is &lt;prefix&gt;-r-&lt;13-char hash&gt; = 22. |  |
| `effect` | string | no | Policy effect. Use AuditIfNotExists for a dry run that reports what WOULD be onboarded without changing anything, then switch to DeployIfNotExists. |  |
| `enforcementMode` | string | no | Assignments are created but not enforced when DoNotEnforce - use it to preview compliance before letting the policy deploy anything. |  |
| `enableActivityLog` | bool | no | Onboard every subscription's Activity Log to the Abstract Event Hub. |  |
| `activityLogAuthorizationRuleId` | string | no | Resource ID of an Event Hubs namespace authorization rule with Send rights, used for the Activity Log stream. Use the abstractDiagnosticsAuthRuleId output of main.bicep. Format: /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.EventHub/namespaces/{ns}/authorizationrules/{rule} | `az eventhubs namespace authorization-rule list -g <resource-group> --namespace-name <namespace> --query "[?name=='abstract-diagnostics-send'].id" -o tsv` |
| `activityLogEventHubName` | string | no | Event Hub that receives the Activity Log stream. It must already exist - Azure Policy never creates hubs. | `az eventhubs eventhub list -g <resource-group> --namespace-name <namespace> --query [].name -o tsv` |
| `activityLogCategories` | array | no | Activity Log categories to export. Default is all eight. |  |
| `enableResourceLogs` | bool | no | Onboard resource logs (Key Vault, NSG, Front Door, AKS, Cosmos DB, ~140 resource types) to the Abstract Event Hub. |  |
| `categoryGroup` | string | no | Which category group to collect. allLogs is everything the resource emits; audit is the control-plane/data-access subset. allLogs is the Abstract default - filtering happens in the pipeline, not at the source. |  |
| `regions` | array | no | One entry per region that holds regional resources. Azure Monitor REQUIRES the Event Hub to be in the same region as the monitored resource, so each region needs its own namespace and its own assignment. [ { location: 'eastus', authorizationRuleId: '/subscriptions/.../authorizationrules/abstract-diagnostics-send', eventHubName: 'abs-prod-resource' } ] |  |
| `resourceTypeList` | array | no | Restrict the resource-log initiative to specific resource types. Empty = every supported type (recommended). |  |
| `diagnosticSettingName` | string | no | Name given to the diagnostic settings the policy creates. Pick something recognisable so operators know not to delete it by hand. |  |
| `enableSqlAuditing` | bool | no | Also enable Azure SQL server auditing to the Event Hub. SQL auditing is NOT a diagnostic setting, so the resource-log initiative does not cover it. |  |
| `enableDefenderExport` | bool | no | Also export Defender for Cloud recommendations and alerts (defenderExportedDataTypes) to the Event Hub. Another separate mechanism (continuous export), not a diagnostic setting. |  |
| `defenderExportResourceGroup` | string | no | Resource group the Defender continuous-export resource is created in, inside every in-scope subscription. |  |
| `defenderEventHubAuthorizationRuleId` | string | no | HUB-level Event Hubs authorization rule with Send rights for the Defender export. Unlike the other policies here this one wants a rule on the hub itself, not the namespace rule: continuous export lists only the hub's own rules. Format: /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.EventHub/namespaces/{ns}/eventhubs/{hub}/authorizationRules/{rule}. The foundation creates it on the mdc hub (abstract-mdc-send, Send) and emits its id as defenderForCloudSendRuleId. The policy reads the rule's key with listKeys, so the assignment identity needs that right on the namespace (the Grant step gives it). | `az deployment group show -g <resource-group> -n azure-foundation-event-hub --query properties.outputs.defenderForCloudSendRuleId.value -o tsv` |
| `defenderExportAsTrustedService` | bool | no | Export Defender for Cloud data as a trusted service (built-in af9f6c70) instead of with the hub rule's key (built-in cdfcce10). Use it when the namespace is behind a firewall. The hub is taken from defenderEventHubAuthorizationRuleId, and Defender's service principal (Windows Azure Security Resource Provider) needs Azure Event Hubs Data Sender on that hub, which scripts/deploy-log-streams.sh -a Grant -t &lt;hub-id&gt; gives. Turning it on creates a second assignment (&lt;prefix&gt;-defender-t); delete &lt;prefix&gt;-defender by hand. |  |
| `defenderExportedDataTypes` | array | no | Defender for Cloud data types to export, by the built-in policy cdfcce10's own names (anything else fails the assignment). The default streams recommendations and alerts; the secure-score, compliance and snapshot types add volume and are opt-in. |  |
| `defenderAlertSeverities` | array | no | Alert severities exported from Defender for Cloud. |  |
| `enableAutomaticRemediation` | bool | no | Create a remediation task automatically whenever one of this pack's assignments reports a NonCompliant resource. A Policy state system topic at this management group feeds a Logic App whose managed identity holds Resource Policy Contributor here. Off by default; the default is remediation on request with scripts/deploy-log-streams.sh -a Remediate. |  |
| `automationSubscriptionId` | string | no | Subscription that holds the automatic-remediation resource group (Logic App and Event Grid system topic). Required when enableAutomaticRemediation is true. |  |
| `automationResourceGroupName` | string | no | Resource group created for the automatic-remediation resources. |  |

## Permissions

- **Resource Policy Contributor** on The target management group: Deployer: Create the policy definition and assignments.
- **User Access Administrator or Role Based Access Control Administrator** on The target management group: Deployer: The assignment creates role assignments for the DeployIfNotExists identities.
- **Global Administrator with Access management for Azure resources elevation** on Tenant root management group only: Deployer: Required only when assigning at the tenant root.
- **Management Group Contributor** on The root management group: Deployer: Only to create a new management group when the tenant requires write permission for it (hierarchy protection). Otherwise any Entra user can create one and becomes its Owner, which covers every deployer role above. ./deploy.sh access Check shows which applies.
- **Monitoring Contributor** on The management group: Policy remediation identity: Writes diagnostic settings across in-scope subscriptions.
- **listKeys on the Event Hub authorization rule** on The Event Hubs namespace, usually in a different subscription: Policy remediation identity: Needed to create settings that stream to the hub. The Grant action creates a custom role with read and listKeys on authorization rules and no DataActions (_modules/eventhub-listkeys-role.json) and assigns it on the namespace; creating it needs User Access Administrator in the namespace's subscription.
- **Azure Event Hubs Data Sender** on The Defender for Cloud hub, only with defenderExportAsTrustedService: Defender's service principal (Windows Azure Security Resource Provider) sends as a trusted service; Grant -t &lt;hub-id&gt; assigns it.
- **Resource Policy Contributor** on The management group, only with enableAutomaticRemediation: Automatic-remediation Logic App identity: creates remediation tasks; the tasks deploy with each assignment's own identity.

## Creates

- A custom DeployIfNotExists policy definition and assignment for Activity Log to Event Hub (no Microsoft built-in exists for it)
- One assignment of the built-in resource-log initiative per region
- One assignment of the built-in Azure SQL auditing policy per region
- An optional Defender for Cloud continuous-export assignment (recommendations and alerts by default), with the key (cdfcce10) or as a trusted service (af9f6c70)
- Optional, off by default (enableAutomaticRemediation) - a resource group with an Event Grid system topic for Policy state events at the management group and a Logic App that creates remediation tasks for new NonCompliant states of this pack's assignments
- A system-assigned managed identity per assignment, with role assignments at the management group for remediation

## Never touches

- Event Hubs: Azure Policy never creates hubs, so every hub name passed in must already exist

## Outputs

- `managementGroupId`
- `eventHubsDataOwnerRoleId`
- `activityLogPrincipalId`
- `resourceLogPrincipalIds`
- `sqlAuditPrincipalIds`
- `onboardingSummary`

## Example parameter profiles

- `default.parameters.json`

## Verify

| Check | Command | Healthy when |
|---|---|---|
| The assignments exist and carry managed identities | `az policy assignment list --scope /providers/Microsoft.Management/managementGroups/<mg-id> --query "[].{name:name,identity:identity.principalId,enforcement:enforcementMode}"` | One assignment per enabled feature, each with a non-null principalId. |
| Compliance is being evaluated | `az policy state summarize --management-group <mg-id>` | Non-zero resource counts, with non-compliant resources falling after remediation. |
| A remediation task actually ran and succeeded | `az policy remediation list --management-group <mg-id> --query "[].{name:name, state:provisioningState, ok:deploymentStatus.successfulDeployments, failed:deploymentStatus.failedDeployments}" -o table` | Every task Succeeded with failed 0, not merely a compliance report. scripts/deploy-log-streams.sh -a Remediate prints tasks that fail to start; this list shows the ones that started and then failed. |
| Diagnostic settings now exist on a sample resource | `az monitor diagnostic-settings list --resource <resource-id> --query "[].{name:name,eventHub:eventHubName}"` | A setting pointing at the expected hub. |
