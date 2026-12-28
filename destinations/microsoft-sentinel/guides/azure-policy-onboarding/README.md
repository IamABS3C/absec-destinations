# Azure Policy for onboarding at scale

Use Azure Policy so that every subscription in a management group sends its logs to your Event Hubs,
including subscriptions created next month, without deploying a template per subscription.

This page is for the engineer who sets it up. It covers what you need, the steps, what happens when a
subscription is added, and how to remove everything.

## What you get

- **Activity Log** from every subscription in the group, sent to one Event Hub.
- **Resource logs** (the `allLogs` category group, or the smaller `audit` group) from every supported
  resource type, sent to the Event Hub in the resource's own region.
- **SQL auditing** to the regional Event Hub.
- **Microsoft Defender for Cloud alerts and recommendations**, if you turn the option on. When your
  namespace is behind a firewall, Defender can export as a trusted service instead of with a key.
- **New subscriptions covered automatically**, once the tenant's default management group points at the
  group you assigned.
- **Several tenants**: repeat the setup in each tenant, and optionally delegate the subscriptions to your
  own operations tenant with Azure Lighthouse.
- **Automatic remediation, if you want it**: off by default. You can turn on a Logic App that starts a
  remediation task whenever one of the assignments reports a non-compliant resource.

Entra ID sign-in and audit logs and Defender XDR streaming are tenant settings that Azure Policy cannot
apply. Set them up once per tenant with the
[Entra ID logs template](../../templates/azure-source-entra-id-logs-tenant/README.md) and the
[log streams guide](../azure/azure-log-streams.md).

## Before you start

| You need | Role | Where |
|---|---|---|
| A management group that holds the subscriptions | Management Group Contributor, if you create it | Tenant |
| To assign the policies | Resource Policy Contributor **and** User Access Administrator, or Owner | The management group |
| To grant the policy identities access to the Event Hubs | User Access Administrator, or Owner | The subscription that holds each Event Hub namespace (the grant creates a custom role there) |
| To set the default group for new subscriptions | Hierarchy Settings Administrator | Tenant Root Group |
| To delegate with Lighthouse (optional) | Owner | Each delegated subscription |

You also need one Event Hub namespace **in every region where you have resources**. A diagnostic setting
can send resource logs to an Event Hub in the same region and no other, so a resource in a region with no
hub stays non-compliant. Deploy a namespace per region with the
[Event Hub foundation template](../../templates/azure-foundation-event-hub/README.md).

The [permissions guide](../azure/PERMISSIONS.md) explains each role and how to choose the group.

## Set it up

1. **Deploy an Event Hub namespace in each region** you use. Note each namespace's resource ID and the
   name of its send authorization rule.

2. **Assign the policies in audit mode.** The
   [log streams policy template](../../templates/azure-source-all-logs-management-group-policy/README.md)
   assigns them at the management group. Its default profile creates the policy assignments, the custom
   Activity Log definition and role assignments for the assignments' managed identities at the group, and
   writes no diagnostic settings: the policies report what they would change.

   ```bash
   cd destinations/microsoft-sentinel/templates/azure-source-all-logs-management-group-policy
   ./deploy.sh <management-group-id> <location>          # preview (what-if)
   ./deploy.sh <management-group-id> <location> --yes    # assign in audit mode
   ```

   Fill the `regions` parameter with one entry per region and its namespace.

3. **Read the compliance report.** In the Azure portal, open Policy → Compliance and filter on the
   assignments that start with your prefix (default `abs`). Non-compliant resources are the ones that will
   start sending logs.

4. **Enforce.** Assign again with `--enforce`, which uses DeployIfNotExists:

   ```bash
   ./deploy.sh <management-group-id> <location> --enforce --yes
   ```

5. **Grant each policy identity access to the Event Hubs.** The template cannot do this, because the
   namespaces usually sit outside the management group:

   ```bash
   ./scripts/deploy-log-streams.sh -a Grant -m <management-group-id> -n <namespace-resource-id>
   ```

   Run it once per namespace. It creates a custom role, **Abstract Event Hubs authorization rule key
   reader**, that can read the namespace's authorization rules and list their keys, and nothing else: it
   gives no access to the events in the hub. Each policy identity gets that role on the namespace.

   If Defender for Cloud exports as a trusted service (`defenderExportAsTrustedService`), add
   `-t <event-hub-resource-id>`. Defender's own service principal, Windows Azure Security Resource
   Provider, then gets Azure Event Hubs Data Sender on that hub.

6. **Bring existing resources in.** DeployIfNotExists acts on resources as they are created or changed.
   Resources that already exist need a remediation task:

   ```bash
   ./scripts/deploy-log-streams.sh -a Remediate -m <management-group-id>
   ```

   Each task covers up to 50,000 resources (`-c` sets another limit). Follow progress under Policy →
   Remediation.

   To have remediation start by itself instead, set `enableAutomaticRemediation` to `true` and
   `automationSubscriptionId` to the subscription that should hold the automation. The template then adds a
   resource group (`rg-abstract-policy-automation` by default) with an Event Grid system topic for policy
   state changes at your management group and a Logic App. The Logic App's managed identity gets Resource
   Policy Contributor at the group, and it creates a remediation task for each non-compliant resource that
   your assignments report. Leave it off if you want every remediation to be a decision someone makes.

7. **Point new subscriptions at the group.** A new subscription lands in the Tenant Root Group unless you
   change the default. In the Azure portal: Management groups → Tenant Root Group → Settings → Change
   default management group. Or deploy the
   [default management group template](../../templates/azure-foundation-default-management-group/README.md)
   at tenant scope:

   The template writes two settings together, so read the current value of the second one before you run it:

   ```bash
   az account management-group hierarchy-settings list --name <tenant-id> -o json   # note requireAuthorizationForGroupCreation
   cd destinations/microsoft-sentinel/templates/azure-foundation-default-management-group
   ./deploy.sh <location> --parameters defaultManagementGroupId=<management-group-id> \
     requireAuthorizationForGroupCreation=<current value>                            # validate and preview
   ./deploy.sh <location> --parameters defaultManagementGroupId=<management-group-id> \
     requireAuthorizationForGroupCreation=<current value> --yes                      # apply
   ```

   Keep `requireAuthorizationForGroupCreation` at its current value (`false` when the list returns no
   settings), or you change who may create management groups.

   This setting applies to every new subscription in the tenant, so agree it with whoever owns the
   management group hierarchy.

8. **Check it.** After about 30 minutes, `./scripts/deploy-log-streams.sh -a Status -m <management-group-id>`
   prints the compliance summary, and the Event Hubs show incoming messages.

## What happens when a subscription is added

| How the subscription arrives | What Azure does | What you do |
|---|---|---|
| Created, with the default group set (step 7) | It lands in your group. Azure Policy evaluates it within about 30 minutes and deploys the Activity Log and Defender export settings. Every resource created in it afterwards gets its diagnostic setting as it is created | Run `-a Remediate -m <group> -s <subscription-id>` once, to be certain the subscription-level settings are in place |
| Moved into the group with resources already in it | The subscription is evaluated within about 30 minutes. Existing resources are marked non-compliant but are not changed | Run `./scripts/deploy-log-streams.sh -a Remediate -m <group> -s <subscription-id>` |
| Created by your subscription vending process | Vending places it in its management group, so it behaves like a created subscription when that group is yours | Same as for a created subscription |
| In a region with no Event Hub | Its resources stay non-compliant | Deploy a namespace in that region, add the region to `regions`, assign again, grant, remediate |
| In another tenant | Nothing: policy assignments do not cross tenants | Repeat the setup in that tenant |

## More than one tenant

Set up each tenant on its own: its regional Event Hubs, its management-group assignments and its default
group. Connect each namespace to Abstract as its own integration. Logs stay in the tenant that produced
them.

If one operations team manages all the tenants, delegate each subscription to that team's tenant with the
[Lighthouse delegation template](../../templates/azure-access-lighthouse-delegation/README.md).
It gives a group in your operations tenant Reader, Monitoring Contributor and Resource Policy Contributor,
and can let that tenant remove the delegation. Lighthouse delegates subscriptions and resource groups,
not management groups, so deploy it in each subscription you want to manage.

The managing tenant is always your own organization's operations tenant, never an Abstract tenant.
Abstract does not use the delegation: it reads each Event Hub through that tenant's own integration.

Two set-ups are not supported:

- **One tenant's logs sent to another tenant's Event Hub.** Each tenant keeps its own regional hubs.
- **Delegating a whole management group with a policy.** Microsoft's method for that gives the policy's
  identity Owner on the management group. Deploy the delegation template in each subscription instead.

## Remove it

Work in this order so nothing is left half-configured:

1. **Delete the policy assignments** at the management group (Policy → Assignments, or
   `az policy assignment delete --name <name> --scope /providers/Microsoft.Management/managementGroups/<id>`).
   Existing diagnostic settings stay in place; they are separate resources.
2. **Delete the custom Activity Log definition** (`<prefix>-activitylog-to-eventhub`) at the group.
3. **Remove the role assignments** the assignment identities held on the group and on each namespace, then
   delete the custom role **Abstract Event Hubs authorization rule key reader**
   (`az role definition delete --name "Abstract Event Hubs authorization rule key reader"`).
   If you turned on automatic remediation, delete its resource group and the Logic App's role assignment
   at the group.
4. **Remove the diagnostic settings** the policies created, if you want logs to stop. They carry the name
   in `diagnosticSettingName` (default `abstract-logstream`); list them per resource with
   `az monitor diagnostic-settings list --resource <id>`.
5. **Set the default group back** to the Tenant Root Group: in the portal, or with the template and
   `defaultManagementGroupId=<tenant-id>` (the root group's ID is the tenant ID), keeping
   `requireAuthorizationForGroupCreation` at its current value.
6. **Remove Lighthouse delegations** from each subscription (Service providers in the customer's portal, or
   `az managedservices assignment delete`).
7. **Delete the Event Hub namespaces** when nothing else uses them.

## Limits to plan for

- **Five diagnostic settings per resource.** A resource that already has five cannot take another, and stays
  non-compliant.
- **Remediation** covers 500 resources per task unless the task asks for more; the script asks for 50,000,
  the Azure maximum. Azure deletes remediation tasks 60 days after their last change.
- **About 30 minutes** for a new or moved subscription to be evaluated.
- **Event Hub capacity** in each region sets how much log volume it accepts; size it from your resource
  count and log volume.

## Related pages

- [Log streams](../azure/azure-log-streams.md): every Azure log source and how it reaches the Event Hub
- [Permissions](../azure/PERMISSIONS.md): roles and scopes for every Azure template
- [Set up Microsoft Azure](../azure/GUIDE.md): the guided plan for a whole Azure onboarding
