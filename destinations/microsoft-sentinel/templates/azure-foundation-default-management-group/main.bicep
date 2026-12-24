// =============================================================================
//  Abstract Security - default management group for new subscriptions
//  Scope : TENANT (the settings live on the root management group)
//
//  A policy assigned at a management group covers every subscription in it,
//  including ones moved in later. A brand-new subscription, though, lands in the
//  root management group (Tenant Root Group) by default, outside that group, and
//  misses the assignment. This template sets the tenant's hierarchy setting so new
//  subscriptions land in the management group you assigned the log-streaming
//  policies to. Policy then evaluates the subscription when it arrives.
//
//  The same resource carries a second setting, requireAuthorizationForGroupCreation.
//  A PUT writes both, so this template asks for the current value instead of
//  guessing it. Read it first:
//    az account management-group hierarchy-settings list --name <tenant-id> -o json
//
//  Deployer needs, on the root management group:
//    Microsoft.Management/managementgroups/settings/write and /read
//    (built-in role Hierarchy Settings Administrator), plus rights to run a
//    tenant-scope deployment (Microsoft.Resources/deployments/* at "/").
//
//  Deploy (from this folder):
//    ./deploy.sh <region> --parameters defaultManagementGroupId=<mg-id> requireAuthorizationForGroupCreation=<true|false>
//  Undo: deploy again with defaultManagementGroupId=<tenant-id> (the root group's ID).
// =============================================================================
targetScope = 'tenant'

@description('ID (not display name) of the management group new subscriptions should land in: the group the log-streaming policies are assigned to. To undo, pass the tenant ID, which is the root management group\'s ID.')
@minLength(1)
@maxLength(90)
param defaultManagementGroupId string

@description('Current value of the tenant\'s "require write permissions for creating new management groups" setting. It is written together with the default group, so pass what the tenant has today unless you mean to change it.')
param requireAuthorizationForGroupCreation bool

resource rootGroup 'Microsoft.Management/managementGroups@2023-04-01' existing = {
  name: tenant().tenantId
}

resource hierarchySettings 'Microsoft.Management/managementGroups/settings@2023-04-01' = {
  parent: rootGroup
  name: 'default'
  properties: {
    defaultManagementGroup: '/providers/Microsoft.Management/managementGroups/${defaultManagementGroupId}'
    requireAuthorizationForGroupCreation: requireAuthorizationForGroupCreation
  }
}

output rootManagementGroupId string = rootGroup.id
output defaultManagementGroup string = hierarchySettings.properties.defaultManagementGroup
output requireAuthorizationForGroupCreation bool = requireAuthorizationForGroupCreation
