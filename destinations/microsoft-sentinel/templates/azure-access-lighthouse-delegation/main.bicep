// =============================================================================
//  Abstract Security - Azure Lighthouse delegation for central log onboarding
//  Scope : SUBSCRIPTION (deployed by an owner of the subscription being delegated)
//
//  Use it when one organization runs Azure across more than one Microsoft Entra
//  tenant and a central operations team, in its own tenant, assigns and remediates
//  the log-streaming policies for the others. The subscription stays in its own
//  tenant; Azure Lighthouse projects it into the managing tenant so that team can
//  work on it with its own identities.
//
//  Abstract does not need this. Abstract reads each Event Hub with its own Listen
//  rule or app registration. The managing tenant here is the customer's central
//  operations tenant, never an Abstract tenant.
//
//  What the managing tenant gets (each a built-in role; Lighthouse accepts no custom
//  roles, no Owner, and no role with DataActions):
//    operators group   Reader, Monitoring Contributor, Resource Policy Contributor
//    operators group   Managed Services Registration assignment Delete Role (optional,
//                      lets the managing tenant remove its own access)
//    remediation id    User Access Administrator, limited by Lighthouse to assigning
//                      delegatedRoleDefinitionIds to managed identities in this tenant
//                      (the policy assignments' remediation identities)
//
//  What it cannot do through Lighthouse:
//    - assign at a management group (Lighthouse delegates subscriptions and resource
//      groups only);
//    - grant Azure Event Hubs Data Owner or any other DataActions role;
//    - view per-resource compliance details for this tenant (Learn: not supported).
//
//  Deploy (from this folder, signed in to the subscription's own tenant):
//    ./deploy.sh <region> --parameters managingTenantId=<tenant-id> operatorsPrincipalId=<group-object-id>
//  Remove:
//    az managedservices assignment list --query "[?properties.registrationDefinition.properties.managedByTenantId=='<tenant-id>'].id"
//    az managedservices assignment delete --assignment <id>
// =============================================================================
targetScope = 'subscription'

@description('Tenant ID of the managing tenant: your own organization\'s central operations tenant. It is never an Abstract tenant: Abstract does not use this delegation. It must differ from this subscription\'s own tenant.')
@minLength(36)
@maxLength(36)
param managingTenantId string

@description('Name shown for this delegation in both tenants (Service providers and My customers pages).')
@maxLength(64)
param offerName string = 'Central log onboarding'

@description('Description shown with the delegation.')
param offerDescription string = 'Lets the central operations tenant assign and remediate the policies that stream this subscription\'s logs to its Event Hubs.'

@description('Object ID of a security group (recommended) or service principal in the MANAGING tenant that operates the log onboarding.')
@minLength(36)
@maxLength(36)
param operatorsPrincipalId string

@description('Display name for operatorsPrincipalId, shown on the delegation.')
param operatorsDisplayName string = 'Log onboarding operators'

@description('Give the operators group the Managed Services Registration assignment Delete Role so the managing tenant can remove this delegation itself. Without it only this tenant can remove it.')
param allowManagingTenantToRemove bool = true

@description('Object ID of a principal in the MANAGING tenant that may assign roles to the policy assignments\' managed identities in this tenant (User Access Administrator, limited by Lighthouse to delegatedRoleDefinitionIds). Leave empty to grant those roles locally instead.')
param remediationPrincipalId string = ''

@description('Display name for remediationPrincipalId.')
param remediationDisplayName string = 'Log onboarding remediation'

@description('Built-in role IDs remediationPrincipalId may assign to managed identities in this tenant. The default, Monitoring Contributor, is what the Activity Log policy needs. Add Contributor (b24988ac-6180-42a0-ab88-20f7382dd24c) for the Defender for Cloud export policy. User Access Administrator and Owner are refused by Lighthouse.')
param delegatedRoleDefinitionIds array = [
  '749f88d5-cbae-40b8-bcfc-e573ddc772fa'
]

var roles = {
  reader: 'acdd72a7-3385-48ef-bd42-f606fba81ae7'
  monitoringContributor: '749f88d5-cbae-40b8-bcfc-e573ddc772fa'
  resourcePolicyContributor: '36243c78-bf99-498c-9df9-86d9f8d28608'
  registrationAssignmentDelete: '91c1777a-f3dc-4fae-b103-61d183457e46'
  userAccessAdministrator: '18d7d88d-d35e-4fb5-a5c3-7773c20a72d9'
}

var operatorAuthorizations = [for role in concat(
  [roles.reader, roles.monitoringContributor, roles.resourcePolicyContributor],
  allowManagingTenantToRemove ? [roles.registrationAssignmentDelete] : []
): {
  principalId: operatorsPrincipalId
  principalIdDisplayName: operatorsDisplayName
  roleDefinitionId: role
}]

var remediationAuthorizations = empty(remediationPrincipalId) ? [] : [
  {
    principalId: remediationPrincipalId
    principalIdDisplayName: remediationDisplayName
    roleDefinitionId: roles.userAccessAdministrator
    delegatedRoleDefinitionIds: delegatedRoleDefinitionIds
  }
]

// One definition per managing tenant and offer name, so a redeploy updates it in place.
var definitionName = guid(managingTenantId, offerName)

resource registrationDefinition 'Microsoft.ManagedServices/registrationDefinitions@2022-10-01' = {
  name: definitionName
  properties: {
    registrationDefinitionName: offerName
    description: offerDescription
    managedByTenantId: managingTenantId
    authorizations: concat(operatorAuthorizations, remediationAuthorizations)
  }
}

resource registrationAssignment 'Microsoft.ManagedServices/registrationAssignments@2022-10-01' = {
  name: guid(subscription().id, definitionName)
  properties: {
    registrationDefinitionId: registrationDefinition.id
  }
}

output registrationDefinitionId string = registrationDefinition.id
output registrationAssignmentId string = registrationAssignment.id
output subscriptionId string = subscription().subscriptionId
output managingTenantId string = managingTenantId
