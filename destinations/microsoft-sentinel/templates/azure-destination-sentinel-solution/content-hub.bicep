// =============================================================================
//  Microsoft Sentinel Content hub solutions for the enabled vendor lanes (main.bicep installContentHubSolutions)
//
//  A deployment script does what the portal's Content hub Install does: it reads each solution's packagedContent from
//  the workspace's catalog and deploys it as hub-<package id> (_modules/sentinel-content-hub-install.sh says why this
//  cannot be a pure ARM resource). It runs as a user-assigned identity made here, which holds Microsoft Sentinel
//  Contributor on this resource group only, the role Microsoft documents for installing Content hub solutions.
//
//  Installing a solution deploys connector pages, templates and parsers. It does not deploy a Data Collection Rule,
//  a table or a polling connector, so it never switches on Microsoft's own collection for the vendor (lab evidence).
// =============================================================================
param location string
param tags object = {}
param workspaceName string
param workspaceLocation string
@description('Lists the Content hub solution ids (contentId) to install, without duplicates. A solution already installed at the catalog\'s version is left alone.')
param contentIds array
@description('Sets how many minutes the script retries while its new role assignment propagates. Keep the default, 15, because it must leave time for the install inside the 30-minute script timeout.')
param rbacWaitMinutes int = 15
param azCliVersion string = '2.75.0'

var sentinelContributorRoleId = 'ab8e14d6-4a74-4a29-9ba8-549422addade'
// Nothing to install (no enabled route has a Content hub solution): the module creates nothing. main.bicep deploys it
// whenever installContentHubSolutions is on, because the ids come from the routes plan's outputs.
var installAny = !empty(contentIds)

resource identity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = if (installAny) {
  name: 'abstract-content-hub-${uniqueString(resourceGroup().id, workspaceName)}'
  location: location
  tags: tags
}

// Resource-group scope only: the identity can install content in this resource group's workspaces and nothing else.
resource sentinelContributor 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (installAny) {
  name: guid(resourceGroup().id, identity.id, sentinelContributorRoleId)
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', sentinelContributorRoleId)
    #disable-next-line BCP318
    principalId: identity.properties.principalId
    principalType: 'ServicePrincipal'
    description: 'Abstract Sentinel solution: install Content hub solutions for the enabled vendor tables'
  }
}

resource install 'Microsoft.Resources/deploymentScripts@2023-08-01' = if (installAny) {
  name: 'abstract-content-hub-install-${uniqueString(resourceGroup().id, workspaceName)}'
  location: location
  tags: tags
  kind: 'AzureCLI'
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: {
      '${identity.id}': {}
    }
  }
  properties: {
    azCliVersion: azCliVersion
    retentionInterval: 'PT1H'
    cleanupPreference: 'OnSuccess'
    timeout: 'PT30M'
    environmentVariables: [
      { name: 'WORKSPACE', value: workspaceName }
      { name: 'RESOURCE_GROUP', value: resourceGroup().name }
      { name: 'SUBSCRIPTION_ID', value: subscription().subscriptionId }
      { name: 'WORKSPACE_REGION', value: workspaceLocation }
      { name: 'CONTENT_IDS', value: join(contentIds, ' ') }
      { name: 'RBAC_WAIT_MINUTES', value: string(rbacWaitMinutes) }
    ]
    scriptContent: loadTextContent('../_modules/sentinel-content-hub-install.sh')
  }
  dependsOn: [
    sentinelContributor
  ]
}

#disable-next-line BCP318
output identityPrincipalId string = installAny ? identity.properties.principalId : ''
#disable-next-line BCP318
output solutions array = installAny ? install.properties.outputs.solutions : []
#disable-next-line BCP318
output installed array = installAny ? install.properties.outputs.installed : []
#disable-next-line BCP318
output alreadyInstalled array = installAny ? install.properties.outputs.alreadyInstalled : []
#disable-next-line BCP318
output notInCatalog array = installAny ? install.properties.outputs.notInCatalog : []
