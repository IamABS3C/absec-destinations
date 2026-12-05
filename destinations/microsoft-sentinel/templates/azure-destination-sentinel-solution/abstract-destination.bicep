// =============================================================================
//  The Abstract "Azure Sentinel Destination" configurations, created through the Abstract API (main.bicep
//  createAbstractDestination): one for the main Data Collection Rule and one for each lane family rule. No routes.
//
//  A deployment script (_modules/sentinel-abstract-destination.sh, the logic of scripts/connect-abstract.sh) runs as a
//  user-assigned identity made here. That identity holds Key Vault Secrets User on two secrets only: the Abstract API
//  key the playbooks already use (one key for the destinations, the playbooks and later automation) and, when it is in
//  Key Vault, the app's client secret. A client secret given as a parameter reaches the script as a secure environment
//  value, which Azure never returns.
// =============================================================================
param location string
param tags object = {}
@description('Name seed for the identity and the script, so two workspaces in one resource group do not collide.')
param seed string

param apiUrl string
param vendorAccountId string
param integrationId string
param active bool

@description('One entry per destination: name, tenant_id, client_id, data_collection_endpoint, data_collection_rule_id, log_stream_name.')
param destinations array

@description('The lane family rules\' destinations, the same shape.')
param familyDestinations array = []

@description('Key Vault (in this resource group) and secret that hold the Abstract API key.')
param apiKeyVaultName string
param apiKeySecretName string

@description('Key Vault (in this resource group) and secret that hold the app client secret; empty vault name: clientSecret is used.')
#disable-next-line secure-secrets-in-params // a vault name, not a secret
param clientSecretVaultName string = ''
param clientSecretName string = ''

@secure()
param clientSecret string = ''

@description('How long the script retries while its role assignment propagates; it must leave time for the work inside the 30-minute timeout.')
param rbacWaitMinutes int = 15
param azCliVersion string = '2.75.0'

@description('Runs the script on every deployment. Without it Azure treats a rerun of a deploymentScripts resource with the same name and properties as done, and an existing destination is never updated (measured 2026-12-03, lab evidence 210).')
param forceUpdateTag string = utcNow()

var secretsUserRoleId = '4633458b-17de-408a-b874-0445c86b69e6'
var kvDns = environment().suffixes.keyvaultDns

resource identity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: 'abstract-destination-${seed}'
  location: location
  tags: tags
}

resource apiKeyVault 'Microsoft.KeyVault/vaults@2026-02-01' existing = {
  name: apiKeyVaultName
}

resource apiKeySecret 'Microsoft.KeyVault/vaults/secrets@2026-02-01' existing = {
  parent: apiKeyVault
  name: apiKeySecretName
}

resource apiKeyReader 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(apiKeySecret.id, identity.id, secretsUserRoleId)
  scope: apiKeySecret
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', secretsUserRoleId)
    principalId: identity.properties.principalId
    principalType: 'ServicePrincipal'
    description: 'Abstract Sentinel solution: read the Abstract API key to create the Abstract destination'
  }
}

resource clientVault 'Microsoft.KeyVault/vaults@2026-02-01' existing = {
  name: empty(clientSecretVaultName) ? 'unused-key-vault' : clientSecretVaultName
}

resource clientSecretRef 'Microsoft.KeyVault/vaults/secrets@2026-02-01' existing = {
  parent: clientVault
  name: empty(clientSecretName) ? 'unused' : clientSecretName
}

resource clientSecretReader 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (!empty(clientSecretVaultName)) {
  name: guid(clientSecretRef.id, identity.id, secretsUserRoleId)
  scope: clientSecretRef
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', secretsUserRoleId)
    principalId: identity.properties.principalId
    principalType: 'ServicePrincipal'
    description: 'Abstract Sentinel solution: read the app client secret to create the Abstract destination'
  }
}

resource connect 'Microsoft.Resources/deploymentScripts@2023-08-01' = {
  name: 'abstract-destination-${seed}'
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
    forceUpdateTag: forceUpdateTag
    timeout: 'PT30M'
    environmentVariables: [
      { name: 'ABSTRACT_API', value: apiUrl }
      { name: 'ABSTRACT_VENDOR', value: vendorAccountId }
      { name: 'ABSTRACT_INTEGRATION_ID', value: integrationId }
      { name: 'ABSTRACT_ACTIVE', value: string(active) }
      { name: 'DESTINATIONS', value: string(concat(destinations, familyDestinations)) }
      { name: 'API_KEY_SECRET_URI', value: 'https://${apiKeyVaultName}${kvDns}/secrets/${apiKeySecretName}' }
      { name: 'CLIENT_SECRET_URI', value: empty(clientSecretVaultName) ? '' : 'https://${clientSecretVaultName}${kvDns}/secrets/${clientSecretName}' }
      { name: 'CLIENT_SECRET', secureValue: clientSecret }
      { name: 'RBAC_WAIT_MINUTES', value: string(rbacWaitMinutes) }
    ]
    scriptContent: loadTextContent('../_modules/sentinel-abstract-destination.sh')
  }
  dependsOn: [
    apiKeyReader
    clientSecretReader
  ]
}

output destinations array = connect.properties.outputs.destinations
