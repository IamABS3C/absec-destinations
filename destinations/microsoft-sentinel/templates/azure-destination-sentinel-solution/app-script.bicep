// =============================================================================
//  The Abstract Entra app, created by a deployment script (main.bicep appMode CreateWithScript)
//
//  The app-creation half of azure-destination-sentinel-app-by-script, as a module: the same script
//  (_modules/sentinel-app-deploymentscript.sh), the same identity contract and the same Key Vault handling, without that
//  template's own workspace, endpoint and rule (main.bicep's data plane builds those and gives this app the role).
//
//  PREREQUISITE (cannot be bootstrapped inside ARM): a user-assigned managed identity that a Global Administrator has
//  granted the Microsoft Graph application permission Application.ReadWrite.OwnedBy, with admin consent. It can create an
//  app and its service principal and manage only the apps it owns (security review H4); remove the permission after
//  onboarding. The script reuses an existing app only when its appId is the one the vault secret records.
//
//  The client secret is generated only when a Key Vault is used, goes straight into the vault, and is never output.
// =============================================================================
param location string
param tags object = {}

@description('Resource ID of the user-assigned identity the script runs as.')
param managedIdentityResourceId string

param appDisplayName string

@allowed([
  'Create'
  'Existing'
  'None'
])
param keyVaultMode string = 'Create'

@description('Create: the new vault\'s name, empty for abskv-<hash of the resource group> (the app-by-script template\'s name). Existing: a vault in this resource group.')
param keyVaultName string = ''

param secretName string = 'abstract-sentinel-client-secret'

@minValue(1)
@maxValue(2)
param validityYears int = 1

param forceSecretRotation bool = false

param azCliVersion string = '2.60.0'

var keyVaultSecretsOfficerRoleId = 'b86a8fe4-44ce-4948-aee5-eccb2c155cd7'
var useVault = keyVaultMode != 'None'
var vaultName = keyVaultMode == 'Create' ? (empty(keyVaultName) ? 'abskv-${uniqueString(resourceGroup().id)}' : keyVaultName) : (useVault ? keyVaultName : 'unused-key-vault')
var checkedVaultName = keyVaultMode == 'Existing' && empty(keyVaultName) ? fail('appKeyVaultMode Existing needs appKeyVaultName: a Key Vault in this resource group.') : vaultName

resource runnerIdentity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' existing = {
  name: last(split(managedIdentityResourceId, '/'))
  scope: resourceGroup(split(managedIdentityResourceId, '/')[2], split(managedIdentityResourceId, '/')[4])
}

resource vaultNew 'Microsoft.KeyVault/vaults@2026-02-01' = if (keyVaultMode == 'Create') {
  name: checkedVaultName
  location: location
  tags: tags
  properties: {
    sku: {
      family: 'A'
      name: 'standard'
    }
    tenantId: subscription().tenantId
    enableRbacAuthorization: true
    enableSoftDelete: true
    softDeleteRetentionInDays: 7
    // Purge protection: a deleted vault, and the secret in it, cannot be purged before its retention ends.
    enablePurgeProtection: true
    publicNetworkAccess: 'Enabled'
  }
}

module officer '../azure-access-key-vault-secrets-reader/main.bicep' = if (useVault) {
  name: 'abstract-app-kv-officer'
  params: {
    keyVaultName: checkedVaultName
    principalId: runnerIdentity.properties.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', keyVaultSecretsOfficerRoleId)
  }
  dependsOn: [
    vaultNew
  ]
}

resource appScript 'Microsoft.Resources/deploymentScripts@2023-08-01' = {
  // A fixed name: the module's outputs read the script by it, and an interpolated name puts format() into the URI outputs
  // (arm-ttk: URIs Should Be Properly Constructed). One app script per resource group.
  name: 'abstract-create-app'
  location: location
  tags: tags
  kind: 'AzureCLI'
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: {
      '${managedIdentityResourceId}': {}
    }
  }
  properties: {
    azCliVersion: azCliVersion
    retentionInterval: 'PT1H'
    // OnSuccess: a failed run's container and storage are kept for retentionInterval (1 hour) so its log can be read,
    // then Azure removes them. The container has stopped by then; it holds no credential, but the privileged identity
    // stays attached to the stopped container group for that hour.
    cleanupPreference: 'OnSuccess'
    timeout: 'PT30M'
    environmentVariables: [
      { name: 'APP_NAME', value: appDisplayName }
      { name: 'KV_NAME', value: useVault ? checkedVaultName : '' }
      { name: 'KEY_VAULT_MODE', value: keyVaultMode }
      { name: 'VAULT_URI', value: useVault ? 'https://${checkedVaultName}${environment().suffixes.keyvaultDns}/' : '' }
      { name: 'SECRET_NAME', value: secretName }
      { name: 'SECRET_YEARS', value: string(validityYears) }
      { name: 'FORCE_ROTATE', value: string(forceSecretRotation) }
      // The Abstract mark (tools/sentinel-solution/brand/assets/entra-app-215.png), set as the app's logo in Entra.
      { name: 'APP_LOGO_B64', value: loadFileAsBase64('../_modules/sentinel-app-logo.png') }
    ]
    scriptContent: loadTextContent('../_modules/sentinel-app-deploymentscript.sh')
  }
  dependsOn: [
    officer
  ]
}

output clientId string = appScript.properties.outputs.appId
output servicePrincipalObjectId string = appScript.properties.outputs.spObjectId
output tenantId string = appScript.properties.outputs.tenantId
output clientSecretKeyVaultUri string = useVault ? appScript.properties.outputs.keyVaultSecretUri : ''
output keyVaultName string = useVault ? checkedVaultName : ''
output logoUrl string = appScript.properties.outputs.logoUrl
