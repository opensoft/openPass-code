targetScope = 'resourceGroup'

@description('Dedicated pilot vault. The default name is stable for this resource group.')
param vaultName string = 'kv-openpass-p3-${take(uniqueString(resourceGroup().id), 8)}'

var tags = {
  project: 'openPass'
  environment: 'internal-pilot'
  phase: '3'
}

var identityNames = [
  'id-openpass-p3-custody-reader'
  'id-openpass-p3-custody-writer'
  'id-openpass-p3-grant-issuer'
  'id-openpass-p3-wallet-signer'
]

resource identities 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = [for identityName in identityNames: {
  name: identityName
  location: resourceGroup().location
  tags: tags
}]

resource vault 'Microsoft.KeyVault/vaults@2023-07-01' = {
  name: vaultName
  location: resourceGroup().location
  tags: tags
  properties: {
    tenantId: tenant().tenantId
    sku: {
      family: 'A'
      name: 'standard'
    }
    accessPolicies: []
    enableRbacAuthorization: true
    enableSoftDelete: true
    enablePurgeProtection: true
    softDeleteRetentionInDays: 7
    publicNetworkAccess: 'Disabled'
    networkAcls: {
      bypass: 'None'
      defaultAction: 'Deny'
      ipRules: []
      virtualNetworkRules: []
    }
  }
}

output vaultResourceId string = vault.id
output identityResourceIds array = [for (identityName, i) in identityNames: identities[i].id]
