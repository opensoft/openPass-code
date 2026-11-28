targetScope = 'resourceGroup'

param vnetName string
param prefix string
param nsgId string

resource qaVnet 'Microsoft.Network/virtualNetworks@2024-05-01' existing = {
  name: vnetName
}

resource subnet 'Microsoft.Network/virtualNetworks/subnets@2024-05-01' = {
  parent: qaVnet
  name: 'snet-openpass-phase3-pilot'
  properties: {
    addressPrefix: prefix
    defaultOutboundAccess: false
    networkSecurityGroup: {
      id: nsgId
    }
    serviceEndpoints: [
      {
        service: 'Microsoft.KeyVault'
      }
    ]
  }
}

output id string = subnet.id
