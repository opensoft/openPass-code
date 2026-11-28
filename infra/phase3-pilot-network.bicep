targetScope = 'resourceGroup'

@description('Name of the QA platform resource group that hosts the existing QA VNet.')
param platformResourceGroup string

@description('Name of the existing QA VNet for the dedicated pilot subnet.')
param platformVnet string

@description('Verified unallocated CIDR within the selected platform VNet.')
param pilotSubnetPrefix string

resource nsg 'Microsoft.Network/networkSecurityGroups@2024-05-01' = {
  name: 'nsg-openpass-phase3-pilot'
  location: resourceGroup().location
  tags: {
    project: 'openPass'
    environment: 'internal-pilot'
    phase: '3'
  }
  properties: {
    securityRules: [for direction in ['Inbound', 'Outbound']: {
      name: 'deny-unapproved-${toLower(direction)}'
      properties: {
        priority: 4090
        direction: direction
        access: 'Deny'
        protocol: '*'
        sourceAddressPrefix: '*'
        sourcePortRange: '*'
        destinationAddressPrefix: '*'
        destinationPortRange: '*'
      }
    }]
  }
}

module subnet 'phase3-pilot-subnet.bicep' = {
  name: 'openpass-phase3-pilot-subnet'
  scope: resourceGroup(platformResourceGroup)
  params: {
    vnetName: platformVnet
    prefix: pilotSubnetPrefix
    nsgId: nsg.id
  }
}

output subnetResourceId string = subnet.outputs.id
