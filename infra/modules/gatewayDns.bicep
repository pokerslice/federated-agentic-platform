// Private DNS for the gateway environment (WI#24): a zone named after the gateway
// environment's default domain, a wildcard A record to its static IP, linked to the PoC
// VNet. Sandbox jobs live in another environment, so they resolve the gateway app's
// name (<app>.<default domain>) through this zone and reach it on the static IP.
//
// Private DNS zones and their records are global resources (no region, no data).

import { globalLocation, tags } from '../constants.bicep'

@description('The gateway environment\'s default domain (the zone name).')
param zoneName string

@description('The gateway environment\'s static IP (the wildcard A record\'s target).')
param staticIp string

@description('Resource id of the VNet the zone is linked to.')
param vnetId string

resource zone 'Microsoft.Network/privateDnsZones@2024-06-01' = {
  name: zoneName
  location: globalLocation
  tags: tags
}

resource wildcard 'Microsoft.Network/privateDnsZones/A@2024-06-01' = {
  parent: zone
  name: '*'
  properties: {
    ttl: 3600
    aRecords: [
      {
        ipv4Address: staticIp
      }
    ]
  }
}

resource vnetLink 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2024-06-01' = {
  parent: zone
  name: 'vnet-link'
  location: globalLocation
  tags: tags
  properties: {
    registrationEnabled: false
    virtualNetwork: {
      id: vnetId
    }
  }
}
