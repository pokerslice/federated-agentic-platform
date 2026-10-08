// Container registry for the sandbox and gateway images (WI#17), reachable only
// through its private endpoint in the PoC VNet.
//
// Premium SKU (private link needs it), public network access disabled and no
// trusted-service bypass, so the registry has no public data or login path, and the
// export policy disabled, so no export pipeline can copy its artifacts out. The
// private endpoint serves both the login server and the regional data endpoint
// (<name>.<region>.data.azurecr.io) on two static IPs, so image layers no longer
// come from blob storage behind the public endpoint and the subnet NSG needs no ACR
// or Storage service tag: the ACA subnet reaches exactly those two IPs on 443. The
// privatelink.azurecr.io zone, linked to the VNet, resolves both names to them.
//
// The admin user is disabled: pulls use managed identity + AcrPull only, and no
// registry password exists to leak.

import { location, globalLocation, tags } from '../constants.bicep'

@description('Registry name (globally unique, 5-50 alphanumerics).')
@minLength(5)
@maxLength(50)
param name string

@description('Names of user-assigned managed identities (in this resource group) granted AcrPull on this registry.')
param pullIdentityNames string[]

@description('Resource id of the private-endpoint subnet the registry\'s private endpoint is placed in.')
param privateEndpointSubnetId string

@description('Resource id of the VNet the privatelink.azurecr.io zone is linked to.')
param vnetId string

@description('Static IP of the private endpoint\'s login-server member (inside the private-endpoint subnet).')
param registryEndpointIp string

@description('Static IP of the private endpoint\'s regional data-endpoint member (inside the private-endpoint subnet).')
param registryDataEndpointIp string

// Built-in role: AcrPull
var acrPullRoleId = '7f951dda-4ed3-4680-a7ca-43fe172d538d'

resource pullIdentity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' existing = [
  for identityName in pullIdentityNames: {
    name: identityName
  }
]

resource registry 'Microsoft.ContainerRegistry/registries@2023-07-01' = {
  name: name
  location: location
  tags: tags
  sku: {
    name: 'Premium'
  }
  properties: {
    // Anonymous pull is off by default and not settable in this API version; the
    // tree contract pins this exact property set, so it cannot be switched on unseen.
    adminUserEnabled: false
    // Requested off. ACR may enable dedicated data endpoints itself once a private
    // endpoint exists, so a deployed read-back may report true (and a redeploy show
    // Modify): a WI#13 first-deploy acceptance item (docs/poc-design.md). The private
    // endpoint serves the regional data endpoint either way.
    dataEndpointEnabled: false
    publicNetworkAccess: 'Disabled'
    networkRuleBypassOptions: 'None'
    zoneRedundancy: 'Disabled'
    policies: {
      exportPolicy: {
        status: 'disabled'
      }
    }
  }
}

// Named from the identity's resource id (known before deployment), not its
// principal id (known only at runtime), so what-if can analyse the assignment.
resource acrPull 'Microsoft.Authorization/roleAssignments@2022-04-01' = [
  for (identityName, i) in pullIdentityNames: {
    name: guid(registry.id, pullIdentity[i].id, acrPullRoleId)
    scope: registry
    properties: {
      principalId: pullIdentity[i].properties.principalId
      principalType: 'ServicePrincipal'
      roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', acrPullRoleId)
    }
  }
]

// Private DNS zones are global resources (no region, no data residency).
resource privateDnsZone 'Microsoft.Network/privateDnsZones@2024-06-01' = {
  name: 'privatelink.azurecr.io'
  location: globalLocation
  tags: tags
}

resource vnetLink 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2024-06-01' = {
  parent: privateDnsZone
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

resource privateEndpoint 'Microsoft.Network/privateEndpoints@2024-05-01' = {
  name: 'pe-${name}'
  location: location
  tags: tags
  properties: {
    subnet: {
      id: privateEndpointSubnetId
    }
    privateLinkServiceConnections: [
      {
        name: 'registry'
        properties: {
          privateLinkServiceId: registry.id
          groupIds: [
            'registry'
          ]
        }
      }
    ]
    // Static IPs for both members of the `registry` group (the NSG allows exactly these).
    ipConfigurations: [
      {
        name: 'registry'
        properties: {
          groupId: 'registry'
          memberName: 'registry'
          privateIPAddress: registryEndpointIp
        }
      }
      {
        name: 'registry-data'
        properties: {
          groupId: 'registry'
          memberName: 'registry_data_${location}'
          privateIPAddress: registryDataEndpointIp
        }
      }
    ]
  }
}

// Writes the endpoint's A records (login server and regional data endpoint) into the zone.
resource dnsZoneGroup 'Microsoft.Network/privateEndpoints/privateDnsZoneGroups@2024-05-01' = {
  parent: privateEndpoint
  name: 'default'
  properties: {
    privateDnsZoneConfigs: [
      {
        name: 'privatelink-azurecr-io'
        properties: {
          privateDnsZoneId: privateDnsZone.id
        }
      }
    ]
  }
}

output id string = registry.id
output name string = registry.name
output loginServer string = registry.properties.loginServer
