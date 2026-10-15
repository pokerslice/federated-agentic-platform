// The PoC's two container registries (WI#17, WI#24), each reachable only through its
// own private endpoint in the PoC VNet:
//
//  - the gateway registry (`name`): gateway and MCP-server images. Pulls use managed
//    identity + AcrPull; anonymous pull is explicitly off.
//  - the sandbox registry (`sandboxName`): sandbox images only, referenced by digest.
//    Anonymous pull is ON (it is registry-wide), so sandbox jobs need no identity and the
//    sandbox subnet needs no Entra egress (WI#19 option S2). Task code can therefore pull
//    every image in it: only images every task may read go here, never gateway or
//    MCP-server images. It carries no role assignment.
//
// Both are Premium (private link needs it), with public network access disabled and no
// trusted-service bypass, so neither has a public data or login path, and the export
// policy disabled, so no export pipeline can copy its artifacts out. Each private
// endpoint serves both the login server and the regional data endpoint
// (<name>.<region>.data.azurecr.io) on two static IPs, so image layers never come from
// blob storage behind the public endpoint and the NSGs need no ACR or Storage service
// tag: each ACA subnet reaches exactly its own registry's two IPs on 443. The one
// privatelink.azurecr.io zone, linked to the VNet, resolves all four names.
//
// The admin user is disabled on both, so no registry password exists to leak. Tokens,
// scope maps, cache rules and credential sets are child resources the tree contract
// forbids: on the sandbox registry a token with push rights would let one task poison
// the images later tasks run.

import { location, globalLocation, tags } from '../constants.bicep'

@description('Gateway registry name (globally unique, 5-50 alphanumerics).')
@minLength(5)
@maxLength(50)
param name string

@description('Sandbox registry name (globally unique, 5-50 alphanumerics).')
@minLength(5)
@maxLength(50)
param sandboxName string

@description('Names of user-assigned managed identities (in this resource group) granted AcrPull on the gateway registry.')
param pullIdentityNames string[]

@description('Resource id of the private-endpoint subnet both registries\' private endpoints are placed in.')
param privateEndpointSubnetId string

@description('Resource id of the VNet the privatelink.azurecr.io zone is linked to.')
param vnetId string

@description('Static IP of the gateway registry private endpoint\'s login-server member (inside the private-endpoint subnet).')
param registryEndpointIp string

@description('Static IP of the gateway registry private endpoint\'s regional data-endpoint member (inside the private-endpoint subnet).')
param registryDataEndpointIp string

@description('Static IP of the sandbox registry private endpoint\'s login-server member (inside the private-endpoint subnet).')
param sandboxRegistryEndpointIp string

@description('Static IP of the sandbox registry private endpoint\'s regional data-endpoint member (inside the private-endpoint subnet).')
param sandboxRegistryDataEndpointIp string

// Built-in role: AcrPull
var acrPullRoleId = '7f951dda-4ed3-4680-a7ca-43fe172d538d'

resource pullIdentity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' existing = [
  for identityName in pullIdentityNames: {
    name: identityName
  }
]

resource registry 'Microsoft.ContainerRegistry/registries@2025-04-01' = {
  name: name
  location: location
  tags: tags
  sku: {
    name: 'Premium'
  }
  properties: {
    adminUserEnabled: false
    // Off on this registry: its images (gateway, MCP servers) are not for task code.
    anonymousPullEnabled: false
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

// Sandbox images only. Anonymous pull is the reason this registry exists (WI#19 S2);
// every other setting matches the gateway registry's pins.
resource sandboxRegistry 'Microsoft.ContainerRegistry/registries@2025-04-01' = {
  name: sandboxName
  location: location
  tags: tags
  sku: {
    name: 'Premium'
  }
  properties: {
    adminUserEnabled: false
    anonymousPullEnabled: true
    // Requested off, as on the gateway registry (same WI#13 read-back item).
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
// AcrPull on the gateway registry only; the sandbox registry has no role assignment.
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
    // Static IPs for both members of the `registry` group (the gateway NSG and the private-endpoint NSG allow exactly these).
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

// Writes the gateway endpoint's A records (login server and regional data endpoint) into the zone.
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

// Created after the gateway endpoint and its zone group, not in parallel: both endpoints
// change the same subnet, and both zone groups write into the same privatelink zone.
resource sandboxPrivateEndpoint 'Microsoft.Network/privateEndpoints@2024-05-01' = {
  name: 'pe-${sandboxName}'
  location: location
  tags: tags
  dependsOn: [
    privateEndpoint
    dnsZoneGroup
  ]
  properties: {
    subnet: {
      id: privateEndpointSubnetId
    }
    privateLinkServiceConnections: [
      {
        name: 'registry'
        properties: {
          privateLinkServiceId: sandboxRegistry.id
          groupIds: [
            'registry'
          ]
        }
      }
    ]
    // Static IPs for both members (the sandbox NSG and the private-endpoint NSG allow exactly these).
    ipConfigurations: [
      {
        name: 'registry'
        properties: {
          groupId: 'registry'
          memberName: 'registry'
          privateIPAddress: sandboxRegistryEndpointIp
        }
      }
      {
        name: 'registry-data'
        properties: {
          groupId: 'registry'
          memberName: 'registry_data_${location}'
          privateIPAddress: sandboxRegistryDataEndpointIp
        }
      }
    ]
  }
}

// Writes the sandbox endpoint's A records into the same privatelink.azurecr.io zone.
resource sandboxDnsZoneGroup 'Microsoft.Network/privateEndpoints/privateDnsZoneGroups@2024-05-01' = {
  parent: sandboxPrivateEndpoint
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
output sandboxId string = sandboxRegistry.id
output sandboxName string = sandboxRegistry.name
output sandboxLoginServer string = sandboxRegistry.properties.loginServer
