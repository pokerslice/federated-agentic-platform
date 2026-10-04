// Container registry for the sandbox and gateway images (Basic SKU).
// The admin user is disabled: pulls use managed identity + AcrPull only, and no
// registry password exists to leak. Basic has no private endpoint or network
// rules, so the registry's public endpoint is reachable with Entra ID auth only.

import { location, tags } from '../constants.bicep'

@description('Registry name (globally unique, 5-50 alphanumerics).')
@minLength(5)
@maxLength(50)
param name string

@description('Names of user-assigned managed identities (in this resource group) granted AcrPull on this registry.')
param pullIdentityNames string[]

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
    name: 'Basic'
  }
  properties: {
    // Anonymous pull is a Standard/Premium feature and off by default; Basic cannot enable it.
    adminUserEnabled: false
    zoneRedundancy: 'Disabled'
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

output id string = registry.id
output name string = registry.name
output loginServer string = registry.properties.loginServer
