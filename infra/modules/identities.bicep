// User-assigned managed identities. These are the only credentials the runtime
// has, and nothing about them is stored: no secrets, keys or connection strings.
//
//  - sandbox pull identity: AcrPull only (granted in acr.bicep). WI#13 must attach
//    it to sandbox jobs for image pull only (ACA identitySettings lifecycle 'None'),
//    so task code inside the sandbox never gets a token for it.
//  - gateway identity: the gateway app's runtime identity. Any credential for
//    downstream servers is held here, never in the sandbox (SAD §6/§7).
//  - push identity (WI#27): AcrPush on the two registries (granted in acr.bicep), attached
//    to the push host VM only (pushHost.bicep). Never attached to anything in either ACA
//    environment, and the only identity in the tree with push rights.

import { location, tags } from '../constants.bicep'

@description('Name of the sandbox jobs\' image-pull identity.')
param sandboxPullIdentityName string

@description('Name of the gateway app\'s runtime identity.')
param gatewayIdentityName string

@description('Name of the push host\'s identity (AcrPush on both registries; WI#27).')
param pushIdentityName string

resource sandboxPull 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: sandboxPullIdentityName
  location: location
  tags: tags
}

resource gateway 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: gatewayIdentityName
  location: location
  tags: tags
}

resource push 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: pushIdentityName
  location: location
  tags: tags
}

output sandboxPullIdentityId string = sandboxPull.id
output sandboxPullPrincipalId string = sandboxPull.properties.principalId
output sandboxPullClientId string = sandboxPull.properties.clientId
output gatewayIdentityId string = gateway.id
output gatewayPrincipalId string = gateway.properties.principalId
output gatewayClientId string = gateway.properties.clientId
