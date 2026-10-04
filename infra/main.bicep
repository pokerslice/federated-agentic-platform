// PoC Azure runtime (WI#12), subscription scope: creates the one resource group
// and deploys every PoC resource into it. Region and RG name come from
// constants.bicep only.
//
// This template authors the runtime only. The operator deploys it with
// infra/deploy.sh (see docs/poc-design.md, "Azure runtime"). Tear it down with
// `az group delete -n rg-lf-agent-poc`.
//
// No credential appears anywhere: no secure params, no keys or connection
// strings in outputs or env wiring. Identity is user-assigned managed identity.

targetScope = 'subscription'

import { location, resourceGroupName, tags } from 'constants.bicep'

@description('VNet address space.')
param vnetAddressPrefix string = '10.40.0.0/16'

@description('ACA infrastructure subnet (workload-profiles environments need at least a /27).')
param infraSubnetPrefix string = '10.40.0.0/24'

resource rg 'Microsoft.Resources/resourceGroups@2024-03-01' = {
  name: resourceGroupName
  location: location
  tags: tags
}

// Deterministic per-RG suffix for globally unique names (ACR).
var suffix = uniqueString(subscription().id, resourceGroupName)

module logs 'modules/logAnalytics.bicep' = {
  name: 'lf-poc-logs'
  scope: rg
  params: {
    name: 'log-lf-agent-poc'
  }
}

module network 'modules/network.bicep' = {
  name: 'lf-poc-network'
  scope: rg
  params: {
    vnetName: 'vnet-lf-agent-poc'
    nsgName: 'nsg-lf-aca-infra'
    subnetName: 'snet-aca-infra'
    vnetAddressPrefix: vnetAddressPrefix
    infraSubnetPrefix: infraSubnetPrefix
  }
}

var sandboxPullIdentityName = 'id-lf-sandbox-pull'
var gatewayIdentityName = 'id-lf-gateway'

module identities 'modules/identities.bicep' = {
  name: 'lf-poc-identities'
  scope: rg
  params: {
    sandboxPullIdentityName: sandboxPullIdentityName
    gatewayIdentityName: gatewayIdentityName
  }
}

module acr 'modules/acr.bicep' = {
  name: 'lf-poc-acr'
  scope: rg
  params: {
    name: 'acrlfagentpoc${suffix}'
    pullIdentityNames: [
      sandboxPullIdentityName
      gatewayIdentityName
    ]
  }
  // The registry module looks the identities up by name, so order it explicitly.
  dependsOn: [
    identities
  ]
}

module environment 'modules/containerAppsEnv.bicep' = {
  name: 'lf-poc-aca-env'
  scope: rg
  params: {
    name: 'cae-lf-agent-poc'
    infraSubnetId: network.outputs.infraSubnetId
    logAnalyticsWorkspaceId: logs.outputs.id
    infrastructureResourceGroupName: '${resourceGroupName}-aca-infra'
  }
}

output resourceGroupName string = rg.name
output location string = location
output containerAppsEnvironmentId string = environment.outputs.id
output containerAppsEnvironmentDefaultDomain string = environment.outputs.defaultDomain
output containerAppsEnvironmentStaticIp string = environment.outputs.staticIp
output infraSubnetId string = network.outputs.infraSubnetId
output nsgId string = network.outputs.nsgId
output acrName string = acr.outputs.name
output acrLoginServer string = acr.outputs.loginServer
output logAnalyticsWorkspaceId string = logs.outputs.id
output sandboxPullIdentityId string = identities.outputs.sandboxPullIdentityId
output sandboxPullClientId string = identities.outputs.sandboxPullClientId
output gatewayIdentityId string = identities.outputs.gatewayIdentityId
output gatewayClientId string = identities.outputs.gatewayClientId
