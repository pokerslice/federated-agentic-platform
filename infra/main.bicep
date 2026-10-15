// PoC Azure runtime (WI#12; sandbox environment, per-subnet NSGs and sandbox registry
// WI#24), subscription scope: creates the one resource group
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

@description('Gateway ACA subnet (workload-profiles environments need at least a /27).')
param infraSubnetPrefix string = '10.40.0.0/24'

@description('Private-endpoint subnet (both registries\' private endpoints; WI#17, WI#24).')
param privateEndpointSubnetPrefix string = '10.40.1.0/27'

@description('Sandbox ACA subnet (WI#24). Sizing rationale: docs/poc-design.md, WI#19 decision record.')
param sandboxSubnetPrefix string = '10.40.2.0/26'

@description('Second deployment pass (WI#24): the gateway environment\'s static IP, from the first pass\'s containerAppsEnvironmentStaticIp output; must lie inside infraSubnetPrefix (the deployment fails otherwise). Empty until then: sandbox-to-gateway rules target the whole gateway subnet.')
param gatewayStaticIp string = ''

// The private endpoints' static IPs, derived from the private-endpoint prefix in this one
// place, so they always sit inside it. cidrHost is 0-based over a prefix's usable hosts
// (index 0 = .1), and Azure reserves .0-.3 of every subnet, so indexes 3/4 are .4/.5 (the
// gateway registry: login server, regional data endpoint) and 5/6 are .6/.7 (the sandbox
// registry). The NSGs allow exactly these addresses, each from its own ACA subnet.
var registryEndpointIp = cidrHost(privateEndpointSubnetPrefix, 3)
var registryDataEndpointIp = cidrHost(privateEndpointSubnetPrefix, 4)
var sandboxRegistryEndpointIp = cidrHost(privateEndpointSubnetPrefix, 5)
var sandboxRegistryDataEndpointIp = cidrHost(privateEndpointSubnetPrefix, 6)

// Where sandbox jobs may reach the gateway (sandbox NSG outbound, gateway NSG inbound,
// TCP 443): the gateway environment's static IP as a /32 once the second pass sets it,
// until then the gateway subnet. A static IP that is not in canonical form (it must equal
// its own /32 network, so no leading zeros or other spellings) or lies outside the gateway
// subnet (a public address, another subnet) fails the deployment instead of becoming a
// sandbox allow rule: its network under the gateway subnet's mask must be that subnet's
// network. infra/deploy.sh applies the same checks before any deployment call.
//
// Interim (before the /32): the tree contract pins that the templates declare at most one
// app with ingress, in the gateway environment, so in the templates the prefix reaches only
// the gateway. Apps created outside the templates are the Azure Policy residual, and WI#13
// re-checks its dispatch gate (the /32 pass read back) at every task dispatch.
var gatewayDestinationPrefix = empty(gatewayStaticIp)
  ? infraSubnetPrefix
  : parseCidr('${gatewayStaticIp}/32').network != gatewayStaticIp
      ? fail('gatewayStaticIp ${gatewayStaticIp} is not a canonical IPv4 address')
      : parseCidr('${gatewayStaticIp}/${parseCidr(infraSubnetPrefix).cidr}').network == parseCidr(infraSubnetPrefix).network
          ? '${gatewayStaticIp}/32'
          : fail('gatewayStaticIp ${gatewayStaticIp} is outside the gateway subnet ${infraSubnetPrefix}')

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
    vnetAddressPrefix: vnetAddressPrefix
    subnetName: 'snet-aca-infra'
    infraSubnetPrefix: infraSubnetPrefix
    nsgName: 'nsg-lf-aca-infra'
    privateEndpointSubnetName: 'snet-private-endpoints'
    privateEndpointSubnetPrefix: privateEndpointSubnetPrefix
    privateEndpointNsgName: 'nsg-lf-private-endpoints'
    sandboxSubnetName: 'snet-aca-sandbox'
    sandboxSubnetPrefix: sandboxSubnetPrefix
    sandboxNsgName: 'nsg-lf-aca-sandbox'
    gatewayDestinationPrefix: gatewayDestinationPrefix
    registryEndpointIp: registryEndpointIp
    registryDataEndpointIp: registryDataEndpointIp
    sandboxRegistryEndpointIp: sandboxRegistryEndpointIp
    sandboxRegistryDataEndpointIp: sandboxRegistryDataEndpointIp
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
    sandboxName: 'acrlfsandbox${suffix}'
    pullIdentityNames: [
      sandboxPullIdentityName
      gatewayIdentityName
    ]
    privateEndpointSubnetId: network.outputs.privateEndpointSubnetId
    registryEndpointIp: registryEndpointIp
    registryDataEndpointIp: registryDataEndpointIp
    sandboxRegistryEndpointIp: sandboxRegistryEndpointIp
    sandboxRegistryDataEndpointIp: sandboxRegistryDataEndpointIp
    vnetId: network.outputs.vnetId
  }
  // The registry module looks the identities up by name, so order it explicitly.
  dependsOn: [
    identities
  ]
}

// The gateway's environment: it will host the gateway app (WI#13). The tree contract allows
// at most one app with ingress, and only here (WI#13 tightens it to exactly one).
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

// The sandbox jobs' environment (WI#24): its own subnet, NSG and source range.
module sandboxEnvironment 'modules/containerAppsEnv.bicep' = {
  name: 'lf-poc-aca-sandbox-env'
  scope: rg
  params: {
    name: 'cae-lf-sandbox'
    infraSubnetId: network.outputs.sandboxSubnetId
    logAnalyticsWorkspaceId: logs.outputs.id
    infrastructureResourceGroupName: '${resourceGroupName}-aca-sandbox-infra'
  }
}

// Sandbox jobs resolve the gateway app through this zone (the gateway environment's
// default domain, wildcard A record to its static IP).
module gatewayDns 'modules/gatewayDns.bicep' = {
  name: 'lf-poc-gateway-dns'
  scope: rg
  params: {
    zoneName: environment.outputs.defaultDomain
    staticIp: environment.outputs.staticIp
    vnetId: network.outputs.vnetId
  }
  // After the registries' module: its privatelink zone links the same VNet, and concurrent
  // VNet-link operations on one VNet can conflict.
  dependsOn: [
    acr
  ]
}

output resourceGroupName string = rg.name
output location string = location
output containerAppsEnvironmentId string = environment.outputs.id
output containerAppsEnvironmentDefaultDomain string = environment.outputs.defaultDomain
output containerAppsEnvironmentStaticIp string = environment.outputs.staticIp
output sandboxContainerAppsEnvironmentId string = sandboxEnvironment.outputs.id
output infraSubnetId string = network.outputs.infraSubnetId
output sandboxSubnetId string = network.outputs.sandboxSubnetId
output nsgId string = network.outputs.nsgId
output sandboxNsgId string = network.outputs.sandboxNsgId
output privateEndpointNsgId string = network.outputs.privateEndpointNsgId
output acrName string = acr.outputs.name
output acrLoginServer string = acr.outputs.loginServer
output sandboxAcrName string = acr.outputs.sandboxName
output sandboxAcrLoginServer string = acr.outputs.sandboxLoginServer
output logAnalyticsWorkspaceId string = logs.outputs.id
output sandboxPullIdentityId string = identities.outputs.sandboxPullIdentityId
output sandboxPullClientId string = identities.outputs.sandboxPullClientId
output gatewayIdentityId string = identities.outputs.gatewayIdentityId
output gatewayClientId string = identities.outputs.gatewayClientId
