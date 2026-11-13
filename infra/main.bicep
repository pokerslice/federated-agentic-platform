// PoC Azure runtime, subscription scope (WI#12; later items: see docs/poc-design.md, "Azure
// runtime"). Creates the one resource group and deploys every PoC resource into it, except
// the VNet flow log, a child of the existing Network Watcher in NetworkWatcherRG
// (flowLogs.bicep). Region and RG names come from constants.bicep only.
//
// The operator deploys it with infra/deploy.sh and tears it down with
// `az group delete -n rg-fap-agent-poc` plus the flow log (see deploy.sh).
//
// No credential appears anywhere: no secure params, no keys or connection strings in outputs
// or env wiring; identities are user-assigned managed identities. The one key-shaped value
// is the push host's SSH *public* key (WI#27), a parameter without a default: Azure requires
// a credential on a Linux VM, password login is off and nothing reaches the VM's SSH port.

targetScope = 'subscription'

import { location, resourceGroupName, networkWatcherResourceGroupName, tags } from 'constants.bicep'

@description('VNet address space.')
param vnetAddressPrefix string = '10.40.0.0/16'

@description('Gateway ACA subnet (workload-profiles environments need at least a /27).')
param infraSubnetPrefix string = '10.40.0.0/24'

@description('Private-endpoint subnet (both registries\' private endpoints; WI#17, WI#24).')
param privateEndpointSubnetPrefix string = '10.40.1.0/27'

@description('Sandbox ACA subnet (WI#24). Sizing rationale: docs/poc-design.md, WI#19 decision record.')
param sandboxSubnetPrefix string = '10.40.2.0/26'

@description('AzureFirewallSubnet (WI#16; the firewall requires this name and at least a /26).')
param firewallSubnetPrefix string = '10.40.3.0/26'

@description('AzureFirewallManagementSubnet (WI#16; Firewall Basic requires it, at least a /26).')
param firewallManagementSubnetPrefix string = '10.40.3.64/26'

@description('Push host subnet (WI#27): the build VM\'s NIC only. A /28 (11 usable addresses after the five Azure reserves).')
param buildSubnetPrefix string = '10.40.4.0/28'

@description('The push host admin user\'s SSH public key (WI#27), OpenSSH one-line form. No default and not a secret: the VM accepts key login only and no inbound rule reaches it, so the key is only Azure\'s required Linux credential. infra/deploy.sh passes FAP_POC_PUSH_HOST_SSH_PUBLIC_KEY.')
param pushHostSshPublicKey string

@description('Second deployment pass (WI#24): the gateway environment\'s static IP, from the first pass\'s containerAppsEnvironmentStaticIp output; must lie inside infraSubnetPrefix (the deployment fails otherwise). Empty until then: sandbox-to-gateway rules target the whole gateway subnet.')
param gatewayStaticIp string = ''

// The private endpoints' static IPs, derived from the private-endpoint prefix in this one
// place, so they always sit inside it. cidrHost is 0-based over a prefix's usable hosts
// (index 0 = .1), and Azure reserves .0-.3 of every subnet, so indexes 3/4 are .4/.5 (the
// gateway registry: login server, regional data endpoint) and 5/6 are .6/.7 (the sandbox
// registry). The NSGs allow exactly these addresses, each from its own ACA subnet (and all
// four from snet-build, the push host; WI#27).
var registryEndpointIp = cidrHost(privateEndpointSubnetPrefix, 3)
var registryDataEndpointIp = cidrHost(privateEndpointSubnetPrefix, 4)
var sandboxRegistryEndpointIp = cidrHost(privateEndpointSubnetPrefix, 5)
var sandboxRegistryDataEndpointIp = cidrHost(privateEndpointSubnetPrefix, 6)

// The firewall's private IP: the first address Azure hands out in AzureFirewallSubnet
// (cidrHost index 3 = .4, as above). Both ACA subnets' and snet-build's default route points here; the
// firewall module fails the deployment if the firewall came up on another address.
var firewallPrivateIp = cidrHost(firewallSubnetPrefix, 3)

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
  name: 'fap-poc-logs'
  scope: rg
  params: {
    name: 'log-fap-agent-poc'
  }
}

// The bypass evidence (WI#16): the firewall log and the DNS resolver policy log, in their own
// capped workspace. Task code can still fill it with blocked attempts, but each of those is
// itself recorded until the cap trips.
module egressLogs 'modules/logAnalytics.bicep' = {
  name: 'fap-poc-egress-logs'
  scope: rg
  params: {
    name: 'log-fap-sandbox-egress'
  }
}

// The sandbox environment's console and system logs (WI#16 fix round): task code controls its
// stdout, so it gets a third capped workspace and cannot exhaust the evidence workspace's cap.
module sandboxLogs 'modules/logAnalytics.bicep' = {
  name: 'fap-poc-sandbox-logs'
  scope: rg
  params: {
    name: 'log-fap-sandbox-console'
  }
}

module network 'modules/network.bicep' = {
  name: 'fap-poc-network'
  scope: rg
  params: {
    vnetName: 'vnet-fap-agent-poc'
    vnetAddressPrefix: vnetAddressPrefix
    subnetName: 'snet-aca-infra'
    infraSubnetPrefix: infraSubnetPrefix
    nsgName: 'nsg-fap-aca-infra'
    privateEndpointSubnetName: 'snet-private-endpoints'
    privateEndpointSubnetPrefix: privateEndpointSubnetPrefix
    privateEndpointNsgName: 'nsg-fap-private-endpoints'
    sandboxSubnetName: 'snet-aca-sandbox'
    sandboxSubnetPrefix: sandboxSubnetPrefix
    sandboxNsgName: 'nsg-fap-aca-sandbox'
    routeTableName: 'rt-fap-aca-infra'
    sandboxRouteTableName: 'rt-fap-aca-sandbox'
    buildSubnetName: 'snet-build'
    buildSubnetPrefix: buildSubnetPrefix
    buildNsgName: 'nsg-fap-build'
    buildRouteTableName: 'rt-fap-build'
    firewallSubnetPrefix: firewallSubnetPrefix
    firewallManagementSubnetPrefix: firewallManagementSubnetPrefix
    firewallPrivateIp: firewallPrivateIp
    gatewayDestinationPrefix: gatewayDestinationPrefix
    registryEndpointIp: registryEndpointIp
    registryDataEndpointIp: registryDataEndpointIp
    sandboxRegistryEndpointIp: sandboxRegistryEndpointIp
    sandboxRegistryDataEndpointIp: sandboxRegistryDataEndpointIp
  }
}

var sandboxPullIdentityName = 'id-fap-sandbox-pull'
var gatewayIdentityName = 'id-fap-gateway'
// AcrPush on both registries, attached to the push host only (WI#27).
var pushIdentityName = 'id-fap-push'

module identities 'modules/identities.bicep' = {
  name: 'fap-poc-identities'
  scope: rg
  params: {
    sandboxPullIdentityName: sandboxPullIdentityName
    gatewayIdentityName: gatewayIdentityName
    pushIdentityName: pushIdentityName
  }
}

module acr 'modules/acr.bicep' = {
  name: 'fap-poc-acr'
  scope: rg
  params: {
    name: 'acrfapagentpoc${suffix}'
    sandboxName: 'acrfapsandbox${suffix}'
    pullIdentityNames: [
      sandboxPullIdentityName
      gatewayIdentityName
    ]
    pushIdentityName: pushIdentityName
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

// The second egress layer (WI#16): both ACA subnets route 0.0.0.0/0 here.
module firewall 'modules/firewall.bicep' = {
  name: 'fap-poc-firewall'
  scope: rg
  params: {
    name: 'afw-fap-agent-poc'
    policyName: 'afwp-fap-agent-poc'
    firewallSubnetId: network.outputs.firewallSubnetId
    firewallManagementSubnetId: network.outputs.firewallManagementSubnetId
    infraSubnetPrefix: infraSubnetPrefix
    sandboxSubnetPrefix: sandboxSubnetPrefix
    buildSubnetPrefix: buildSubnetPrefix
    expectedPrivateIp: firewallPrivateIp
    logAnalyticsWorkspaceId: egressLogs.outputs.id
  }
}

// The VNet's DNS resolver policy, `.` Block from the first deployment (WI#16). After the
// registries' module: its privatelink zone links the same VNet, and concurrent VNet-link
// operations on one VNet can conflict.
module dnsPolicy 'modules/dnsPolicy.bicep' = {
  name: 'fap-poc-dns-policy'
  scope: rg
  params: {
    name: 'dnspol-fap-agent-poc'
    vnetId: network.outputs.vnetId
    gatewayRegistryName: 'acrfapagentpoc${suffix}'
    sandboxRegistryName: 'acrfapsandbox${suffix}'
    logAnalyticsWorkspaceId: egressLogs.outputs.id
  }
  dependsOn: [
    acr
  ]
}

// Raw VNet flow logs (WI#16), not subject to a workspace cap.
module flowLogStorage 'modules/flowLogStorage.bicep' = {
  name: 'fap-poc-flow-log-storage'
  scope: rg
  params: {
    name: 'stfapflow${suffix}'
  }
}

// The one deployment outside the PoC resource group: the flow log is a child of the
// subscription's existing Network Watcher (flowLogs.bicep). After the DNS policy module (its
// VNet link follows the registry zone's link) and the firewall (the last subnet join), so it
// does not race those VNet operations. The gateway DNS zone's link is created later, after the
// gateway environment, and is not ordered against the flow log (unpinned; the first deploy
// shows whether the two conflict).
module flowLogs 'modules/flowLogs.bicep' = {
  name: 'fap-poc-flow-logs'
  scope: resourceGroup(networkWatcherResourceGroupName)
  params: {
    name: 'fl-fap-aca-sandbox'
    targetSubnetId: network.outputs.sandboxSubnetId
    storageAccountId: flowLogStorage.outputs.id
  }
  dependsOn: [
    dnsPolicy
    firewall
  ]
}

// The gateway's environment: it will host the gateway app (WI#13). The tree contract allows
// at most one app with ingress, and only here (WI#13 tightens it to exactly one).
module environment 'modules/containerAppsEnv.bicep' = {
  name: 'fap-poc-aca-env'
  scope: rg
  params: {
    name: 'cae-fap-agent-poc'
    infraSubnetId: network.outputs.infraSubnetId
    logAnalyticsWorkspaceId: logs.outputs.id
    infrastructureResourceGroupName: '${resourceGroupName}-aca-infra'
  }
  // Both egress layers are in force before the environment exists (WI#16).
  dependsOn: [
    firewall
    dnsPolicy
  ]
}

// The sandbox jobs' environment (WI#24): its own subnet, NSG and source range. Its logs go
// to their own capped workspace (WI#16): task code controls its console output.
module sandboxEnvironment 'modules/containerAppsEnv.bicep' = {
  name: 'fap-poc-aca-sandbox-env'
  scope: rg
  params: {
    name: 'cae-fap-sandbox'
    infraSubnetId: network.outputs.sandboxSubnetId
    logAnalyticsWorkspaceId: sandboxLogs.outputs.id
    infrastructureResourceGroupName: '${resourceGroupName}-aca-sandbox-infra'
  }
  // Both egress layers are in force before the environment exists (WI#16).
  dependsOn: [
    firewall
    dnsPolicy
  ]
}

// Sandbox jobs resolve the gateway app through this zone (the gateway environment's
// default domain, wildcard A record to its static IP), which the DNS resolver policy
// allows through the module's `allow-gateway` rule (WI#16).
module gatewayDns 'modules/gatewayDns.bicep' = {
  name: 'fap-poc-gateway-dns'
  scope: rg
  params: {
    zoneName: environment.outputs.defaultDomain
    staticIp: environment.outputs.staticIp
    vnetId: network.outputs.vnetId
    dnsResolverPolicyName: dnsPolicy.outputs.name
  }
  // After the registries' module: its privatelink zone links the same VNet, and concurrent
  // VNet-link operations on one VNet can conflict. (It follows the DNS policy module too,
  // whose policy gains this module's rule, through dnsResolverPolicyName.)
  dependsOn: [
    acr
  ]
}

// The egress probe job (WI#16, operator exception 2026-10-10): the only job definition, in
// the sandbox environment, created once every DNS rule is in place.
module probeJob 'modules/probeJob.bicep' = {
  name: 'fap-poc-probe-job'
  scope: rg
  params: {
    name: 'job-fap-egress-probe'
    environmentId: sandboxEnvironment.outputs.id
  }
  dependsOn: [
    gatewayDns
  ]
}

// The push host (WI#27): created once both egress layers are in force, with the push
// identity (looked up by name, so ordered after the identities module), and after the flow
// log (fix round 1, R10): its NIC joins snet-build, a VNet operation, so like the flow log it
// does not race the other VNet operations.
module pushHost 'modules/pushHost.bicep' = {
  name: 'fap-poc-push-host'
  scope: rg
  params: {
    name: 'vm-fap-push'
    subnetId: network.outputs.buildSubnetId
    identityName: pushIdentityName
    adminUsername: 'fappush'
    sshPublicKey: pushHostSshPublicKey
  }
  dependsOn: [
    identities
    firewall
    dnsPolicy
    flowLogs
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
output egressLogAnalyticsWorkspaceId string = egressLogs.outputs.id
output firewallPrivateIp string = firewall.outputs.privateIp
output probeJobName string = probeJob.outputs.name
output pushHostName string = pushHost.outputs.name
output sandboxPullIdentityId string = identities.outputs.sandboxPullIdentityId
output sandboxPullClientId string = identities.outputs.sandboxPullClientId
output gatewayIdentityId string = identities.outputs.gatewayIdentityId
output gatewayClientId string = identities.outputs.gatewayClientId
