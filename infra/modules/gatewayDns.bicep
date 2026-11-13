// Private DNS for the gateway environment (WI#24): a zone named after the gateway
// environment's default domain, a wildcard A record to its static IP, linked to the PoC
// VNet. Sandbox jobs live in another environment, so they resolve the gateway app's
// name (<app>.<default domain>) through this zone and reach it on the static IP.
//
// Private DNS zones and their records are global resources (no region, no data).
//
// WI#16: the VNet's DNS resolver policy blocks every name outside its allowlist
// (dnsPolicy.bicep), and this module adds the one entry that depends on the gateway
// environment: its default domain, as an exact subtree (domain list `dnsdl-fap-gateway`,
// rule `allow-gateway`, priority 110, on the existing policy). It is safe for the same
// reason as privatelink.azurecr.io: the VNet-linked private zone above answers for the
// whole subtree, so no query under it is resolved on the internet.

import { location, globalLocation, tags } from '../constants.bicep'

@description('The gateway environment\'s default domain (the zone name).')
param zoneName string

@description('The gateway environment\'s static IP (the wildcard A record\'s target).')
param staticIp string

@description('Resource id of the VNet the zone is linked to.')
param vnetId string

@description('Name of the VNet\'s DNS resolver policy (dnsPolicy.bicep, same resource group).')
param dnsResolverPolicyName string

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

resource dnsPolicy 'Microsoft.Network/dnsResolverPolicies@2025-05-01' existing = {
  name: dnsResolverPolicyName
}

resource gatewayDomainList 'Microsoft.Network/dnsResolverDomainLists@2025-05-01' = {
  name: 'dnsdl-fap-gateway'
  location: location
  tags: tags
  properties: {
    domains: [
      '${zoneName}.'
    ]
  }
}

resource allowGateway 'Microsoft.Network/dnsResolverPolicies/dnsSecurityRules@2025-05-01' = {
  parent: dnsPolicy
  name: 'allow-gateway'
  location: location
  tags: tags
  properties: {
    priority: 110
    action: {
      actionType: 'Allow'
    }
    dnsResolverDomainLists: [
      {
        id: gatewayDomainList.id
      }
    ]
    dnsSecurityRuleState: 'Enabled'
  }
}
