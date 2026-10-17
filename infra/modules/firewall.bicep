// Azure Firewall Basic: the second egress layer behind the NSGs (WI#16; WI#19 decision
// record, option S2). Both ACA subnets route 0.0.0.0/0 here (network.bicep). The NSGs let
// only the ACA platform tags' addresses reach it on 443; the firewall then allows, per
// source subnet, exactly these FQDNs by SNI (application rules, HTTPS 443 only):
//
//   sandbox-platform  snet-aca-sandbox  the four ACA platform hosts (system images, k8s/CNI binaries)
//   gateway-platform  snet-aca-infra    the same four, plus the five Entra ID hosts (managed identity)
//
// and a final lowest-priority deny-all application collection, so no built-in
// infrastructure allowance survives (the effective rule set is read back after deploy).
// No network rules, no sandbox-entra collection (S2: sandbox jobs have no identity), and no
// gateway-upstreams collection: it would have no rules today (the catalogued MCP servers run
// inside the gateway over stdio), and the first upstream adds it under review.
//
// Basic SKU: SNI-based application FQDN rules, no TLS inspection, no DNS proxy, threat
// intelligence in alert mode only. It needs a management subnet and two Standard public IPs
// (data plane and management), the only public IPs in the PoC.
//
// The route tables send 0.0.0.0/0 to `expectedPrivateIp` (cidrHost index 3 of
// AzureFirewallSubnet, the first address Azure hands out there). That address is derived
// up front because the routes cannot depend on the firewall (the ACA subnets would need the
// firewall before the firewall's own subnet exists). The `privateIp` output fails the
// deployment if the firewall came up on any other address, so a wrong next hop never
// deploys silently.
//
// Logs: the firewall's diagnostic setting sends the resource-specific (Dedicated) tables
// AZFWApplicationRule, AZFWNetworkRule and AZFWThreatIntel to the capped egress evidence
// workspace (log-lf-sandbox-egress).

import { location, tags } from '../constants.bicep'

@description('Firewall name.')
param name string

@description('Firewall policy name.')
param policyName string

@description('Resource id of AzureFirewallSubnet.')
param firewallSubnetId string

@description('Resource id of AzureFirewallManagementSubnet.')
param firewallManagementSubnetId string

@description('Gateway ACA subnet prefix (source of the gateway-platform collection).')
param infraSubnetPrefix string

@description('Sandbox ACA subnet prefix (source of the sandbox-platform collection).')
param sandboxSubnetPrefix string

@description('The private IP both ACA subnets\' default route points at; the deployment fails if the firewall gets another.')
param expectedPrivateIp string

@description('Resource id of the Log Analytics workspace receiving the firewall log.')
param logAnalyticsWorkspaceId string

// The ACA platform hosts every ACA subnet needs through a firewall (WI#19 record [S1]).
var platformFqdns = [
  'mcr.microsoft.com'
  '*.data.mcr.microsoft.com'
  'packages.aks.azure.com'
  'acs-mirror.azureedge.net'
]

// Entra ID for managed identity (WI#19 record [S1]); the gateway subnet only. The
// login.microsoftonline.com host comes from environment() (the linter forbids the literal);
// in Azure public cloud it is exactly that name.
var entraLoginHost = replace(replace(environment().authentication.loginEndpoint, 'https://', ''), '/', '')
var entraFqdns = [
  'login.microsoft.com'
  entraLoginHost
  '*.${entraLoginHost}'
  '*.login.microsoft.com'
  '*.identity.azure.net'
]

resource publicIp 'Microsoft.Network/publicIPAddresses@2024-05-01' = {
  name: 'pip-${name}'
  location: location
  tags: tags
  sku: {
    name: 'Standard'
    tier: 'Regional'
  }
  properties: {
    publicIPAllocationMethod: 'Static'
    publicIPAddressVersion: 'IPv4'
  }
}

resource managementPublicIp 'Microsoft.Network/publicIPAddresses@2024-05-01' = {
  name: 'pip-${name}-mgmt'
  location: location
  tags: tags
  sku: {
    name: 'Standard'
    tier: 'Regional'
  }
  properties: {
    publicIPAllocationMethod: 'Static'
    publicIPAddressVersion: 'IPv4'
  }
}

resource policy 'Microsoft.Network/firewallPolicies@2024-05-01' = {
  name: policyName
  location: location
  tags: tags
  properties: {
    sku: {
      tier: 'Basic'
    }
    threatIntelMode: 'Alert'
  }
}

resource platformRules 'Microsoft.Network/firewallPolicies/ruleCollectionGroups@2024-05-01' = {
  parent: policy
  name: 'rcg-platform'
  properties: {
    priority: 200
    ruleCollections: [
      {
        ruleCollectionType: 'FirewallPolicyFilterRuleCollection'
        name: 'sandbox-platform'
        priority: 100
        action: {
          type: 'Allow'
        }
        rules: [
          {
            ruleType: 'ApplicationRule'
            name: 'sandbox-aca-platform'
            sourceAddresses: [
              sandboxSubnetPrefix
            ]
            protocols: [
              {
                protocolType: 'Https'
                port: 443
              }
            ]
            targetFqdns: platformFqdns
          }
        ]
      }
      {
        ruleCollectionType: 'FirewallPolicyFilterRuleCollection'
        name: 'gateway-platform'
        priority: 110
        action: {
          type: 'Allow'
        }
        rules: [
          {
            ruleType: 'ApplicationRule'
            name: 'gateway-aca-platform'
            sourceAddresses: [
              infraSubnetPrefix
            ]
            protocols: [
              {
                protocolType: 'Https'
                port: 443
              }
            ]
            targetFqdns: concat(platformFqdns, entraFqdns)
          }
        ]
      }
    ]
  }
}

// After the platform group: rule collection groups of one policy deploy one at a time.
resource denyAll 'Microsoft.Network/firewallPolicies/ruleCollectionGroups@2024-05-01' = {
  parent: policy
  name: 'rcg-deny-all'
  dependsOn: [
    platformRules
  ]
  properties: {
    priority: 65000
    ruleCollections: [
      {
        ruleCollectionType: 'FirewallPolicyFilterRuleCollection'
        name: 'deny-all'
        priority: 65000
        action: {
          type: 'Deny'
        }
        rules: [
          {
            ruleType: 'ApplicationRule'
            name: 'deny-all'
            sourceAddresses: [
              '*'
            ]
            protocols: [
              {
                protocolType: 'Http'
                port: 80
              }
              {
                protocolType: 'Https'
                port: 443
              }
            ]
            targetFqdns: [
              '*'
            ]
          }
        ]
      }
    ]
  }
}

// After both rule collection groups, so the firewall never passes traffic without them.
resource firewall 'Microsoft.Network/azureFirewalls@2024-05-01' = {
  name: name
  location: location
  tags: tags
  dependsOn: [
    platformRules
    denyAll
  ]
  properties: {
    sku: {
      name: 'AZFW_VNet'
      tier: 'Basic'
    }
    firewallPolicy: {
      id: policy.id
    }
    ipConfigurations: [
      {
        name: 'data'
        properties: {
          subnet: {
            id: firewallSubnetId
          }
          publicIPAddress: {
            id: publicIp.id
          }
        }
      }
    ]
    managementIpConfiguration: {
      name: 'management'
      properties: {
        subnet: {
          id: firewallManagementSubnetId
        }
        publicIPAddress: {
          id: managementPublicIp.id
        }
      }
    }
  }
}

resource diagnostics 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  name: 'to-log-analytics'
  scope: firewall
  properties: {
    workspaceId: logAnalyticsWorkspaceId
    logAnalyticsDestinationType: 'Dedicated'
    logs: [
      {
        category: 'AZFWApplicationRule'
        enabled: true
      }
      {
        category: 'AZFWNetworkRule'
        enabled: true
      }
      {
        category: 'AZFWThreatIntel'
        enabled: true
      }
    ]
  }
}

// The firewall's actual private IP, which must be the routes' next hop.
var privateIp = firewall.properties.ipConfigurations[0].properties.privateIPAddress

output id string = firewall.id
output privateIp string = privateIp == expectedPrivateIp
  ? privateIp
  : fail('firewall private IP ${privateIp} is not the routes\' next hop ${expectedPrivateIp}')
