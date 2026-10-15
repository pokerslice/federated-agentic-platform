// VNet + three subnets, each with its own NSG (R-EGRESS-GATEWAY, SAD §6; WI#24):
//
//   snet-aca-infra          the gateway's ACA environment            nsg-lf-aca-infra
//   snet-private-endpoints  the two registries' private endpoints    nsg-lf-private-endpoints
//   snet-aca-sandbox        the sandbox jobs' ACA environment        nsg-lf-aca-sandbox
//
// One NSG per subnet: every rule is written against subnet prefixes or /32s, and no
// subnet may inherit another's allowances. DenyAllOutbound / DenyAllInbound @4096
// override Azure's default AllowVnet*/AllowInternetOutBound/AllowAzureLoadBalancer rules.
//
// Sandbox NSG. Task code runs here, so it gets only what the jobs need: its own subnet
// (ACA requires it), the gateway (the gateway environment's static IP /32 on 443 once the
// operator's second deployment pass sets it; until then the gateway subnet's prefix), the
// sandbox registry's private endpoint (two /32s on 443), the two ACA platform image tags
// (MicrosoftContainerRegistry, AzureFrontDoor.FirstParty) and a documentary rule for Azure
// DNS on 53. It has NO AzureActiveDirectory, AzureMonitor, Internet or AzureCloud rule:
// sandbox images are pulled anonymously from their own registry, so the subnet needs no
// Entra egress. The two tag rules are load-bearing (the NSG checks the real destination
// IP before any route hands the flow on), so they are pinned exactly and never widened to
// Internet.
//
// Host-local addresses are NOT governed by these rules. Azure NSGs do not filter
// 168.63.129.16 (Azure DNS, wireserver) or 169.254.169.254 (IMDS) unless a rule names the
// AzurePlatformDNS, AzurePlatformIMDS or AzurePlatformLKM service tag, and the wireserver
// ports are never filtered. So the DNS rules below only document the intended flow: they
// do not limit DNS to port 53, and DenyAllOutbound does not block IMDS or the wireserver.
// WI#16's probe plan tests explicit Deny rules for AzurePlatformIMDS/AzurePlatformLKM.
//
// Gateway NSG. Unchanged egress: intra-subnet, the gateway registry's private endpoint,
// and the ACA platform tags, including the tenant-wide AzureActiveDirectory and
// AzureMonitor (residual risk; WI#16 adds the firewall). Inbound it additionally accepts
// the sandbox subnet on TCP 443 at the gateway destination only.
//
// Private-endpoint NSG. Inbound only: snet-aca-infra to the gateway registry endpoint's
// two IPs and snet-aca-sandbox to the sandbox registry endpoint's two IPs, 443 each;
// nothing else in or out. The private-endpoint subnet enforces NSGs because its
// private-endpoint network policies are Enabled. A private endpoint someone creates in
// that subnet outside this template stays unreachable. No AzureContainerRegistry or
// Storage service tag is allowed anywhere: either would open every tenant's registries
// or storage accounts in the region.
//
// The platform tags that remain on both ACA subnets are tenant-wide, so these NSGs alone
// do NOT give R-EGRESS-GATEWAY's gateway-only property on ACA. docs/poc-design.md
// ("Azure runtime", residual risks; WI#19 decision record) records the operator
// decisions: Azure Firewall + UDR + FQDN rules + DNS resolver policy (WI#16), before
// WI#13 runs any task job.

import { location, tags } from '../constants.bicep'

@description('Virtual network name.')
param vnetName string

@description('VNet address space.')
param vnetAddressPrefix string

@description('Gateway ACA subnet name.')
param subnetName string

@description('Gateway ACA subnet prefix (workload-profiles environments need at least a /27).')
param infraSubnetPrefix string

@description('Gateway ACA subnet NSG name.')
param nsgName string

@description('Private-endpoint subnet name (the registries\' private endpoints).')
param privateEndpointSubnetName string

@description('Private-endpoint subnet prefix.')
param privateEndpointSubnetPrefix string

@description('Private-endpoint subnet NSG name.')
param privateEndpointNsgName string

@description('Sandbox ACA subnet name.')
param sandboxSubnetName string

@description('Sandbox ACA subnet prefix (workload-profiles environments need at least a /27).')
param sandboxSubnetPrefix string

@description('Sandbox ACA subnet NSG name.')
param sandboxNsgName string

@description('Where sandbox jobs may reach the gateway: the gateway environment\'s static IP as a /32, or the gateway subnet prefix until the second deployment pass sets it.')
param gatewayDestinationPrefix string

@description('Static IP of the gateway registry private endpoint\'s login-server member (inside privateEndpointSubnetPrefix).')
param registryEndpointIp string

@description('Static IP of the gateway registry private endpoint\'s regional data-endpoint member (inside privateEndpointSubnetPrefix).')
param registryDataEndpointIp string

@description('Static IP of the sandbox registry private endpoint\'s login-server member (inside privateEndpointSubnetPrefix).')
param sandboxRegistryEndpointIp string

@description('Static IP of the sandbox registry private endpoint\'s regional data-endpoint member (inside privateEndpointSubnetPrefix).')
param sandboxRegistryDataEndpointIp string

resource nsg 'Microsoft.Network/networkSecurityGroups@2024-05-01' = {
  name: nsgName
  location: location
  tags: tags
  properties: {
    securityRules: [
      // ---- Gateway inbound ---------------------------------------------
      {
        name: 'AllowIntraSubnetInbound'
        properties: {
          description: 'ACA environment-internal traffic (internal LB/ingress to replicas).'
          direction: 'Inbound'
          access: 'Allow'
          priority: 100
          protocol: '*'
          sourceAddressPrefix: infraSubnetPrefix
          sourcePortRange: '*'
          destinationAddressPrefix: infraSubnetPrefix
          destinationPortRange: '*'
        }
      }
      {
        name: 'AllowAzureLoadBalancerInbound'
        properties: {
          description: 'Azure load balancer health probes (platform requirement).'
          direction: 'Inbound'
          access: 'Allow'
          priority: 110
          protocol: '*'
          sourceAddressPrefix: 'AzureLoadBalancer'
          sourcePortRange: '*'
          destinationAddressPrefix: infraSubnetPrefix
          destinationPortRange: '*'
        }
      }
      {
        name: 'AllowSandboxToGatewayInbound'
        properties: {
          description: 'Gateway path: sandbox subnet -> the gateway destination (static IP /32 once set), TCP 443 only.'
          direction: 'Inbound'
          access: 'Allow'
          priority: 140
          protocol: 'Tcp'
          sourceAddressPrefix: sandboxSubnetPrefix
          sourcePortRange: '*'
          destinationAddressPrefix: gatewayDestinationPrefix
          destinationPortRange: '443'
        }
      }
      {
        name: 'DenyAllInbound'
        properties: {
          description: 'Default-deny inbound; overrides the AllowVnetInBound default.'
          direction: 'Inbound'
          access: 'Deny'
          priority: 4096
          protocol: '*'
          sourceAddressPrefix: '*'
          sourcePortRange: '*'
          destinationAddressPrefix: '*'
          destinationPortRange: '*'
        }
      }
      // ---- Gateway outbound: intra-subnet ------------------------------
      {
        name: 'AllowIntraSubnetOutbound'
        properties: {
          description: 'ACA environment-internal traffic. Not the only egress: ACA platform tag rules below also apply (residual risk)'
          direction: 'Outbound'
          access: 'Allow'
          priority: 100
          protocol: '*'
          sourceAddressPrefix: infraSubnetPrefix
          sourcePortRange: '*'
          destinationAddressPrefix: infraSubnetPrefix
          destinationPortRange: '*'
        }
      }
      // ---- Gateway outbound: image pulls via the gateway registry's private endpoint
      {
        name: 'AllowAcrRegistryEndpointOutbound'
        properties: {
          description: 'Image pulls: gateway subnet -> gateway registry private endpoint login-server IP, 443 only.'
          direction: 'Outbound'
          access: 'Allow'
          priority: 150
          protocol: 'Tcp'
          sourceAddressPrefix: infraSubnetPrefix
          sourcePortRange: '*'
          destinationAddressPrefix: registryEndpointIp
          destinationPortRange: '443'
        }
      }
      {
        name: 'AllowAcrDataEndpointOutbound'
        properties: {
          description: 'Image pulls: gateway subnet -> gateway registry private endpoint data-endpoint IP, 443 only.'
          direction: 'Outbound'
          access: 'Allow'
          priority: 151
          protocol: 'Tcp'
          sourceAddressPrefix: infraSubnetPrefix
          sourcePortRange: '*'
          destinationAddressPrefix: registryDataEndpointIp
          destinationPortRange: '443'
        }
      }
      // ---- Gateway outbound: ACA platform dependencies (not workload routes)
      {
        name: 'AllowAzureDnsOutbound'
        properties: {
          description: 'ACA platform: Azure DNS. Documentary: NSGs do not filter 168.63.129.16 without the AzurePlatformDNS tag.'
          direction: 'Outbound'
          access: 'Allow'
          priority: 200
          protocol: '*'
          sourceAddressPrefix: infraSubnetPrefix
          sourcePortRange: '*'
          destinationAddressPrefix: '168.63.129.16'
          destinationPortRange: '53'
        }
      }
      {
        name: 'AllowPlatformMcrOutbound'
        properties: {
          description: 'ACA platform: system container images from MCR.'
          direction: 'Outbound'
          access: 'Allow'
          priority: 210
          protocol: 'Tcp'
          sourceAddressPrefix: infraSubnetPrefix
          sourcePortRange: '*'
          destinationAddressPrefix: 'MicrosoftContainerRegistry'
          destinationPortRange: '443'
        }
      }
      {
        name: 'AllowPlatformMcrFrontDoorOutbound'
        properties: {
          description: 'ACA platform: MCR content delivery (dependency of MicrosoftContainerRegistry).'
          direction: 'Outbound'
          access: 'Allow'
          priority: 211
          protocol: 'Tcp'
          sourceAddressPrefix: infraSubnetPrefix
          sourcePortRange: '*'
          destinationAddressPrefix: 'AzureFrontDoor.FirstParty'
          destinationPortRange: '443'
        }
      }
      {
        name: 'AllowPlatformEntraIdOutbound'
        properties: {
          description: 'ACA platform: managed-identity token acquisition.'
          direction: 'Outbound'
          access: 'Allow'
          priority: 220
          protocol: 'Tcp'
          sourceAddressPrefix: infraSubnetPrefix
          sourcePortRange: '*'
          destinationAddressPrefix: 'AzureActiveDirectory'
          destinationPortRange: '443'
        }
      }
      {
        name: 'AllowPlatformAzureMonitorOutbound'
        properties: {
          description: 'ACA platform: azure-monitor log destination.'
          direction: 'Outbound'
          access: 'Allow'
          priority: 230
          protocol: 'Tcp'
          sourceAddressPrefix: infraSubnetPrefix
          sourcePortRange: '*'
          destinationAddressPrefix: 'AzureMonitor'
          destinationPortRange: '443'
        }
      }
      // ---- Gateway outbound: default deny ------------------------------
      {
        name: 'DenyAllOutbound'
        properties: {
          description: 'Default-deny egress; overrides AllowVnetOutBound and AllowInternetOutBound.'
          direction: 'Outbound'
          access: 'Deny'
          priority: 4096
          protocol: '*'
          sourceAddressPrefix: '*'
          sourcePortRange: '*'
          destinationAddressPrefix: '*'
          destinationPortRange: '*'
        }
      }
    ]
  }
}

resource sandboxNsg 'Microsoft.Network/networkSecurityGroups@2024-05-01' = {
  name: sandboxNsgName
  location: location
  tags: tags
  properties: {
    securityRules: [
      // ---- Sandbox inbound ---------------------------------------------
      {
        name: 'AllowSandboxIntraSubnetInbound'
        properties: {
          description: 'ACA environment-internal traffic (platform requirement).'
          direction: 'Inbound'
          access: 'Allow'
          priority: 100
          protocol: '*'
          sourceAddressPrefix: sandboxSubnetPrefix
          sourcePortRange: '*'
          destinationAddressPrefix: sandboxSubnetPrefix
          destinationPortRange: '*'
        }
      }
      {
        name: 'AllowSandboxAzureLoadBalancerInbound'
        properties: {
          description: 'Azure load balancer health probes (platform requirement).'
          direction: 'Inbound'
          access: 'Allow'
          priority: 110
          protocol: '*'
          sourceAddressPrefix: 'AzureLoadBalancer'
          sourcePortRange: '*'
          destinationAddressPrefix: sandboxSubnetPrefix
          destinationPortRange: '*'
        }
      }
      {
        name: 'DenyAllInbound'
        properties: {
          description: 'Default-deny inbound; overrides the AllowVnetInBound default.'
          direction: 'Inbound'
          access: 'Deny'
          priority: 4096
          protocol: '*'
          sourceAddressPrefix: '*'
          sourcePortRange: '*'
          destinationAddressPrefix: '*'
          destinationPortRange: '*'
        }
      }
      // ---- Sandbox outbound: own subnet and the gateway ----------------
      {
        name: 'AllowSandboxIntraSubnetOutbound'
        properties: {
          description: 'ACA environment-internal traffic (platform requirement).'
          direction: 'Outbound'
          access: 'Allow'
          priority: 100
          protocol: '*'
          sourceAddressPrefix: sandboxSubnetPrefix
          sourcePortRange: '*'
          destinationAddressPrefix: sandboxSubnetPrefix
          destinationPortRange: '*'
        }
      }
      {
        name: 'AllowGatewayOutbound'
        properties: {
          description: 'Gateway path: sandbox subnet -> the gateway destination (static IP /32 once set), TCP 443 only.'
          direction: 'Outbound'
          access: 'Allow'
          priority: 110
          protocol: 'Tcp'
          sourceAddressPrefix: sandboxSubnetPrefix
          sourcePortRange: '*'
          destinationAddressPrefix: gatewayDestinationPrefix
          destinationPortRange: '443'
        }
      }
      // ---- Sandbox outbound: anonymous pulls via the sandbox registry's private endpoint
      {
        name: 'AllowSandboxAcrRegistryEndpointOutbound'
        properties: {
          description: 'Image pulls: sandbox subnet -> sandbox registry private endpoint login-server IP, 443 only.'
          direction: 'Outbound'
          access: 'Allow'
          priority: 150
          protocol: 'Tcp'
          sourceAddressPrefix: sandboxSubnetPrefix
          sourcePortRange: '*'
          destinationAddressPrefix: sandboxRegistryEndpointIp
          destinationPortRange: '443'
        }
      }
      {
        name: 'AllowSandboxAcrDataEndpointOutbound'
        properties: {
          description: 'Image pulls: sandbox subnet -> sandbox registry private endpoint data-endpoint IP, 443 only.'
          direction: 'Outbound'
          access: 'Allow'
          priority: 151
          protocol: 'Tcp'
          sourceAddressPrefix: sandboxSubnetPrefix
          sourcePortRange: '*'
          destinationAddressPrefix: sandboxRegistryDataEndpointIp
          destinationPortRange: '443'
        }
      }
      // ---- Sandbox outbound: ACA platform image tags and DNS (load-bearing, pinned)
      {
        name: 'AllowSandboxAzureDnsOutbound'
        properties: {
          description: 'ACA platform: Azure DNS. Documentary: NSGs do not filter 168.63.129.16 without the AzurePlatformDNS tag.'
          direction: 'Outbound'
          access: 'Allow'
          priority: 200
          protocol: '*'
          sourceAddressPrefix: sandboxSubnetPrefix
          sourcePortRange: '*'
          destinationAddressPrefix: '168.63.129.16'
          destinationPortRange: '53'
        }
      }
      {
        name: 'AllowSandboxPlatformMcrOutbound'
        properties: {
          description: 'ACA platform: system container images from MCR.'
          direction: 'Outbound'
          access: 'Allow'
          priority: 210
          protocol: 'Tcp'
          sourceAddressPrefix: sandboxSubnetPrefix
          sourcePortRange: '*'
          destinationAddressPrefix: 'MicrosoftContainerRegistry'
          destinationPortRange: '443'
        }
      }
      {
        name: 'AllowSandboxPlatformMcrFrontDoorOutbound'
        properties: {
          description: 'ACA platform: MCR content delivery (dependency of MicrosoftContainerRegistry).'
          direction: 'Outbound'
          access: 'Allow'
          priority: 211
          protocol: 'Tcp'
          sourceAddressPrefix: sandboxSubnetPrefix
          sourcePortRange: '*'
          destinationAddressPrefix: 'AzureFrontDoor.FirstParty'
          destinationPortRange: '443'
        }
      }
      // ---- Sandbox outbound: default deny ------------------------------
      {
        name: 'DenyAllOutbound'
        properties: {
          description: 'Default-deny egress; overrides AllowVnetOutBound and AllowInternetOutBound.'
          direction: 'Outbound'
          access: 'Deny'
          priority: 4096
          protocol: '*'
          sourceAddressPrefix: '*'
          sourcePortRange: '*'
          destinationAddressPrefix: '*'
          destinationPortRange: '*'
        }
      }
    ]
  }
}

resource privateEndpointNsg 'Microsoft.Network/networkSecurityGroups@2024-05-01' = {
  name: privateEndpointNsgName
  location: location
  tags: tags
  properties: {
    securityRules: [
      // ---- Private-endpoint inbound: gateway subnet -> gateway registry endpoint
      {
        name: 'AllowAcrRegistryEndpointInbound'
        properties: {
          description: 'Image pulls: gateway subnet -> gateway registry private endpoint login-server IP, 443 only.'
          direction: 'Inbound'
          access: 'Allow'
          priority: 120
          protocol: 'Tcp'
          sourceAddressPrefix: infraSubnetPrefix
          sourcePortRange: '*'
          destinationAddressPrefix: registryEndpointIp
          destinationPortRange: '443'
        }
      }
      {
        name: 'AllowAcrDataEndpointInbound'
        properties: {
          description: 'Image pulls: gateway subnet -> gateway registry private endpoint data-endpoint IP, 443 only.'
          direction: 'Inbound'
          access: 'Allow'
          priority: 121
          protocol: 'Tcp'
          sourceAddressPrefix: infraSubnetPrefix
          sourcePortRange: '*'
          destinationAddressPrefix: registryDataEndpointIp
          destinationPortRange: '443'
        }
      }
      // ---- Private-endpoint inbound: sandbox subnet -> sandbox registry endpoint
      {
        name: 'AllowSandboxAcrRegistryEndpointInbound'
        properties: {
          description: 'Image pulls: sandbox subnet -> sandbox registry private endpoint login-server IP, 443 only.'
          direction: 'Inbound'
          access: 'Allow'
          priority: 130
          protocol: 'Tcp'
          sourceAddressPrefix: sandboxSubnetPrefix
          sourcePortRange: '*'
          destinationAddressPrefix: sandboxRegistryEndpointIp
          destinationPortRange: '443'
        }
      }
      {
        name: 'AllowSandboxAcrDataEndpointInbound'
        properties: {
          description: 'Image pulls: sandbox subnet -> sandbox registry private endpoint data-endpoint IP, 443 only.'
          direction: 'Inbound'
          access: 'Allow'
          priority: 131
          protocol: 'Tcp'
          sourceAddressPrefix: sandboxSubnetPrefix
          sourcePortRange: '*'
          destinationAddressPrefix: sandboxRegistryDataEndpointIp
          destinationPortRange: '443'
        }
      }
      // ---- Private-endpoint: default deny, both directions -------------
      {
        name: 'DenyAllInbound'
        properties: {
          description: 'Default-deny inbound; overrides the AllowVnetInBound and AllowAzureLoadBalancerInBound defaults.'
          direction: 'Inbound'
          access: 'Deny'
          priority: 4096
          protocol: '*'
          sourceAddressPrefix: '*'
          sourcePortRange: '*'
          destinationAddressPrefix: '*'
          destinationPortRange: '*'
        }
      }
      {
        name: 'DenyAllOutbound'
        properties: {
          description: 'Private endpoints initiate nothing; replies to allowed inbound flows are stateful.'
          direction: 'Outbound'
          access: 'Deny'
          priority: 4096
          protocol: '*'
          sourceAddressPrefix: '*'
          sourcePortRange: '*'
          destinationAddressPrefix: '*'
          destinationPortRange: '*'
        }
      }
    ]
  }
}

resource vnet 'Microsoft.Network/virtualNetworks@2024-05-01' = {
  name: vnetName
  location: location
  tags: tags
  properties: {
    addressSpace: {
      addressPrefixes: [
        vnetAddressPrefix
      ]
    }
    subnets: [
      {
        // The gateway's ACA environment.
        name: subnetName
        properties: {
          addressPrefix: infraSubnetPrefix
          networkSecurityGroup: {
            id: nsg.id
          }
          delegations: [
            {
              name: 'Microsoft.App.environments'
              properties: {
                serviceName: 'Microsoft.App/environments'
              }
            }
          ]
        }
      }
      {
        // No delegation; NSG and route policies apply to the private endpoints in it.
        name: privateEndpointSubnetName
        properties: {
          addressPrefix: privateEndpointSubnetPrefix
          networkSecurityGroup: {
            id: privateEndpointNsg.id
          }
          privateEndpointNetworkPolicies: 'Enabled'
        }
      }
      {
        // The sandbox jobs' ACA environment.
        name: sandboxSubnetName
        properties: {
          addressPrefix: sandboxSubnetPrefix
          networkSecurityGroup: {
            id: sandboxNsg.id
          }
          delegations: [
            {
              name: 'Microsoft.App.environments'
              properties: {
                serviceName: 'Microsoft.App/environments'
              }
            }
          ]
        }
      }
    ]
  }
}

output vnetId string = vnet.id
output nsgId string = nsg.id
output sandboxNsgId string = sandboxNsg.id
output privateEndpointNsgId string = privateEndpointNsg.id
output infraSubnetId string = resourceId('Microsoft.Network/virtualNetworks/subnets', vnet.name, subnetName)
output privateEndpointSubnetId string = resourceId('Microsoft.Network/virtualNetworks/subnets', vnet.name, privateEndpointSubnetName)
output sandboxSubnetId string = resourceId('Microsoft.Network/virtualNetworks/subnets', vnet.name, sandboxSubnetName)
