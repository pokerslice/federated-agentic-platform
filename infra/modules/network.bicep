// VNet + the ACA infrastructure subnet + the private-endpoint subnet + the one NSG
// on both (R-EGRESS-GATEWAY, SAD §6).
//
// Egress model: DenyAllOutbound @4096 overrides Azure's default AllowVnetOutBound /
// AllowInternetOutBound, and egress is limited to the gateway path, the registry's
// private endpoint, PLUS the ACA platform service tags below. The gateway path is
// intra-subnet: a sandbox job reaches the internal-only gateway app through the
// environment's internal load balancer, which lives in this same subnet.
//
// Image pulls (WI#17) go to the registry's private endpoint, on 443 only, and only to
// its two static IPs (login server, regional data endpoint), not to the whole
// private-endpoint subnet: a private endpoint someone creates in that subnet outside
// this template (to any target, in any tenant) stays unreachable. Outbound rules
// leave the ACA subnet; Inbound rules apply at the private-endpoint subnet, which
// enforces NSGs because its private-endpoint network policies are Enabled. No
// AzureContainerRegistry or Storage service tag is allowed: either would open every
// tenant's registries or storage accounts in the region to task code.
//
// The remaining Allow rules are Azure Container Apps platform dependencies for a
// workload-profiles environment (AzureActiveDirectory, AzureMonitor,
// AzureFrontDoor.FirstParty, MicrosoftContainerRegistry, Azure DNS 168.63.129.16).
// They apply at subnet scope, so task code in a sandbox can reach them too, and
// they are tenant-wide tags: each is an exfiltration channel (e.g. ingestion into
// an attacker-owned App Insights resource, DNS tunnelling). This NSG alone
// therefore does NOT give R-EGRESS-GATEWAY's gateway-only property on ACA.
// docs/poc-design.md ("Azure runtime", residual risks) records the operator
// decision: Azure Firewall + UDR + FQDN rules + DNS security policy (WI#16), before
// WI#13 runs any ACA job.

import { location, tags } from '../constants.bicep'

@description('Virtual network name.')
param vnetName string

@description('Network security group name.')
param nsgName string

@description('ACA infrastructure subnet name.')
param subnetName string

@description('VNet address space.')
param vnetAddressPrefix string

@description('ACA infrastructure subnet prefix (workload-profiles environments need at least a /27).')
param infraSubnetPrefix string

@description('Private-endpoint subnet name (the registry\'s private endpoint).')
param privateEndpointSubnetName string

@description('Private-endpoint subnet prefix.')
param privateEndpointSubnetPrefix string

@description('Static IP of the registry private endpoint\'s login-server member (inside privateEndpointSubnetPrefix).')
param registryEndpointIp string

@description('Static IP of the registry private endpoint\'s regional data-endpoint member (inside privateEndpointSubnetPrefix).')
param registryDataEndpointIp string

resource nsg 'Microsoft.Network/networkSecurityGroups@2024-05-01' = {
  name: nsgName
  location: location
  tags: tags
  properties: {
    securityRules: [
      // ---- Inbound -------------------------------------------------------
      {
        name: 'AllowIntraSubnetInbound'
        properties: {
          description: 'ACA environment-internal traffic (internal LB/ingress to replicas, gateway path).'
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
        name: 'AllowAcrRegistryEndpointInbound'
        properties: {
          description: 'Image pulls: ACA subnet -> registry private endpoint login-server IP, 443 only.'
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
          description: 'Image pulls: ACA subnet -> registry private endpoint data-endpoint IP, 443 only.'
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
      // ---- Outbound: the gateway path ----------------------------------
      {
        name: 'AllowGatewayPathIntraSubnet'
        properties: {
          description: 'Gateway path: sandbox job -> internal gateway app, same subnet. Not the only egress: ACA platform tag rules below also apply (residual risk)'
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
      // ---- Outbound: image pulls via the registry's private endpoint ----
      {
        name: 'AllowAcrRegistryEndpointOutbound'
        properties: {
          description: 'Image pulls: ACA subnet -> registry private endpoint login-server IP, 443 only.'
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
          description: 'Image pulls: ACA subnet -> registry private endpoint data-endpoint IP, 443 only.'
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
      // ---- Outbound: ACA platform dependencies (not workload routes) ----
      {
        name: 'AllowAzureDnsOutbound'
        properties: {
          description: 'ACA platform: Azure-provided DNS.'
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
      // ---- Outbound: default deny ---------------------------------------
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
            id: nsg.id
          }
          privateEndpointNetworkPolicies: 'Enabled'
        }
      }
    ]
  }
}

output vnetId string = vnet.id
output nsgId string = nsg.id
output infraSubnetId string = resourceId('Microsoft.Network/virtualNetworks/subnets', vnet.name, subnetName)
output privateEndpointSubnetId string = resourceId('Microsoft.Network/virtualNetworks/subnets', vnet.name, privateEndpointSubnetName)
