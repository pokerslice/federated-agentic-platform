// VNet + the ACA infrastructure subnet + its NSG (R-EGRESS-GATEWAY, SAD §6).
//
// Egress model: DenyAllOutbound @4096 overrides Azure's default AllowVnetOutBound /
// AllowInternetOutBound, and egress is limited to the gateway path PLUS the ACA
// platform service tags below. The gateway path is intra-subnet: a sandbox job
// reaches the internal-only gateway app through the environment's internal load
// balancer, which lives in this same subnet.
//
// The remaining Allow rules are Azure Container Apps platform dependencies for a
// workload-profiles environment (AzureActiveDirectory, AzureMonitor,
// AzureFrontDoor.FirstParty, MicrosoftContainerRegistry, AzureContainerRegistry.<region>,
// Azure DNS 168.63.129.16). They apply at subnet scope, so task code in a sandbox
// can reach them too, and they are tenant-wide tags: each is an exfiltration
// channel (e.g. ingestion into an attacker-owned App Insights resource, a push to
// an attacker's registry, DNS tunnelling). This NSG alone therefore does NOT give
// R-EGRESS-GATEWAY's gateway-only property on ACA. docs/poc-design.md ("Azure
// runtime", residual risks) records the operator decision: Azure Firewall + UDR +
// FQDN rules + DNS security policy (WI#16), before WI#13 runs any ACA job.

import { serviceTagRegion, location, tags } from '../constants.bicep'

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
      {
        name: 'AllowPlatformAcrPullOutbound'
        properties: {
          description: 'ACA platform: pull sandbox/gateway images from the in-region ACR (managed identity).'
          direction: 'Outbound'
          access: 'Allow'
          priority: 240
          protocol: 'Tcp'
          sourceAddressPrefix: infraSubnetPrefix
          sourcePortRange: '*'
          destinationAddressPrefix: 'AzureContainerRegistry.${serviceTagRegion}'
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
    ]
  }
}

output vnetId string = vnet.id
output nsgId string = nsg.id
output infraSubnetId string = resourceId('Microsoft.Network/virtualNetworks/subnets', vnet.name, subnetName)
