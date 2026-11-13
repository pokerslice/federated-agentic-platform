// VNet + six subnets (R-EGRESS-GATEWAY, SAD §6; WI#24, firewall subnets and routes WI#16,
// push host WI#27):
//
//   snet-aca-infra                 the gateway's ACA environment          nsg-fap-aca-infra          rt-fap-aca-infra
//   snet-private-endpoints         the two registries' private endpoints  nsg-fap-private-endpoints  -
//   snet-aca-sandbox               the sandbox jobs' ACA environment      nsg-fap-aca-sandbox        rt-fap-aca-sandbox
//   AzureFirewallSubnet            the firewall's data plane              -                          -
//   AzureFirewallManagementSubnet  the firewall's management (Basic SKU)  -                          -
//   snet-build                     the push host VM (WI#27)               nsg-fap-build              rt-fap-build
//
// One NSG per non-firewall subnet: every rule is written against subnet prefixes or /32s,
// and no subnet may inherit another's allowances. DenyAllOutbound / DenyAllInbound @4096
// override Azure's default AllowVnet*/AllowInternetOutBound/AllowAzureLoadBalancer rules.
// Azure Firewall's two subnets carry no NSG and no route table, by design (pinned). On
// AzureFirewallManagementSubnet, Microsoft's management-NIC page (retrieved 2026-10-17) says
// the service associates a system route table, the only route allowed is a default route to
// the Internet, and customer route tables should be avoided as they can disrupt the service;
// on AzureFirewallSubnet one would only redirect the firewall's own egress.
//
// Route tables (WI#16; snet-build WI#27). Each ACA subnet and snet-build has its own: 0.0.0.0/0 to the firewall's private
// IP, gateway (BGP) route propagation off, plus a /32 VnetLocal route to each of that
// subnet's own registry endpoint IPs. The /32s keep image pulls on the private endpoint:
// with private-endpoint network policies Enabled, a route wider than /32 that covers an
// endpoint could override its /32 system route and hairpin pulls through the firewall
// (WI#17), so no route wider than /32 covers an endpoint except the default route, which
// the /32s beat. Traffic to the gateway (VNet range) keeps the VNet system route, which is
// more specific than 0.0.0.0/0, so it never passes the firewall.
//
// Sandbox NSG. Task code runs here, so it gets only what the jobs need: its own subnet
// (ACA requires it), the gateway (the gateway environment's static IP /32 on 443 once the
// operator's second deployment pass sets it; until then the gateway subnet's prefix), the
// sandbox registry's private endpoint (two /32s on 443), the two ACA platform image tags
// (MicrosoftContainerRegistry, AzureFrontDoor.FirstParty) and a documentary rule for Azure
// DNS on 53. It has NO AzureActiveDirectory, AzureMonitor, Internet or AzureCloud rule:
// sandbox images are pulled anonymously from their own registry, so the subnet needs no
// Entra egress. The two tag rules stay as WI#24 left them (WI#19 decision record): with
// WI#16 they are the first of two layers. The NSG checks the real destination IP before the
// route hands the flow to the firewall, so only those two tags' addresses ever reach it, and
// the firewall then allows only the four platform FQDNs by SNI. Dropping the tag rules would
// not route those flows to the firewall: DenyAllOutbound would drop them first. They are
// pinned exactly and never widened to Internet.
//
// Host-local addresses are NOT governed by these rules. Azure NSGs do not filter
// 168.63.129.16 (Azure DNS, wireserver) or 169.254.169.254 (IMDS) unless a rule names the
// AzurePlatformDNS, AzurePlatformIMDS or AzurePlatformLKM service tag, and the wireserver
// ports are never filtered. So the DNS rules below only document the intended flow: they
// do not limit DNS to port 53, and DenyAllOutbound does not block IMDS or the wireserver.
// DEFERRED: WI#32 - explicit Deny rules for AzurePlatformIMDS/AzurePlatformLKM on the sandbox
// NSG, a reviewed follow-up to WI#16's baseline probe observation (docs/poc-design.md,
// residual risks). The wireserver (168.63.129.16:80/32526) stays reachable either way.
// KMS (AzurePlatformLKM, TCP 1688): Microsoft's NSG overview says the platform's KMS rule is
// disabled under a 0.0.0.0/0 default route (rt-fap-aca-sandbox sets one); then no NSG rule here
// allows it and the firewall has no rule for it. Unproven on ACA nodes until the first deploy.
//
// Gateway NSG. Unchanged egress: intra-subnet, the gateway registry's private endpoint,
// and the ACA platform tags, including the tenant-wide AzureActiveDirectory and
// AzureMonitor. Since WI#16 those flows go through the firewall, which allows the gateway
// subnet only the platform and Entra FQDNs (no Azure Monitor FQDN). Inbound it additionally
// accepts the sandbox subnet on TCP 443 at the gateway destination only.
//
// Private-endpoint NSG. Inbound only: snet-aca-infra to the gateway registry endpoint's
// two IPs, snet-aca-sandbox to the sandbox registry endpoint's two IPs and (WI#27)
// snet-build to all four (the push host pushes to both registries), 443 each; nothing else
// in or out. The private-endpoint subnet enforces NSGs because its
// private-endpoint network policies are Enabled. A private endpoint someone creates in
// that subnet outside this template stays unreachable. No AzureContainerRegistry or
// Storage service tag is allowed anywhere: either would open every tenant's registries
// or storage accounts in the region.
//
// Build NSG (WI#27). The push host VM: no inbound rule at all (DenyAllInbound overrides
// AllowVnetInBound and AllowAzureLoadBalancerInBound; the operator reaches the VM with
// `az vm run-command`, which travels through the VM agent and the host, never inbound). Out:
// both registries' private endpoints (four /32s on 443), a documentary Azure DNS rule, and
// HTTPS to the build sources' address ranges only (fix round 1, S-M3; no Internet rule): MCR
// through the two service tags the ACA subnets use for it (MicrosoftContainerRegistry,
// AzureFrontDoor.FirstParty), packages.microsoft.com through AzureFrontDoor.Frontend, and
// files.pythonhosted.org through Fastly's 151.101.0.0/16 (no service tag exists for it; the
// range is the one it resolved to and Fastly publishes, read 2026-10-18: if PyPI moves, builds
// fail closed and the range is re-pinned in review). These rules are the NSG half of the build
// egress only: the subnet's route table sends 0.0.0.0/0 to the firewall (BGP propagation off),
// whose `build-host` collection admits exactly the build FQDNs by SNI and denies the rest. The
// NSG checks the real destination address, so an allowed SNI sent to an address outside these
// ranges is dropped here; inside them (shared Microsoft and Fastly front ends) the SNI vs
// destination question of WI#16 remains (docs/poc-design.md, push host residuals).
//
// The platform tags that remain on both ACA subnets are tenant-wide, so these NSGs alone
// do NOT give R-EGRESS-GATEWAY's gateway-only property on ACA. WI#16 adds the second layer
// the operator chose (docs/poc-design.md, "Azure runtime" and the WI#19 decision record):
// the route tables here, Azure Firewall with per-subnet FQDN rules (firewall.bicep) and the
// VNet's DNS resolver policy (dnsPolicy.bicep).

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

@description('Push host subnet name (WI#27).')
param buildSubnetName string

@description('Push host subnet prefix (WI#27).')
param buildSubnetPrefix string

@description('Push host subnet NSG name (WI#27).')
param buildNsgName string

@description('Push host subnet route table name (WI#27).')
param buildRouteTableName string

@description('Gateway ACA subnet route table name.')
param routeTableName string

@description('Sandbox ACA subnet route table name.')
param sandboxRouteTableName string

@description('AzureFirewallSubnet prefix (/26; the firewall requires that name and size).')
param firewallSubnetPrefix string

@description('AzureFirewallManagementSubnet prefix (/26; the Basic SKU requires a management subnet).')
param firewallManagementSubnetPrefix string

@description('The firewall\'s private IP (the first usable address of AzureFirewallSubnet): next hop of both ACA subnets\' default route.')
param firewallPrivateIp string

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
      // ---- Private-endpoint inbound (WI#27): push host -> both registries' endpoints
      {
        name: 'AllowBuildAcrRegistryEndpointInbound'
        properties: {
          description: 'Image pushes: build subnet -> gateway registry private endpoint login-server IP, 443 only.'
          direction: 'Inbound'
          access: 'Allow'
          priority: 140
          protocol: 'Tcp'
          sourceAddressPrefix: buildSubnetPrefix
          sourcePortRange: '*'
          destinationAddressPrefix: registryEndpointIp
          destinationPortRange: '443'
        }
      }
      {
        name: 'AllowBuildAcrDataEndpointInbound'
        properties: {
          description: 'Image pushes: build subnet -> gateway registry private endpoint data-endpoint IP, 443 only.'
          direction: 'Inbound'
          access: 'Allow'
          priority: 141
          protocol: 'Tcp'
          sourceAddressPrefix: buildSubnetPrefix
          sourcePortRange: '*'
          destinationAddressPrefix: registryDataEndpointIp
          destinationPortRange: '443'
        }
      }
      {
        name: 'AllowBuildSandboxAcrRegistryEndpointInbound'
        properties: {
          description: 'Image pushes: build subnet -> sandbox registry private endpoint login-server IP, 443 only.'
          direction: 'Inbound'
          access: 'Allow'
          priority: 142
          protocol: 'Tcp'
          sourceAddressPrefix: buildSubnetPrefix
          sourcePortRange: '*'
          destinationAddressPrefix: sandboxRegistryEndpointIp
          destinationPortRange: '443'
        }
      }
      {
        name: 'AllowBuildSandboxAcrDataEndpointInbound'
        properties: {
          description: 'Image pushes: build subnet -> sandbox registry private endpoint data-endpoint IP, 443 only.'
          direction: 'Inbound'
          access: 'Allow'
          priority: 143
          protocol: 'Tcp'
          sourceAddressPrefix: buildSubnetPrefix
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

// ---- Build NSG (WI#27): the push host --------------------------------------
resource buildNsg 'Microsoft.Network/networkSecurityGroups@2024-05-01' = {
  name: buildNsgName
  location: location
  tags: tags
  properties: {
    securityRules: [
      // ---- Build inbound: nothing (run-command reaches the VM through its agent)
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
      // ---- Build outbound: pushes via both registries' private endpoints
      {
        name: 'AllowBuildAcrRegistryEndpointOutbound'
        properties: {
          description: 'Image pushes: build subnet -> gateway registry private endpoint login-server IP, 443 only.'
          direction: 'Outbound'
          access: 'Allow'
          priority: 150
          protocol: 'Tcp'
          sourceAddressPrefix: buildSubnetPrefix
          sourcePortRange: '*'
          destinationAddressPrefix: registryEndpointIp
          destinationPortRange: '443'
        }
      }
      {
        name: 'AllowBuildAcrDataEndpointOutbound'
        properties: {
          description: 'Image pushes: build subnet -> gateway registry private endpoint data-endpoint IP, 443 only.'
          direction: 'Outbound'
          access: 'Allow'
          priority: 151
          protocol: 'Tcp'
          sourceAddressPrefix: buildSubnetPrefix
          sourcePortRange: '*'
          destinationAddressPrefix: registryDataEndpointIp
          destinationPortRange: '443'
        }
      }
      {
        name: 'AllowBuildSandboxAcrRegistryEndpointOutbound'
        properties: {
          description: 'Image pushes: build subnet -> sandbox registry private endpoint login-server IP, 443 only.'
          direction: 'Outbound'
          access: 'Allow'
          priority: 152
          protocol: 'Tcp'
          sourceAddressPrefix: buildSubnetPrefix
          sourcePortRange: '*'
          destinationAddressPrefix: sandboxRegistryEndpointIp
          destinationPortRange: '443'
        }
      }
      {
        name: 'AllowBuildSandboxAcrDataEndpointOutbound'
        properties: {
          description: 'Image pushes: build subnet -> sandbox registry private endpoint data-endpoint IP, 443 only.'
          direction: 'Outbound'
          access: 'Allow'
          priority: 153
          protocol: 'Tcp'
          sourceAddressPrefix: buildSubnetPrefix
          sourcePortRange: '*'
          destinationAddressPrefix: sandboxRegistryDataEndpointIp
          destinationPortRange: '443'
        }
      }
      // ---- Build outbound: DNS (documentary), then HTTPS to the build sources' address ranges only;
      // the route table hands these flows to the firewall, which admits only the build-host FQDNs by SNI
      {
        name: 'AllowBuildAzureDnsOutbound'
        properties: {
          description: 'Azure DNS. Documentary: NSGs do not filter 168.63.129.16 without the AzurePlatformDNS tag.'
          direction: 'Outbound'
          access: 'Allow'
          priority: 200
          protocol: '*'
          sourceAddressPrefix: buildSubnetPrefix
          sourcePortRange: '*'
          destinationAddressPrefix: '168.63.129.16'
          destinationPortRange: '53'
        }
      }
      {
        name: 'AllowBuildMcrOutbound'
        properties: {
          description: 'Build egress: MCR (base images), 443 only; then the firewall build-host FQDN rule.'
          direction: 'Outbound'
          access: 'Allow'
          priority: 300
          protocol: 'Tcp'
          sourceAddressPrefix: buildSubnetPrefix
          sourcePortRange: '*'
          destinationAddressPrefix: 'MicrosoftContainerRegistry'
          destinationPortRange: '443'
        }
      }
      {
        name: 'AllowBuildMcrFrontDoorOutbound'
        properties: {
          description: 'Build egress: MCR front end (AzureFrontDoor.FirstParty), 443 only; then the firewall build-host FQDN rule.'
          direction: 'Outbound'
          access: 'Allow'
          priority: 301
          protocol: 'Tcp'
          sourceAddressPrefix: buildSubnetPrefix
          sourcePortRange: '*'
          destinationAddressPrefix: 'AzureFrontDoor.FirstParty'
          destinationPortRange: '443'
        }
      }
      {
        name: 'AllowBuildPackagesOutbound'
        properties: {
          description: 'Build egress: packages.microsoft.com (AzureFrontDoor.Frontend), 443 only; then the firewall build-host FQDN rule.'
          direction: 'Outbound'
          access: 'Allow'
          priority: 302
          protocol: 'Tcp'
          sourceAddressPrefix: buildSubnetPrefix
          sourcePortRange: '*'
          destinationAddressPrefix: 'AzureFrontDoor.Frontend'
          destinationPortRange: '443'
        }
      }
      {
        name: 'AllowBuildPythonFilesOutbound'
        properties: {
          description: 'Build egress: files.pythonhosted.org (Fastly 151.101.0.0/16), 443 only; then the firewall build-host FQDN rule.'
          direction: 'Outbound'
          access: 'Allow'
          priority: 303
          protocol: 'Tcp'
          sourceAddressPrefix: buildSubnetPrefix
          sourcePortRange: '*'
          destinationAddressPrefix: '151.101.0.0/16'
          destinationPortRange: '443'
        }
      }
      // ---- Build outbound: default deny --------------------------------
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

// ---- Route tables (WI#16): one per ACA subnet, and snet-build's (WI#27) -----
resource routeTable 'Microsoft.Network/routeTables@2024-05-01' = {
  name: routeTableName
  location: location
  tags: tags
  properties: {
    disableBgpRoutePropagation: true
    routes: [
      {
        name: 'default-to-firewall'
        properties: {
          addressPrefix: '0.0.0.0/0'
          nextHopType: 'VirtualAppliance'
          nextHopIpAddress: firewallPrivateIp
        }
      }
      {
        name: 'registry-endpoint-direct'
        properties: {
          addressPrefix: '${registryEndpointIp}/32'
          nextHopType: 'VnetLocal'
        }
      }
      {
        name: 'registry-data-endpoint-direct'
        properties: {
          addressPrefix: '${registryDataEndpointIp}/32'
          nextHopType: 'VnetLocal'
        }
      }
    ]
  }
}

resource sandboxRouteTable 'Microsoft.Network/routeTables@2024-05-01' = {
  name: sandboxRouteTableName
  location: location
  tags: tags
  properties: {
    disableBgpRoutePropagation: true
    routes: [
      {
        name: 'default-to-firewall'
        properties: {
          addressPrefix: '0.0.0.0/0'
          nextHopType: 'VirtualAppliance'
          nextHopIpAddress: firewallPrivateIp
        }
      }
      {
        name: 'registry-endpoint-direct'
        properties: {
          addressPrefix: '${sandboxRegistryEndpointIp}/32'
          nextHopType: 'VnetLocal'
        }
      }
      {
        name: 'registry-data-endpoint-direct'
        properties: {
          addressPrefix: '${sandboxRegistryDataEndpointIp}/32'
          nextHopType: 'VnetLocal'
        }
      }
    ]
  }
}

// The push host's (WI#27): the default route to the firewall and /32 VnetLocal routes to all
// four registry endpoint IPs, so pushes stay on the private endpoints.
resource buildRouteTable 'Microsoft.Network/routeTables@2024-05-01' = {
  name: buildRouteTableName
  location: location
  tags: tags
  properties: {
    disableBgpRoutePropagation: true
    routes: [
      {
        name: 'default-to-firewall'
        properties: {
          addressPrefix: '0.0.0.0/0'
          nextHopType: 'VirtualAppliance'
          nextHopIpAddress: firewallPrivateIp
        }
      }
      {
        name: 'registry-endpoint-direct'
        properties: {
          addressPrefix: '${registryEndpointIp}/32'
          nextHopType: 'VnetLocal'
        }
      }
      {
        name: 'registry-data-endpoint-direct'
        properties: {
          addressPrefix: '${registryDataEndpointIp}/32'
          nextHopType: 'VnetLocal'
        }
      }
      {
        name: 'sandbox-registry-endpoint-direct'
        properties: {
          addressPrefix: '${sandboxRegistryEndpointIp}/32'
          nextHopType: 'VnetLocal'
        }
      }
      {
        name: 'sandbox-registry-data-endpoint-direct'
        properties: {
          addressPrefix: '${sandboxRegistryDataEndpointIp}/32'
          nextHopType: 'VnetLocal'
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
          routeTable: {
            id: routeTable.id
          }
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
          routeTable: {
            id: sandboxRouteTable.id
          }
        }
      }
      {
        // Azure Firewall's data plane. No NSG and no route table.
        name: 'AzureFirewallSubnet'
        properties: {
          addressPrefix: firewallSubnetPrefix
        }
      }
      {
        // Azure Firewall Basic's management traffic. No NSG and no route table.
        name: 'AzureFirewallManagementSubnet'
        properties: {
          addressPrefix: firewallManagementSubnetPrefix
        }
      }
      {
        // The push host VM (WI#27). No delegation; its own NSG and route table. No default
        // outbound access (fix round 1, S-L3): the VM never gets Azure's implicit public SNAT
        // address, so its only way out is the route to the firewall.
        name: buildSubnetName
        properties: {
          addressPrefix: buildSubnetPrefix
          defaultOutboundAccess: false
          networkSecurityGroup: {
            id: buildNsg.id
          }
          routeTable: {
            id: buildRouteTable.id
          }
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
output firewallSubnetId string = resourceId('Microsoft.Network/virtualNetworks/subnets', vnet.name, 'AzureFirewallSubnet')
output buildSubnetId string = resourceId('Microsoft.Network/virtualNetworks/subnets', vnet.name, buildSubnetName)
output firewallManagementSubnetId string = resourceId('Microsoft.Network/virtualNetworks/subnets', vnet.name, 'AzureFirewallManagementSubnet')
