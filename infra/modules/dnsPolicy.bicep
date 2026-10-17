// The VNet's DNS resolver policy (WI#16; WI#19 decision record, "DNS resolver policy linked
// to the VNet"). A VNet takes one policy, and it applies to every resource in the VNet, so
// both ACA environments (and the firewall's own lookups) share it.
//
//   priority 100    Allow  allow-platform  dnsdl-lf-allow      the names below
//   priority 110    Allow  allow-gateway   dnsdl-lf-gateway    the gateway environment's default domain (gatewayDns.bicep)
//   priority 65000  Block  block-all       dnsdl-lf-block-all  `.` (everything else)
//
// `.` is Block from the first deployment and never Alert: Alert permits the query, so an
// Alert window would leave DNS open to whatever runs during it. main.bicep links this
// policy before either environment is created, so nothing in the VNet ever resolves
// outside the allowlist. The break-glass path is a targeted, reviewed Allow entry, never
// `.` set back to Alert.
//
// A rule covers its names' whole subtrees, so every entry is an exact name, or a subtree
// that only we or Microsoft can create names in (the parent rule: never azurecr.io,
// azureedge.net, azurefd.net, trafficmanager.net, cloudapp.azure.com, azurewebsites.net,
// core.windows.net, azmk8s.io or a third-party CDN zone). The one stated exception is
// privatelink.azurecr.io: every registry has a public name under it, and it is safe only
// because the VNet-linked private zone of that name answers for the whole subtree (its link
// keeps the default resolution policy, so there is no fallback to internet resolution).
//
// Not in the list yet, by design: the exact `hcp` names and CNAME-target names the platform
// is seen to resolve. They come from the Block log during the probe job's observation, and
// each is reviewed individually before it is added.
//
// Logs: the DnsResponse category goes to the capped egress evidence workspace
// (log-lf-sandbox-egress). Its only documented table is the resource-specific
// DNSQueryLogs, so the setting asks for it (Dedicated).

import { location, tags } from '../constants.bicep'

@description('DNS resolver policy name.')
param name string

@description('Resource id of the VNet the policy is linked to.')
param vnetId string

@description('Gateway registry name (its login server and regional data endpoint are allowed).')
param gatewayRegistryName string

@description('Sandbox registry name (its login server and regional data endpoint are allowed).')
param sandboxRegistryName string

@description('Resource id of the Log Analytics workspace receiving the policy\'s DNS log.')
param logAnalyticsWorkspaceId string

// login.microsoftonline.com, from environment() (the linter forbids the literal).
var entraLoginHost = replace(replace(environment().authentication.loginEndpoint, 'https://', ''), '/', '')

resource policy 'Microsoft.Network/dnsResolverPolicies@2025-05-01' = {
  name: name
  location: location
  tags: tags
  properties: {}
}

resource allowList 'Microsoft.Network/dnsResolverDomainLists@2025-05-01' = {
  name: 'dnsdl-lf-allow'
  location: location
  tags: tags
  properties: {
    domains: [
      // ACA platform hosts (system images, k8s/CNI binaries); *.data.mcr.microsoft.com is in the first subtree.
      'mcr.microsoft.com.'
      'packages.aks.azure.com.'
      'acs-mirror.azureedge.net.'
      // Entra ID for the gateway's managed identity (the firewall allows them from the gateway subnet only).
      '${entraLoginHost}.'
      'login.microsoft.com.'
      'identity.azure.net.'
      // Each registry's login server and regional data endpoint (exact names; their private endpoints answer).
      '${gatewayRegistryName}.azurecr.io.'
      '${gatewayRegistryName}.${location}.data.azurecr.io.'
      '${sandboxRegistryName}.azurecr.io.'
      '${sandboxRegistryName}.${location}.data.azurecr.io.'
      // The stated exception to the parent rule (see above).
      'privatelink.azurecr.io.'
    ]
  }
}

resource blockList 'Microsoft.Network/dnsResolverDomainLists@2025-05-01' = {
  name: 'dnsdl-lf-block-all'
  location: location
  tags: tags
  properties: {
    domains: [
      '.'
    ]
  }
}

resource allowPlatform 'Microsoft.Network/dnsResolverPolicies/dnsSecurityRules@2025-05-01' = {
  parent: policy
  name: 'allow-platform'
  location: location
  tags: tags
  properties: {
    priority: 100
    action: {
      actionType: 'Allow'
    }
    dnsResolverDomainLists: [
      {
        id: allowList.id
      }
    ]
    dnsSecurityRuleState: 'Enabled'
  }
}

// Rules of one policy are created one at a time.
resource blockAll 'Microsoft.Network/dnsResolverPolicies/dnsSecurityRules@2025-05-01' = {
  parent: policy
  name: 'block-all'
  location: location
  tags: tags
  dependsOn: [
    allowPlatform
  ]
  properties: {
    priority: 65000
    action: {
      actionType: 'Block'
    }
    dnsResolverDomainLists: [
      {
        id: blockList.id
      }
    ]
    dnsSecurityRuleState: 'Enabled'
  }
}

// After both rules: the link puts the policy into force for the whole VNet.
resource vnetLink 'Microsoft.Network/dnsResolverPolicies/virtualNetworkLinks@2025-05-01' = {
  parent: policy
  name: 'vnet-link'
  location: location
  tags: tags
  dependsOn: [
    allowPlatform
    blockAll
  ]
  properties: {
    virtualNetwork: {
      id: vnetId
    }
  }
}

resource diagnostics 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  name: 'to-log-analytics'
  scope: policy
  properties: {
    workspaceId: logAnalyticsWorkspaceId
    logAnalyticsDestinationType: 'Dedicated'
    logs: [
      {
        category: 'DnsResponse'
        enabled: true
      }
    ]
  }
}

output id string = policy.id
output name string = policy.name
