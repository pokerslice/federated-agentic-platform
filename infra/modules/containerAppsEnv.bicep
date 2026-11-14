// Internal, VNet-injected Container Apps environment (workload profiles,
// Consumption profile only, no zone redundancy). main.bicep deploys it twice
// (WI#24): `cae-fap-agent-poc` on snet-aca-infra will host the gateway app (the tree
// contract allows at most one app with ingress, only there); `cae-fap-sandbox` on
// snet-aca-sandbox hosts only the per-task sandbox jobs (WI#13) and, until then, the
// WI#16 egress probe job. There is no public endpoint: `internal: true` puts ingress on
// an internal load balancer inside the environment's own subnet.
//
// Logs go to Log Analytics through a diagnostic setting (destination
// 'azure-monitor'), not through the 'log-analytics' destination, which needs
// the workspace shared key. No key is ever read, passed or stored. main.bicep sends
// the sandbox environment's logs to their own capped workspace, log-fap-sandbox-console,
// apart from the gateway's and the egress evidence workspaces (WI#16).

import { location, tags } from '../constants.bicep'

@description('Environment name.')
param name string

@description('Resource id of the delegated ACA infrastructure subnet.')
param infraSubnetId string

@description('Resource id of the Log Analytics workspace receiving the environment logs.')
param logAnalyticsWorkspaceId string

@description('Name of the platform-managed infrastructure resource group ACA creates for this environment (it is deleted with the environment).')
param infrastructureResourceGroupName string

resource environment 'Microsoft.App/managedEnvironments@2024-03-01' = {
  name: name
  location: location
  tags: tags
  properties: {
    vnetConfiguration: {
      infrastructureSubnetId: infraSubnetId
      internal: true
    }
    infrastructureResourceGroup: infrastructureResourceGroupName
    workloadProfiles: [
      {
        name: 'Consumption'
        workloadProfileType: 'Consumption'
      }
    ]
    zoneRedundant: false
    appLogsConfiguration: {
      destination: 'azure-monitor'
    }
    peerAuthentication: {
      mtls: {
        enabled: true
      }
    }
  }
}

resource diagnostics 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  name: 'to-log-analytics'
  scope: environment
  properties: {
    workspaceId: logAnalyticsWorkspaceId
    logs: [
      {
        category: 'ContainerAppConsoleLogs'
        enabled: true
      }
      {
        category: 'ContainerAppSystemLogs'
        enabled: true
      }
    ]
  }
}

output id string = environment.id
output name string = environment.name
output defaultDomain string = environment.properties.defaultDomain
output staticIp string = environment.properties.staticIp
