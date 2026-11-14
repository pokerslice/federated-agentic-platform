// Log Analytics workspace, with an alert on its daily cap. main.bicep deploys it three times
// (WI#16): `log-fap-agent-poc` for the gateway environment, `log-fap-sandbox-egress` for the
// bypass evidence (the firewall log and the DNS resolver policy log), and
// `log-fap-sandbox-console` for the sandbox environment's console and system logs. Task code
// controls its stdout, so its logs get their own cap and cannot blind the other two.
//
// Shared-key (local) auth is disabled: logs arrive through diagnostic settings
// (see containerAppsEnv.bicep), so no workspace key is ever read or passed.
//
// The cap alert is the documented daily-cap rule (docs/poc-design.md, "Azure runtime"):
// a log search alert on the workspace's own `_LogOperation` OverQuota entry. It has no
// action group (a receiver would put an address in the repo), so it notifies no one by
// itself: it fires in Azure Monitor's alert list, and an operator attaches an action group
// outside the templates if they want mail.

import { location, tags } from '../constants.bicep'

@description('Workspace name.')
param name string

@description('Retention in days (30 is the cheapest pay-as-you-go retention).')
@minValue(30)
param retentionInDays int = 30

@description('Daily ingestion cap in GB; caps PoC cost.')
param dailyQuotaGb int = 1

resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: name
  location: location
  tags: tags
  properties: {
    sku: {
      name: 'PerGB2018'
    }
    retentionInDays: retentionInDays
    workspaceCapping: {
      dailyQuotaGb: dailyQuotaGb
    }
    features: {
      disableLocalAuth: true
    }
  }
}

resource capAlert 'Microsoft.Insights/scheduledQueryRules@2023-12-01' = {
  name: 'alert-${name}-daily-cap'
  location: location
  tags: tags
  properties: {
    displayName: 'Daily cap reached: ${name}'
    description: 'The workspace hit its daily ingestion cap; logs are dropped for the rest of the day.'
    severity: 2
    enabled: true
    scopes: [
      workspace.id
    ]
    evaluationFrequency: 'PT5M'
    windowSize: 'PT5M'
    criteria: {
      allOf: [
        {
          query: '_LogOperation | where Category =~ "Ingestion" | where Detail contains "OverQuota"'
          timeAggregation: 'Count'
          operator: 'GreaterThan'
          threshold: 0
          failingPeriods: {
            numberOfEvaluationPeriods: 1
            minFailingPeriodsToAlert: 1
          }
        }
      ]
    }
    autoMitigate: false
  }
}

output id string = workspace.id
output name string = workspace.name
