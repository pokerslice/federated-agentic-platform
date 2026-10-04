// Log Analytics workspace for the ACA environment's logs.
// Shared-key (local) auth is disabled: logs arrive through a diagnostic setting
// (see containerAppsEnv.bicep), so no workspace key is ever read or passed.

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

output id string = workspace.id
output name string = workspace.name
