// VNet flow log on snet-aca-sandbox (WI#16). main.bicep deploys this module into the
// subscription's existing Network Watcher resource group: a region takes one Network
// Watcher, NetworkWatcher_<region> already exists in NetworkWatcherRG, and a flow log is
// its child resource. This is the only deployment outside the PoC resource group, and it
// declares nothing but the flow log (tests/test_infra.py::_check_placement). The flow log
// writes to the PoC's own storage account (flowLogStorage.bicep) in the PoC region.
//
// `az group delete -n rg-fap-agent-poc` does NOT remove it: teardown deletes it explicitly
// (docs/poc-design.md, "Azure runtime"; infra/deploy.sh).
//
// Caveat (docs/poc-design.md): Microsoft lists Azure Container Apps among the services that
// do not support VNet flow logs. Whether this flow log records the sandbox subnet's
// NSG-dropped flows is a first-deploy acceptance check, not an assumption.

import { location, tags, networkWatcherName } from '../constants.bicep'

@description('Flow log name.')
param name string

@description('Resource id of the subnet whose flows are logged (snet-aca-sandbox).')
param targetSubnetId string

@description('Resource id of the storage account the flow log writes to.')
param storageAccountId string

@description('Days the flow log keeps its blobs.')
@minValue(1)
param retentionDays int = 30

resource networkWatcher 'Microsoft.Network/networkWatchers@2024-05-01' existing = {
  name: networkWatcherName
}

resource flowLog 'Microsoft.Network/networkWatchers/flowLogs@2024-05-01' = {
  parent: networkWatcher
  name: name
  location: location
  tags: tags
  properties: {
    targetResourceId: targetSubnetId
    storageId: storageAccountId
    enabled: true
    // Version 2 as in Microsoft's template reference for a VNet target; no page states the
    // required value, so the written records' version is a first-deploy check.
    format: {
      type: 'JSON'
      version: 2
    }
    retentionPolicy: {
      days: retentionDays
      enabled: true
    }
  }
}
