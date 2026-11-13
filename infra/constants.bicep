// Single source for the PoC's Azure placement. Every template imports from here;
// no other .bicep file may carry a region or resource-group literal
// (tests/test_infra.py::test_region_is_single_sourced enforces this).

@export()
@description('Azure region for every PoC resource.')
var location = 'swedencentral'

@export()
@description('Location ARM requires for global resources. Only private DNS zones and their VNet links use it (tests/test_infra.py::_check_placement); it is not a region and holds no data.')
var globalLocation = 'global'

@export()
@description('The one resource group that holds every PoC resource.')
var resourceGroupName = 'rg-fap-agent-poc'

@export()
@description('Tags applied to every PoC resource.')
var tags = {
  project: 'federated-agentic-platform-poc'
  workItem: 'WI-12'
  managedBy: 'bicep'
}

// WI#16: the subscription's one Network Watcher per region already exists in the shared
// NetworkWatcherRG (read-only `az network watcher list`, 2026-10-15), and a region takes only
// one. VNet flow logs are children of it, so the flow-log module is the one deployment placed
// outside resourceGroupName (tests/test_infra.py::_check_placement pins that exception).
@export()
@description('Resource group of the subscription\'s existing Network Watcher (flow logs only).')
var networkWatcherResourceGroupName = 'NetworkWatcherRG'

@export()
@description('Name of the subscription\'s existing Network Watcher in the PoC region (flow logs only).')
var networkWatcherName = 'NetworkWatcher_${location}'
