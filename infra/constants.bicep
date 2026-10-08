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
var resourceGroupName = 'rg-lf-agent-poc'

@export()
@description('Tags applied to every PoC resource.')
var tags = {
  project: 'lf-federated-agentic-ai-poc'
  workItem: 'WI-12'
  managedBy: 'bicep'
}
