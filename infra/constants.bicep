// Single source for the PoC's Azure placement. Every template imports from here;
// no other .bicep file may carry a region or resource-group literal
// (tests/test_infra.py::test_region_is_single_sourced enforces this).

@export()
@description('Azure region for every PoC resource.')
var location = 'swedencentral'

@export()
@description('Region suffix for regional NSG service tags (e.g. AzureContainerRegistry.SwedenCentral). Must name the same region as `location`.')
var serviceTagRegion = 'SwedenCentral'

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
