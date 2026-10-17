// Storage account for the VNet flow logs (WI#16). Raw flow logs land here, not in a Log
// Analytics workspace, so they are not subject to a daily cap and stay as evidence when a
// workspace cap trips.
//
// Pins (docs/poc-design.md, "Azure runtime"):
//  - no shared key: `allowSharedKeyAccess: false`, and OAuth is the default for the portal.
//    Network Watcher tries a key first and falls back to a token (its FAQ), so no key is
//    ever needed;
//  - network: `publicNetworkAccess: 'Enabled'` with a network ACL that denies everything
//    (no IP or VNet rule) except Azure's trusted services. That is the access path Network
//    Watcher documents for a storage account behind a firewall. `Disabled` would also shut
//    out the trusted-service exception (unverified that flow logs survive it), so it is not
//    used; a private endpoint is not needed because nothing in the VNet reads this account;
//  - TLS 1.2 minimum, HTTPS only, no anonymous blob access, no cross-tenant replication,
//    copies only within the Entra tenant, no SFTP or local users;
//  - Standard_LRS StorageV2 (flow logs need a standard account in the VNet's region).

import { location, tags } from '../constants.bicep'

@description('Storage account name (globally unique, 3-24 lowercase alphanumerics).')
@minLength(3)
@maxLength(24)
param name string

resource storage 'Microsoft.Storage/storageAccounts@2024-01-01' = {
  name: name
  location: location
  tags: tags
  kind: 'StorageV2'
  sku: {
    name: 'Standard_LRS'
  }
  properties: {
    accessTier: 'Hot'
    allowSharedKeyAccess: false
    defaultToOAuthAuthentication: true
    publicNetworkAccess: 'Enabled'
    networkAcls: {
      defaultAction: 'Deny'
      bypass: 'AzureServices'
      ipRules: []
      virtualNetworkRules: []
    }
    minimumTlsVersion: 'TLS1_2'
    supportsHttpsTrafficOnly: true
    allowBlobPublicAccess: false
    allowCrossTenantReplication: false
    allowedCopyScope: 'AAD'
    isLocalUserEnabled: false
    isSftpEnabled: false
  }
}

output id string = storage.id
output name string = storage.name
