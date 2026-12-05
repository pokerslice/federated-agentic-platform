// The push host (WI#27): the one machine that can write to the two private registries. Both
// registries have public network access Disabled and bypass None (WI#17, WI#24), so nothing
// outside the VNet can push; this small VM in snet-build pushes through their private
// endpoints with the push identity (AcrPush, acr.bicep), the only identity attached to it.
//
//   - No public IP: the NIC has one private IP configuration in snet-build and nothing else.
//     There is no inbound rule on nsg-fap-build at all; the operator drives the VM with
//     `az vm run-command invoke`, which reaches it through the VM agent (an operator-gated ARM
//     call, like a deployment), never through an inbound port. No SSH ingress, no Bastion.
//   - No password: password authentication is disabled. Azure requires one credential on a
//     Linux VM, so it gets an SSH public key passed at deploy time (`sshPublicKey`, from the
//     operator's FAP_POC_PUSH_HOST_SSH_PUBLIC_KEY via infra/deploy.sh); no key material is in
//     the repository, and with no inbound path the key cannot be used from anywhere.
//   - Size Standard_D2als_v6 (2 vCPU, 4 GiB, x64, NVMe disk controller only). The B-series
//     sizes the story priced (B1s/B2s) are restricted for this subscription in the region
//     (`az vm list-skus`: NotAvailableForSubscription, read 2026-10-18; the region offers
//     them in general), and the newer B-series families (Basv2, Bsv2) have a zero core quota
//     on it (what-if preflight QuotaExceeded, 2026-10-17), while this size is accepted. Moving
//     to a B-series size after a quota grant is a one-line, reviewed re-pin.
//   - First boot (fix round 1, S-M1): cloud-init customData from ../push-host/cloud-init.yaml
//     installs the container engine, turns BuildKit's network-host entitlement off and
//     drops container traffic to the instance metadata service and the wireserver on every
//     Docker start (DOCKER-USER), so no build step can fetch the push identity's token. The
//     tree contract pins the file's exact bytes. customData is readable by anyone who can
//     read the VM model, so the file holds no secret. Azure does not change customData on an
//     existing VM, and a reimage reruns the customData recorded at creation: an edited
//     cloud-init reaches the push host only by `az vm delete` (the OS disk and the NIC go with
//     it) and a new deployment (fix round 2, reviewer N2).
//   - Trusted Launch (Secure Boot and vTPM on) and encryption at host (the OS disk and its
//     caches are encrypted on the host). The size supports both (read-only `az vm list-skus`,
//     swedencentral, 2026-10-17); encryption at host needs the subscription feature
//     Microsoft.Compute/EncryptionAtHost registered first (deploy.sh checks it before --apply).
//   - The OS image is pinned by version: Azure Linux 3 Gen2 3.20260923.01 (read-only
//     `az vm image show`, swedencentral, 2026-10-17: TrustedLaunchSupported, x64). Its package
//     repository is packages.microsoft.com, which the firewall's build-host collection admits.
//   - Egress: snet-build routes 0.0.0.0/0 to the firewall (network.bicep); its build-host
//     collection admits MCR and the package indexes only, from snet-build only (firewall.bicep).
//
// Cost: the operator keeps the VM deallocated except while a build runs (docs/poc-design.md,
// push runbook). Deallocated, only the Standard SSD OS disk bills (a few USD a month). There
// is NO auto-shutdown: a VM forgotten in the running state costs roughly USD 60-70 a month
// (estimate). An auto-shutdown schedule (Microsoft.DevTestLab/schedules) was not added: that
// resource provider is not registered on the subscription (read 2026-10-18), and registering
// it is an operator decision.

import { location, tags } from '../constants.bicep'

@description('VM name (also its computer name).')
param name string

@description('Resource id of snet-build, the subnet the VM\'s only NIC is placed in.')
param subnetId string

@description('Name of the user-assigned managed identity (in this resource group) attached to the VM: the push identity.')
param identityName string

@description('Admin user name (a local account whose only credential is the SSH key below).')
param adminUsername string

@description('SSH public key (OpenSSH one-line form) for the admin user. Not a secret; it exists only because Azure requires a credential on a Linux VM.')
param sshPublicKey string

resource identity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' existing = {
  name: identityName
}

resource nic 'Microsoft.Network/networkInterfaces@2024-05-01' = {
  name: 'nic-${name}'
  location: location
  tags: tags
  properties: {
    ipConfigurations: [
      {
        name: 'ipconfig'
        properties: {
          subnet: {
            id: subnetId
          }
          privateIPAllocationMethod: 'Dynamic'
        }
      }
    ]
  }
}

resource vm 'Microsoft.Compute/virtualMachines@2024-07-01' = {
  name: name
  location: location
  tags: tags
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: {
      '${identity.id}': {}
    }
  }
  properties: {
    hardwareProfile: {
      vmSize: 'Standard_D2als_v6'
    }
    storageProfile: {
      // The size has an NVMe disk controller only (the image supports SCSI and NVMe).
      diskControllerType: 'NVMe'
      imageReference: {
        publisher: 'MicrosoftCBLMariner'
        offer: 'azure-linux-3'
        sku: 'azure-linux-3-gen2'
        version: '3.20260923.01'
      }
      osDisk: {
        createOption: 'FromImage'
        caching: 'ReadWrite'
        deleteOption: 'Delete'
        managedDisk: {
          storageAccountType: 'StandardSSD_LRS'
        }
      }
    }
    osProfile: {
      computerName: name
      adminUsername: adminUsername
      linuxConfiguration: {
        disablePasswordAuthentication: true
        provisionVMAgent: true
        ssh: {
          publicKeys: [
            {
              path: '/home/${adminUsername}/.ssh/authorized_keys'
              keyData: sshPublicKey
            }
          ]
        }
      }
      // run-command is a VM extension, so extension operations stay allowed.
      allowExtensionOperations: true
      // First-boot configuration (S-M1); not secret, readable by anyone who can read the VM.
      customData: loadFileAsBase64('../push-host/cloud-init.yaml')
    }
    securityProfile: {
      securityType: 'TrustedLaunch'
      uefiSettings: {
        secureBootEnabled: true
        vTpmEnabled: true
      }
      encryptionAtHost: true
    }
    networkProfile: {
      networkInterfaces: [
        {
          id: nic.id
          properties: {
            deleteOption: 'Delete'
          }
        }
      ]
    }
  }
}

output name string = vm.name
