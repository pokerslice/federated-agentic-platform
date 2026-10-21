// The egress probe job (WI#16; operator exception of 2026-10-10 to "no ACA jobs before WI#16
// and WI#17 have landed"). It is the only job definition this item deploys, in the sandbox
// environment, and exists so the platform's real needs show up in the DNS Block log, the
// firewall log and the flow log (docs/poc-design.md, "Probe job and observation plan").
//
// No agent code and no lookups of its own: a digest-pinned Microsoft base image that sleeps
// and exits. MCR is already reachable through both egress layers; the private registries take
// pushes only from the push host (WI#27), and nothing is pushed yet. No identity block, no secrets, no
// registry credentials (MCR is anonymous), no ingress, no volumes. Manual trigger: the
// operator starts each execution (`az containerapp job start`) on the observation schedule.
//
// The image digest is pinned here, in tests/test_infra.py (PROBE_IMAGE) and, since WI#27, on
// catalogue/images.json (every container image the deployed tree references must be): it is the
// linux/amd64 manifest of mcr.microsoft.com/azurelinux/base/core:3.0, read on 2026-10-15
// (index sha256:7292f2bcf52c3916758f1a45aba6e4dcb93f466027d7786900ea96c2d23c48e2).

import { location, tags } from '../constants.bicep'

@description('Job name.')
param name string

@description('Resource id of the sandbox ACA environment the job runs in.')
param environmentId string

var image = 'mcr.microsoft.com/azurelinux/base/core@sha256:d739e9f630a2e7d5ec02f88b8c5e567b8f44282a98dcb28072be33d859dbaa31'

resource job 'Microsoft.App/jobs@2024-03-01' = {
  name: name
  location: location
  tags: tags
  properties: {
    environmentId: environmentId
    workloadProfileName: 'Consumption'
    configuration: {
      triggerType: 'Manual'
      replicaTimeout: 600
      replicaRetryLimit: 0
      manualTriggerConfig: {
        parallelism: 1
        replicaCompletionCount: 1
      }
    }
    template: {
      containers: [
        {
          name: 'probe'
          image: image
          command: [
            'sleep'
          ]
          args: [
            '120'
          ]
          resources: {
            cpu: json('0.25')
            memory: '0.5Gi'
          }
        }
      ]
    }
  }
}

output name string = job.name
