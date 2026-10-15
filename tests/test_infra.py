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
import copy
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

ROOT = Path(__file__).resolve().parent.parent
INFRA = ROOT / "infra"
CONSTANTS = INFRA / "constants.bicep"
MAIN = INFRA / "main.bicep"
DEPLOY_SH = INFRA / "deploy.sh"
TEMPLATES = sorted(INFRA.rglob("*.bicep"))

SUBSCRIPTION = os.environ.get("LF_POC_SUBSCRIPTION", "development-platfrom-st")
# The operator's second deployment pass (WI#24): the gateway environment's static IP. When
# set, the azure-marked what-if passes it like infra/deploy.sh does.
GATEWAY_STATIC_IP = os.environ.get("LF_POC_GATEWAY_STATIC_IP", "")

# Built-in role: AcrPull. The only role the templates may assign.
ACR_PULL_ROLE_ID = "7f951dda-4ed3-4680-a7ca-43fe172d538d"
PULL_IDENTITY_NAMES = {"id-lf-sandbox-pull", "id-lf-gateway"}

# Every resource declaration in the compiled tree (main + nested modules), by type:
# type -> number of declarations. A type that is not listed (public IP, NAT
# gateway, route table, peering, child subnet or security rule, role definition, container
# app, registry token or scope map, cache rule, credential set, ...) fails, and so does
# another declaration of a listed type (a fourth NSG, a second VNet, a third registry,
# private endpoint or DNS zone, ...). `existing` references are pinned separately.
EXPECTED_TREE_DECLARATIONS = {
    "Microsoft.Resources/resourceGroups": 1,
    "Microsoft.Resources/deployments": 7,
    "Microsoft.OperationalInsights/workspaces": 1,
    # One per subnet (WI#24): gateway, sandbox, private endpoints.
    "Microsoft.Network/networkSecurityGroups": 3,
    "Microsoft.Network/virtualNetworks": 1,
    "Microsoft.ManagedIdentity/userAssignedIdentities": 2,
    # The gateway registry (WI#17) and the anonymous-pull sandbox registry (WI#24).
    "Microsoft.ContainerRegistry/registries": 2,
    "Microsoft.Authorization/roleAssignments": 1,  # one copy loop over the two pull identities
    # The gateway environment and the sandbox environment (WI#24), each with its diagnostic setting.
    "Microsoft.App/managedEnvironments": 2,
    "Microsoft.Insights/diagnosticSettings": 2,
    # Each registry's private link, declared with the registries in acr.bicep.
    "Microsoft.Network/privateEndpoints": 2,
    "Microsoft.Network/privateEndpoints/privateDnsZoneGroups": 2,
    # privatelink.azurecr.io (acr.bicep) and the gateway environment's default domain (gatewayDns.bicep),
    # each with one VNet link; the latter has one wildcard A record.
    "Microsoft.Network/privateDnsZones": 2,
    "Microsoft.Network/privateDnsZones/virtualNetworkLinks": 2,
    "Microsoft.Network/privateDnsZones/A": 1,
}
EXPECTED_TREE_EXISTING = {"Microsoft.ManagedIdentity/userAssignedIdentities": 1}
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
}
# Top-level keys a resource may carry. Anything else (condition, identity, kind, zones,
# extendedLocation, plan, managedBy, subscriptionId, ...) fails: a `condition` could switch
# off the NSG or the diagnostic setting without removing it from the template.
RESOURCE_KEYS = {"type", "apiVersion", "name", "location", "tags", "sku", "properties", "dependsOn",
                 "copy", "existing", "scope", "resourceGroup"}
# Main's deploy-time parameters and their defaults. The NSG rules are written against the
# subnet prefixes, the endpoint IPs derived from privateEndpointSubnetPrefix and the gateway
# destination derived from gatewayStaticIp, so their values are part of the contract (the
# live what-if resolves them). gatewayStaticIp is empty until the operator's second pass.
EXPECTED_MAIN_PARAMS = {"vnetAddressPrefix": "10.40.0.0/16", "infraSubnetPrefix": "10.40.0.0/24",
                        "privateEndpointSubnetPrefix": "10.40.1.0/27", "sandboxSubnetPrefix": "10.40.2.0/26",
                        "gatewayStaticIp": ""}
# The prefix parameters main passes to the network module unchanged.
NETWORK_PREFIX_PARAMS = ("vnetAddressPrefix", "infraSubnetPrefix", "privateEndpointSubnetPrefix", "sandboxSubnetPrefix")
# Main's outputs: what a deployment hands back to the operator (ids, names, client ids, the
# gateway environment's static IP for the second pass; no secret). A new output is a new
# disclosure surface, so the set is pinned.
EXPECTED_MAIN_OUTPUTS = {
    "resourceGroupName", "location", "containerAppsEnvironmentId", "containerAppsEnvironmentDefaultDomain",
    "containerAppsEnvironmentStaticIp", "sandboxContainerAppsEnvironmentId", "infraSubnetId", "sandboxSubnetId",
    "nsgId", "sandboxNsgId", "privateEndpointNsgId", "acrName", "acrLoginServer", "sandboxAcrName",
    "sandboxAcrLoginServer", "logAnalyticsWorkspaceId", "sandboxPullIdentityId", "sandboxPullClientId",
    "gatewayIdentityId", "gatewayClientId",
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
    "Microsoft.OperationalInsights/workspaces": 1,
    "Microsoft.Network/networkSecurityGroups": 3,
    "Microsoft.Network/virtualNetworks": 1,
    "Microsoft.ManagedIdentity/userAssignedIdentities": 2,
    "Microsoft.ContainerRegistry/registries": 2,
    "Microsoft.Authorization/roleAssignments": 2,
    "Microsoft.App/managedEnvironments": 2,
    "Microsoft.Insights/diagnosticSettings": 2,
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

# The NSGs, one per subnet, by the names main passes.
GATEWAY_NSG = "nsg-lf-aca-infra"
SANDBOX_NSG = "nsg-lf-aca-sandbox"
PE_NSG = "nsg-lf-private-endpoints"
# The complete rule set of each NSG, per direction:
#   name -> (access, priority, protocol, source, source port, destination, destination port).
# Placeholders: "<infra>" the gateway subnet prefix, "<sandbox>" the sandbox subnet prefix,
# "<gateway>" the gateway destination (main's gatewayDestinationPrefix: the gateway
# environment's static IP /32 once set, the gateway subnet until then), "<registry-ip>" /
# "<data-ip>" the gateway registry endpoint's two static IPs and "<sandbox-registry-ip>" /
# "<sandbox-data-ip>" the sandbox registry endpoint's (EXPECTED_ENDPOINT_IP_VARS). Any rule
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
# BY NAME wherever they are used (never by position).
ACA_SUBNET_NAME = "snet-aca-infra"
PE_SUBNET_NAME = "snet-private-endpoints"
SANDBOX_SUBNET_NAME = "snet-aca-sandbox"
EXPECTED_SUBNET_NAMES = [ACA_SUBNET_NAME, PE_SUBNET_NAME, SANDBOX_SUBNET_NAME]
# Each subnet's prefix parameter and its own NSG (never shared, never swapped).
SUBNET_PREFIX_PARAMS = {ACA_SUBNET_NAME: "infraSubnetPrefix", PE_SUBNET_NAME: "privateEndpointSubnetPrefix",
                        SANDBOX_SUBNET_NAME: "sandboxSubnetPrefix"}
SUBNET_NSGS = {ACA_SUBNET_NAME: GATEWAY_NSG, PE_SUBNET_NAME: PE_NSG, SANDBOX_SUBNET_NAME: SANDBOX_NSG}
SUBNET_KEYS = {"addressPrefix", "networkSecurityGroup", "delegations"}
VNET_KEYS = {"addressSpace", "subnets"}

# The two ACA environments, by the names main passes: the subnet each is injected into (by
# name) and the platform-managed infrastructure resource group main names for it. The gateway
# environment will host the gateway app (WI#13); at most one app with ingress may exist, and
# only there (MAX_GATEWAY_INGRESS_APPS; WI#13 tightens it to exactly one). The sandbox
# environment hosts only the sandbox jobs (WI#13) and no app with ingress.
GATEWAY_ENV = "cae-lf-agent-poc"
SANDBOX_ENV = "cae-lf-sandbox"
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
    "gateway": ("name", "[format('acrlfagentpoc{0}', variables('suffix'))]", EXPECTED_REGISTRY_PROPERTIES,
                ("registryEndpointIp", "registryDataEndpointIp")),
    "sandbox": ("sandboxName", "[format('acrlfsandbox{0}', variables('suffix'))]", EXPECTED_SANDBOX_REGISTRY_PROPERTIES,
                ("sandboxRegistryEndpointIp", "sandboxRegistryDataEndpointIp")),
}
# The registries' names at deploy time start with these (the what-if tells them apart by name).
REGISTRY_NAME_PREFIXES = {"gateway": "acrlfagentpoc", "sandbox": "acrlfsandbox"}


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
_BUILD_DIR = Path(tempfile.mkdtemp(prefix="lf-bicep-"))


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


@cache
def _build(main: Path) -> tuple[dict, str]:
    """Compile a main.bicep; return (its whole compiled tree, diagnostics text).

    The only way a test gets a compiled template. It refuses anything that is not a
    subscription-scope main.bicep, so a module file can never be compiled and asserted on
    in isolation: properties are judged on the tree main.bicep deploys."""
    if main.name != "main.bicep":
        raise ValueError(f"_build compiles main.bicep trees only, not {main}")
    text, diagnostics = _compile(main)
    tpl = json.loads(text)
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
    template) would deploy content these tests never see."""
    if resource.get("type", "").lower() != "microsoft.resources/deployments":
        return None
    props = resource.get("properties", {})
    assert "templateLink" not in props, (
        f"deployment {resource.get('name')} uses templateLink: its content is not in the compiled tree")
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
        extra = sorted(set(r) - RESOURCE_KEYS)
        assert not extra, f"resource keys drifted: {r.get('name')} sets {extra}"
        assert "resourceGroup" not in r or (deployment is None and _nested(r) is not None), (
            f"resource keys drifted: {r.get('name')} targets resource group {r['resourceGroup']}")
        assert "scope" not in r or r["type"] in (
            "Microsoft.Authorization/roleAssignments", "Microsoft.Insights/diagnosticSettings"), (
            f"resource keys drifted: {r.get('name')} sets a scope")
        assert r.get("apiVersion") == EXPECTED_API_VERSIONS.get(r["type"]), (
            f"apiVersion drifted: {r['type']}@{r.get('apiVersion')}")


def _check_role_assignments(main: dict) -> None:
    """Every role assignment in the tree is AcrPull, scoped to the gateway registry (never the
    anonymous-pull sandbox registry, which carries no role assignment), for exactly the two
    pull identities, looked up in the PoC resource group."""
    assignments = [t for t in _tree(main) if "roleassignments" in t[0].get("type", "").lower()]
    assert len(assignments) == 1, f"expected one role assignment declaration, got {len(assignments)}"
    ra, tpl, deployment = assignments[0]
    assert ra["type"] == "Microsoft.Authorization/roleAssignments" and not ra.get("existing"), ra["type"]
    assert deployment is not None, "role assignment declared at subscription scope"

    # Role: AcrPull, by built-in id.
    assert tpl["variables"]["acrPullRoleId"] == ACR_PULL_ROLE_ID
    p = ra["properties"]
    assert p["roleDefinitionId"] == (
        "[subscriptionResourceId('Microsoft.Authorization/roleDefinitions', variables('acrPullRoleId'))]"
    ), f"role is not AcrPull: {p['roleDefinitionId']}"
    assert p["principalType"] == "ServicePrincipal"
    assert set(p) == {"principalId", "principalType", "roleDefinitionId"}, sorted(p)

    # Scope: the gateway registry declared in the same template, nothing wider or other.
    registries = _registries(main)
    assert registries["gateway"][1] is tpl, "role assignment is not declared with the gateway registry"
    assert ra.get("scope") == "[format('Microsoft.ContainerRegistry/registries/{0}', parameters('name'))]", (
        f"role assignment not scoped to the registry: {ra.get('scope')}")

    # Principals: one assignment per entry of pullIdentityNames, each the principal of
    # the user-assigned identity of that name in this resource group (the lookup carries no
    # scope, resourceGroup or subscriptionId that would point it at a same-named identity elsewhere).
    assert ra.get("copy", {}).get("count") == "[length(parameters('pullIdentityNames'))]", ra.get("copy")
    loop_name = ra["copy"]["name"]
    lookup = [r for r in _resources(tpl) if r.get("existing")]
    assert len(lookup) == 1, "expected one identity lookup"
    (ident,) = lookup
    assert set(ident) == {"copy", "existing", "type", "apiVersion", "name"}, f"identity lookup drifted: {sorted(ident)}"
    assert ident["type"] == "Microsoft.ManagedIdentity/userAssignedIdentities"
    assert ident["name"] == "[parameters('pullIdentityNames')[copyIndex()]]"
    assert ident["copy"]["count"] == "[length(parameters('pullIdentityNames'))]"
    assert p["principalId"] == (
        f"[reference(format('{ident['copy']['name']}[{{0}}]', copyIndex())).principalId]"
    ), f"principal is not the looked-up pull identity: {p['principalId']} ({loop_name})"

    # Resolve pullIdentityNames as main passes it: exactly the two identities that the
    # identities module creates (count pinned).
    passed = deployment["properties"]["parameters"]["pullIdentityNames"]["value"]
    resolved = [_resolve_main_var(main, v) for v in passed]
    assert len(resolved) == len(set(resolved)) == 2, f"AcrPull granted to {resolved}"
    assert set(resolved) == PULL_IDENTITY_NAMES == _created_identity_names(main), resolved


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
    "<gateway>": "[parameters('gatewayDestinationPrefix')]",
    "<registry-ip>": "[parameters('registryEndpointIp')]", "<data-ip>": "[parameters('registryDataEndpointIp')]",
    "<sandbox-registry-ip>": "[parameters('sandboxRegistryEndpointIp')]",
    "<sandbox-data-ip>": "[parameters('sandboxRegistryDataEndpointIp')]",
}


def _check_network(main: dict) -> None:
    """One VNet with exactly three subnets (the delegated gateway subnet, the private-endpoint
    subnet, the delegated sandbox subnet), each bound to its OWN NSG, and each NSG's exact rule
    set, with the values the rule expressions depend on: main's subnet prefixes, its four
    endpoint IPs and its gateway destination (the static IP /32 once set)."""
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

    # The two ACA subnets: pinned keys (no route table, NAT gateway, service endpoints or
    # private-endpoint policy), their own prefix and NSG, delegated to Microsoft.App/environments.
    for subnet in (ACA_SUBNET_NAME, SANDBOX_SUBNET_NAME):
        sp = by_name[subnet]["properties"]
        assert set(sp) == SUBNET_KEYS, f"subnet properties drifted: {subnet}: {sorted(sp)}"
        assert sp["addressPrefix"] == f"[parameters('{SUBNET_PREFIX_PARAMS[subnet]}')]", (
            f"subnet {subnet} prefix drifted: {sp['addressPrefix']}")
        assert sp["networkSecurityGroup"] == nsg_ref[SUBNET_NSGS[subnet]], (
            f"subnet {subnet} NSG drifted: {sp['networkSecurityGroup']}")
        delegated = [d["properties"]["serviceName"] for d in sp["delegations"]]
        assert delegated == ["Microsoft.App/environments"], f"subnet {subnet} delegation drifted: {delegated}"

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
    types = sorted(r["type"] for r in _resources(tpl))
    assert types == sorted(GATEWAY_DNS_TYPES.values()), f"gateway DNS module drifted: {types}"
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


def _check_workspace(main: dict) -> None:
    """Local (shared-key) auth off on the workspace; pay-as-you-go SKU; no other property, so
    publicNetworkAccessForIngestion/Query stay unset (platform default)."""
    law, law_tpl, logs = _tree_one(main, "Microsoft.OperationalInsights/workspaces")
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
    """The only identities are the two user-assigned managed identities, declared together in
    one module that declares nothing else (no federated credential), carrying no properties;
    no resource carries an `identity` block (system-assigned or attached)."""
    for r, _, _ in _tree(main):
        assert "identity" not in r, f"resource carries a managed identity block: {r.get('name')}: {r['identity']}"
    created = [(r, tpl) for r, tpl, _ in _tree(main)
               if r["type"] == "Microsoft.ManagedIdentity/userAssignedIdentities" and not r.get("existing")]
    assert len({id(t) for _, t in created}) == 1, "identities declared in more than one module"
    others = sorted({r["type"] for r in _resources(created[0][1])} - {"Microsoft.ManagedIdentity/userAssignedIdentities"})
    assert not others, f"identities module declares more than identities: {others}"
    for r, _ in created:
        assert set(r) == {"type", "apiVersion", "name", "location", "tags"}, f"identity drifted: {r['name']}: {sorted(r)}"
    assert _created_identity_names(main) == PULL_IDENTITY_NAMES, f"identities drifted: {_created_identity_names(main)}"


def _json_keys(node):
    if isinstance(node, dict):
        for key, value in node.items():
            yield key
            yield from _json_keys(value)
    elif isinstance(node, list):
        for value in node:
            yield from _json_keys(value)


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
    for t in _walk_templates(main):
        for section in ("parameters", "outputs"):
            for name, decl in t.get(section, {}).items():
                assert decl.get("type", "").lower() not in ("securestring", "secureobject"), (
                    f"secure {section[:-1]}: {name}")
                assert not decl.get("metadata", {}).get("__bicep_secure"), f"secure {section[:-1]}: {name}"
        for name in t.get("outputs", {}):
            assert not SECRET_NAME.search(name), f"output {name!r} looks like a credential"
        for r in _resources(t):
            for key in _json_keys(r):
                assert not CREDENTIAL_KEY.search(key), f"credential-shaped property: {key} on {r.get('name')}"
        for section in ("parameters", "variables", "outputs"):
            for key in _json_keys(t.get(section, {})):
                assert not CREDENTIAL_KEY.search(key), f"credential-shaped {section[:-1]}: {key}"


def _check_placement(main: dict) -> None:
    """Data residency on the deployed tree: the one resource group, every module deployed into
    it and nowhere else, no deeper nesting, and every located resource in the PoC region taken
    from the single-sourced constants."""
    location = _const("location")
    assert main.get("variables", {}).get("resourceGroupName") == _const("resourceGroupName"), (
        f"resource group drifted: {main.get('variables', {}).get('resourceGroupName')}")
    for r in _resources(main):
        if r["type"] == "Microsoft.Resources/deployments":
            assert r.get("resourceGroup") == "[variables('resourceGroupName')]", (
                f"module deployed outside the PoC resource group: {r['name']} -> {r.get('resourceGroup')}")
        else:
            assert r["type"] == "Microsoft.Resources/resourceGroups", f"subscription-scope resource: {r['type']}"
            assert r["name"] == "[variables('resourceGroupName')]", f"resource group drifted: {r['name']}"
    for r, _, deployment in _tree(main):
        if deployment is not None:
            assert r["type"] != "Microsoft.Resources/deployments", f"nested deployment {r['name']}"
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


def _check_diag_logs(logs: list[dict], *, resolved: bool) -> None:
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
    assert got == dict.fromkeys(EXPECTED_LOG_CATEGORIES, True), f"diagnostic log categories drifted: {got}"


def _check_diagnostics(main: dict) -> None:
    """One diagnostic setting per environment: on that environment, to the PoC workspace only,
    exactly the expected categories enabled, and no other sink (storage, event hub, partner, metrics)."""
    diags = _tree_all(main, "Microsoft.Insights/diagnosticSettings")
    covered = []
    for diag, tpl, deployment in diags:
        env = _one(tpl, "Microsoft.App/managedEnvironments")
        assert diag.get("scope") == f"[format('Microsoft.App/managedEnvironments/{{0}}', {_expr(env['name'])})]", (
            f"diagnostic setting is not on the environment: {diag.get('scope')}")
        covered.append(_passed_literal(deployment, env["name"]))
        p = diag["properties"]
        assert set(p) == {"workspaceId", "logs"}, f"diagnostic setting sinks drifted: {sorted(p)}"
        _check_diag_logs(p["logs"], resolved=False)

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
    assert sorted(covered) == sorted(ENVIRONMENTS), f"diagnostic settings do not cover each environment once: {covered}"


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
        code = _strip_comments(path.read_text())
        assert not re.search(r"\blist[A-Za-z]*\(", code), f"{path.name}: calls a list*() key/secret function"
        assert "@secure" not in code, f"{path.name}: declares a secure (secret) parameter"
        assert not re.search(r"sharedKey|connectionString|password|accountKey|clientSecret|customerId|"
                             r"instrumentationKey", code, re.I), f"{path.name}: credential-shaped property"


SOURCE_CHECKS = {
    "no_suppression": _check_no_suppression,
    "region_literals": _check_region_literals,
    "source_credentials": _check_source_credentials,
}


# --------------------------------------------------------------------------- build


def test_templates_exist():
    names = {t.relative_to(INFRA).as_posix() for t in TEMPLATES}
    assert {"main.bicep", "constants.bicep", "modules/network.bicep",
            "modules/containerAppsEnv.bicep", "modules/acr.bicep",
            "modules/logAnalytics.bicep", "modules/identities.bicep", "modules/gatewayDns.bicep"} <= names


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


# --------------------------------------------------------------------------- placement


def test_main_is_subscription_scope_and_creates_the_one_rg():
    tpl, _ = _build(MAIN)
    assert "subscriptionDeploymentTemplate" in tpl["$schema"]
    assert tpl["variables"]["resourceGroupName"] == "rg-lf-agent-poc"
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
    has an ACR or Storage tag. Not gateway-only: the remaining platform tags are tenant-wide
    (docs/poc-design.md residual risks; WI#16 closes it)."""
    tpl, _ = _build(MAIN)
    _check_network(tpl)


def test_role_assignments_are_acrpull_on_the_registry_for_the_two_identities_only():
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
        "role_assignments", r"expected one role assignment declaration, got 2"),
    # (b) AcrPull for a third identity (count pinned).
    "b-acrpull-third-identity": (
        "main.bicep", "      gatewayIdentityName\n    ]",
        "      gatewayIdentityName\n      'id-lf-extra'\n    ]",
        "role_assignments", r"AcrPull granted to .*'id-lf-extra'"),
    # (b) AcrPull at resource-group scope instead of the registry.
    "b-acrpull-not-scoped-to-registry": (
        "modules/acr.bicep", "    scope: registry\n", "",
        "role_assignments", r"role assignment not scoped to the registry"),
    # (c) a public IP.
    "c-public-ip": (
        "modules/network.bicep", _APPEND, _PUBLIC_IP,
        "resource_inventory", r"resource types drifted: unexpected \['Microsoft.Network/publicIPAddresses'\]"),
    # (c) a second NSG (allowed type, extra declaration).
    "c-second-nsg": (
        "modules/network.bicep", _APPEND, _SECOND_NSG,
        "resource_inventory", r"resource counts drifted: .*'Microsoft.Network/networkSecurityGroups': 4"),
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
        _Decoy("modules/logAnalytics.bicep"), "  location: location\n", "  location: 'westeurope'\n",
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
        "network", r"nsg-lf-aca-infra Outbound rules drifted: .*'AllowPlatformAcrPullOutbound'"),
    "decoy-network-storage-service-tag-added": (
        _Decoy("modules/network.bicep"), "      // ---- Gateway outbound: default deny",
        "      {\n        name: 'AllowStorageOutbound'\n        properties: {\n"
        "          direction: 'Outbound'\n          access: 'Allow'\n          priority: 250\n"
        "          protocol: 'Tcp'\n          sourceAddressPrefix: infraSubnetPrefix\n          sourcePortRange: '*'\n"
        "          destinationAddressPrefix: 'Storage.SwedenCentral'\n"
        "          destinationPortRange: '443'\n        }\n      }\n      // ---- Gateway outbound: default deny",
        "network", r"nsg-lf-aca-infra Outbound rules drifted: .*'AllowStorageOutbound'"),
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
        "network", r"subnets drifted: \['snet-private-endpoints', 'snet-aca-infra', 'snet-aca-sandbox'\]"),
    "network-subnet-names-swapped": (
        _Edits((("modules/network.bicep", "        name: subnetName\n        properties: {\n          addressPrefix: infraSubnetPrefix\n",
                 "        name: privateEndpointSubnetName\n        properties: {\n          addressPrefix: infraSubnetPrefix\n"),
                ("modules/network.bicep", "        name: privateEndpointSubnetName\n        properties: {\n"
                 "          addressPrefix: privateEndpointSubnetPrefix\n",
                 "        name: subnetName\n        properties: {\n          addressPrefix: privateEndpointSubnetPrefix\n"),
                )), None, None,
        "network", r"subnets drifted: \['snet-private-endpoints', 'snet-aca-infra', 'snet-aca-sandbox'\]"),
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
        "network", r"nsg-lf-aca-infra Outbound rules drifted: .*'AllowAcrExtraEndpointOutbound'"),
    "decoy-network-fourth-subnet": (
        _Decoy("modules/network.bicep"), "          privateEndpointNetworkPolicies: 'Enabled'\n        }\n      }\n",
        "          privateEndpointNetworkPolicies: 'Enabled'\n        }\n      }\n      {\n        name: 'snet-other'\n"
        "        properties: {\n          addressPrefix: '10.40.3.0/27'\n        }\n      }\n",
        "network", r"subnets drifted: \['snet-aca-infra', 'snet-private-endpoints', 'snet-other', 'snet-aca-sandbox'\]"),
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
        "network", r"nsg-lf-aca-sandbox Outbound rules drifted: .*'AllowSandboxGatewayAcrOutbound'"),
    "decoy-network-gateway-reaches-sandbox-registry": (
        _Decoy("modules/network.bicep"), "      // ---- Gateway outbound: ACA platform dependencies",
        (_NSG_OUTBOUND_RULE % ("AllowGatewaySandboxAcrOutbound", 152, "infraSubnetPrefix", "sandboxRegistryEndpointIp"))
        + "      // ---- Gateway outbound: ACA platform dependencies",
        "network", r"nsg-lf-aca-infra Outbound rules drifted: .*'AllowGatewaySandboxAcrOutbound'"),
    "decoy-network-sandbox-gateway-rule-whole-vnet": (
        _Decoy("modules/network.bicep"),
        "          priority: 110\n          protocol: 'Tcp'\n          sourceAddressPrefix: sandboxSubnetPrefix\n"
        "          sourcePortRange: '*'\n          destinationAddressPrefix: gatewayDestinationPrefix\n",
        "          priority: 110\n          protocol: 'Tcp'\n          sourceAddressPrefix: sandboxSubnetPrefix\n"
        "          sourcePortRange: '*'\n          destinationAddressPrefix: vnetAddressPrefix\n",
        "network", r"nsg-lf-aca-sandbox Outbound AllowGatewayOutbound: .*vnetAddressPrefix.* != "),
    "decoy-network-sandbox-gateway-rule-any-port": (
        _Decoy("modules/network.bicep"),
        "          destinationAddressPrefix: gatewayDestinationPrefix\n          destinationPortRange: '443'\n"
        "        }\n      }\n      // ---- Sandbox outbound: anonymous pulls",
        "          destinationAddressPrefix: gatewayDestinationPrefix\n          destinationPortRange: '*'\n"
        "        }\n      }\n      // ---- Sandbox outbound: anonymous pulls",
        "network", r"nsg-lf-aca-sandbox Outbound AllowGatewayOutbound: .*'\*'\) != "),
    "decoy-network-sandbox-dns-any-port": (
        _Decoy("modules/network.bicep"),
        "          sourceAddressPrefix: sandboxSubnetPrefix\n          sourcePortRange: '*'\n"
        "          destinationAddressPrefix: '168.63.129.16'\n          destinationPortRange: '53'",
        "          sourceAddressPrefix: sandboxSubnetPrefix\n          sourcePortRange: '*'\n"
        "          destinationAddressPrefix: '168.63.129.16'\n          destinationPortRange: '*'",
        "network", r"nsg-lf-aca-sandbox Outbound AllowSandboxAzureDnsOutbound: .*'168\.63\.129\.16', '\*'\) != "),
    "decoy-network-gateway-inbound-from-whole-vnet": (
        _Decoy("modules/network.bicep"),
        "          priority: 140\n          protocol: 'Tcp'\n          sourceAddressPrefix: sandboxSubnetPrefix\n",
        "          priority: 140\n          protocol: 'Tcp'\n          sourceAddressPrefix: vnetAddressPrefix\n",
        "network", r"nsg-lf-aca-infra Inbound AllowSandboxToGatewayInbound: .*vnetAddressPrefix.* != "),
    "decoy-network-pe-nsg-outbound-allowed": (
        _Decoy("modules/network.bicep"), "      // ---- Private-endpoint: default deny, both directions",
        (_NSG_OUTBOUND_RULE % ("AllowEndpointOutbound", 100, "privateEndpointSubnetPrefix", "'Internet'"))
        + "      // ---- Private-endpoint: default deny, both directions",
        "network", r"nsg-lf-private-endpoints Outbound rules drifted: .*'AllowEndpointOutbound'"),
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
        "environment", r"environment infrastructure resource group drifted: cae-lf-agent-poc: rg-shared-platform"),
    # WI#24: the sandbox environment is wired like the gateway's, to its own subnet.
    "wiring-sandbox-env-on-gateway-subnet": (
        "main.bicep", "    infraSubnetId: network.outputs.sandboxSubnetId\n", "    infraSubnetId: network.outputs.infraSubnetId\n",
        "environment", r"cae-lf-sandbox environment subnet output is not the pinned subnet: infraSubnetId"),
    "wiring-gateway-env-on-sandbox-subnet": (
        "main.bicep", "    infraSubnetId: network.outputs.infraSubnetId\n", "    infraSubnetId: network.outputs.sandboxSubnetId\n",
        "environment", r"cae-lf-agent-poc environment subnet output is not the pinned subnet: sandboxSubnetId"),
    "wiring-sandbox-env-shares-gateway-infrastructure-rg": (
        "main.bicep", "    infrastructureResourceGroupName: '${resourceGroupName}-aca-sandbox-infra'\n",
        "    infrastructureResourceGroupName: '${resourceGroupName}-aca-infra'\n",
        "environment", r"environment infrastructure resource group drifted: cae-lf-sandbox: "),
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
        "main.bicep", "  dependsOn: [\n    acr\n  ]\n", "",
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
        "gateway_dns", r"gateway DNS zone name is not the gateway environment's: lf-poc-aca-sandbox-env"),
    "wiring-gateway-dns-record-to-sandbox-env": (
        "main.bicep", "    staticIp: environment.outputs.staticIp\n", "    staticIp: sandboxEnvironment.outputs.staticIp\n",
        "gateway_dns", r"gateway DNS record target is not the gateway environment's: lf-poc-aca-sandbox-env"),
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
        "gateway_ingress", r"app with ingress outside the gateway environment: \{'cae-lf-sandbox'"),
    # The sandbox environment is checked like the gateway's (only its module is repointed here).
    "decoy-sandbox-env-external": (
        _Decoy("modules/containerAppsEnv.bicep", symbol="sandboxEnvironment"), "      internal: true", "      internal: false",
        "environment", r"environment is not internal: cae-lf-sandbox"),
    "decoy-sandbox-env-mtls-disabled": (
        _Decoy("modules/containerAppsEnv.bicep", symbol="sandboxEnvironment"), "      mtls: {\n        enabled: true",
        "      mtls: {\n        enabled: false",
        "environment", r"mTLS between apps is off: cae-lf-sandbox"),
    "decoy-sandbox-env-diag-console-logs-disabled": (
        _Decoy("modules/containerAppsEnv.bicep", symbol="sandboxEnvironment"),
        "        category: 'ContainerAppConsoleLogs'\n        enabled: true",
        "        category: 'ContainerAppConsoleLogs'\n        enabled: false",
        "diagnostics", r"diagnostic log categories drifted: .*'ContainerAppConsoleLogs': False"),
    "wiring-network-prefix-not-main-param": (
        "main.bicep", "    infraSubnetPrefix: infraSubnetPrefix\n", "    infraSubnetPrefix: '10.40.0.0/16'\n",
        "network", r"network infraSubnetPrefix is not main's parameter: 10\.40\.0\.0/16"),
    "wiring-main-subnet-prefix-default": (
        "main.bicep", "param infraSubnetPrefix string = '10.40.0.0/24'", "param infraSubnetPrefix string = '10.40.0.0/16'",
        "network", r"main parameters drifted: .*'infraSubnetPrefix': '10\.40\.0\.0/16'"),
    "wiring-module-in-other-rg": (
        "main.bicep", "  name: 'lf-poc-logs'\n  scope: rg\n", "  name: 'lf-poc-logs'\n  scope: resourceGroup('rg-other')\n",
        "placement", r"module deployed outside the PoC resource group: lf-poc-logs"),
    "main-output-sas-url": (
        "main.bicep", _APPEND,
        "\noutput storageEndpoint string = 'https://lfstore.blob.${az.environment().suffixes.storage}/c?"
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
        _Decoy("modules/logAnalytics.bicep", outside=True), "  location: location\n", "  location: 'swedencentral'\n",
        "region_literals", r"logAnalyticsDecoy.bicep: hardcodes 'swedencentral'"),
    "source-outside-infra-credential": (
        _Decoy("modules/containerAppsEnv.bicep", outside=True), "      destination: 'azure-monitor'\n",
        "      destination: 'azure-monitor'\n      logAnalyticsConfiguration: {\n"
        "        customerId: 'not-a-real-id'\n      }\n",
        "source_credentials", r"containerAppsEnvDecoy.bicep: credential-shaped property"),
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
    "decoy-law-region-elsewhere": {"no-unused-imports"},
    "source-outside-infra-region-literal": {"no-unused-imports"},
    "wiring-gateway-destination-ignores-static-ip": {"no-unused-vars"},  # the kept guard expression has no consumer
    "wiring-gateway-destination-literal-to-network": {"no-unused-vars"},  # main's gatewayDestinationPrefix loses its consumer
    "acr-sandbox-pe-on-gateway-endpoint-ips": {"no-unused-params"},  # the sandbox endpoint-IP params lose theirs
    "decoy-gateway-dns-record-literal-ip": {"no-unused-params"},  # staticIp loses its consumer
}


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
    params.write_text(f"using 'main.bicep'\nparam gatewayStaticIp = '{value}'\n")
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


# Edits of the compiled tree, for shapes Bicep cannot emit from local modules: it always inlines
# a local module's template, evaluates it in the inner scope and deploys it incrementally (a
# templateLink comes only from a template-spec or registry module, which needs a network restore).
SYNTHETIC_TREE_MUTATIONS = {
    "templateLink": (lambda t: _link_module(t, "network"), "deployments_inline",
                     r"deployment lf-poc-network uses templateLink"),
    "templateLink-lowercase-type": (lambda t: _link_module(t, "network", lower_type=True), "deployments_inline",
                                    r"deployment lf-poc-network uses templateLink"),
    "template-missing": (_syn_template_missing, "deployments_inline", r"deployment lf-poc-network has no inline template"),
    "outer-scope": (_syn_outer_scope, "deployments_inline",
                    r"deployment lf-poc-network does not evaluate in the inner scope: \{'scope': 'outer'\}"),
    "complete-mode": (_syn_complete_mode, "deployments_inline", r"deployment lf-poc-network mode drifted: Complete"),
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
        "_check_no_suppression", "_check_region_literals", "_check_source_credentials",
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
        "_check_no_suppression", "_check_region_literals", "_check_source_credentials", "test_templates_exist",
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
  "deployment sub what-if"*) echo "Resource changes: (stub what-if)" ;;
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
    """Run infra/deploy.sh with a stub `az` first (and only) on PATH; return its az calls."""
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    stub = bindir / "az"
    stub.write_text(_AZ_STUB)
    stub.chmod(0o755)
    log = tmp_path / "az-calls.log"
    log.write_text("")
    env = {"PATH": f"{bindir}:/usr/bin:/bin", "AZ_STUB_LOG": str(log), "HOME": str(tmp_path), **(env_extra or {})}
    proc = subprocess.run(["bash", str(DEPLOY_SH), *args], capture_output=True, text=True,
                          env=env, stdin=subprocess.DEVNULL, timeout=60)
    calls = [line.split("\x1f") for line in log.read_text().splitlines()]
    return proc, calls


def _is(call: list[str], *prefix: str) -> bool:
    return call[:len(prefix)] == list(prefix)


def test_deploy_script_is_executable_and_parses():
    assert os.access(DEPLOY_SH, os.X_OK), "deploy.sh must be executable"
    syntax = subprocess.run(["bash", "-n", str(DEPLOY_SH)], capture_output=True, text=True)
    assert syntax.returncode == 0, syntax.stderr
    assert "set -euo pipefail" in DEPLOY_SH.read_text()
    assert "az group delete -n rg-lf-agent-poc" in DEPLOY_SH.read_text(), "teardown command documented"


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


def test_deploy_script_apply_confirms_with_what_if(tmp_path):
    proc, calls = _run_deploy(tmp_path, "--apply")
    assert proc.returncode == 0, proc.stderr
    deploys = [c for c in calls if c[0] == "deployment"]
    assert [c[:3] for c in deploys] == [["deployment", "sub", "what-if"],
                                        ["deployment", "sub", "create"]], calls
    create = deploys[1]
    assert "--confirm-with-what-if" in create, create
    # what-if and create target the same deployment, template, region and subscription.
    def opts(call):
        return {k: call[i + 1] for i, k in enumerate(call[:-1]) if k.startswith("--")}
    for key in ("--subscription", "--location", "--name", "--template-file"):
        assert opts(deploys[0])[key] == opts(create)[key], key
    assert opts(create)["--location"] == _const("location")
    assert opts(create)["--template-file"] == str(MAIN)
    _assert_no_side_effect_calls(calls)


def test_deploy_script_help_shows_the_second_pass_variable(tmp_path):
    proc, calls = _run_deploy(tmp_path, "--help")
    assert proc.returncode == 0 and calls == [], (proc.stderr, calls)
    assert "LF_POC_GATEWAY_STATIC_IP=<ip>" in proc.stdout and "--apply" in proc.stdout, proc.stdout


def _lookups(calls: list[list[str]]) -> list[list[str]]:
    """The read-only gateway-environment lookup calls, as (verb, subverb) prefixes."""
    return [c[:2] for c in calls if c[0] in ("group", "resource")]


def test_deploy_script_first_pass_without_a_resource_group(tmp_path):
    """No resource group (group exists = false), variable unset: a first pass with the template
    defaults (gateway rules on the subnet); nothing else is looked up."""
    proc, calls = _run_deploy(tmp_path, "--apply")
    assert proc.returncode == 0, proc.stderr
    assert not any("--parameters" in c for c in calls), calls
    assert "first pass" in proc.stdout, proc.stdout
    assert _lookups(calls) == [["group", "exists"]], calls
    _assert_no_side_effect_calls(calls)


def test_deploy_script_first_pass_with_the_resource_group_but_no_environment(tmp_path):
    """The resource group exists without the gateway environment (count 0): a first pass; the
    environment is listed by its name from main.bicep and never shown."""
    proc, calls = _run_deploy(tmp_path, "--apply", env_extra={"AZ_STUB_GROUP_EXISTS": "true", "AZ_STUB_ENV_COUNT": "0"})
    assert proc.returncode == 0, proc.stderr
    assert not any("--parameters" in c for c in calls), calls
    assert "first pass" in proc.stdout, proc.stdout
    assert _lookups(calls) == [["group", "exists"], ["resource", "list"]], calls
    (listing,) = [c for c in calls if _is(c, "resource", "list")]
    assert "length([?name=='cae-lf-agent-poc'])" in listing, listing
    _assert_no_side_effect_calls(calls)


def test_deploy_script_reads_the_deployed_static_ip_only_when_the_environment_exists(tmp_path):
    proc, calls = _run_deploy(tmp_path, env_extra={"AZ_STUB_GATEWAY_STATIC_IP": "10.40.0.200",
                                                   "LF_POC_GATEWAY_STATIC_IP": "10.40.0.200"})
    assert proc.returncode == 0, proc.stderr
    assert _lookups(calls) == [["group", "exists"], ["resource", "list"], ["resource", "show"]], calls
    (show,) = [c for c in calls if _is(c, "resource", "show")]
    assert "cae-lf-agent-poc" in show and "properties.staticIp" in show, show
    _assert_no_side_effect_calls(calls)


# Lookup answers the script must refuse, before any deployment call: env overrides, stderr fragment.
# Existence is never inferred from error text, so an error that merely mentions a not-found
# token stops the script like any other.
_BAD_LOOKUPS = {
    "show-parent-resource-not-found": ({"AZ_STUB_GATEWAY_STATIC_IP": "10.40.0.200",
                                        "AZ_STUB_SHOW_ERROR": "(ParentResourceNotFound) Failed to perform 'read'"},
                                       "could not read gateway environment cae-lf-agent-poc"),
    "show-error-mentions-the-token": ({"AZ_STUB_GATEWAY_STATIC_IP": "10.40.0.200",
                                       "AZ_STUB_SHOW_ERROR": "(AuthorizationFailed) no access; see aka.ms/ResourceNotFound-help"},
                                      "could not read gateway environment cae-lf-agent-poc"),
    "list-error-mentions-the-token": ({"AZ_STUB_GROUP_EXISTS": "true",
                                       "AZ_STUB_LIST_ERROR": "(AuthorizationFailed) see aka.ms/ResourceNotFound-help"},
                                      "could not list environments in rg-lf-agent-poc"),
    "group-exists-error-mentions-the-token": ({"AZ_STUB_GROUP_ERROR": "(ResourceGroupNotFound) or rather, throttled"},
                                              "could not check whether resource group rg-lf-agent-poc exists"),
    "group-exists-garbage": ({"AZ_STUB_GROUP_EXISTS": "maybe"}, "unexpected answer from az group exists"),
    "group-exists-capitalised": ({"AZ_STUB_GROUP_EXISTS": "True"}, "unexpected answer from az group exists"),
    "group-exists-empty": ({"AZ_STUB_GROUP_EXISTS": ""}, "unexpected answer from az group exists"),
    "list-returns-2": ({"AZ_STUB_GROUP_EXISTS": "true", "AZ_STUB_ENV_COUNT": "2"},
                       "unexpected count of environments named cae-lf-agent-poc"),
    "list-returns-garbage": ({"AZ_STUB_GROUP_EXISTS": "true", "AZ_STUB_ENV_COUNT": "[]"},
                             "unexpected count of environments named cae-lf-agent-poc"),
    "list-returns-empty": ({"AZ_STUB_GROUP_EXISTS": "true", "AZ_STUB_ENV_COUNT": ""},
                           "unexpected count of environments named cae-lf-agent-poc"),
    "list-returns-01": ({"AZ_STUB_GROUP_EXISTS": "true", "AZ_STUB_ENV_COUNT": "01"},
                        "unexpected count of environments named cae-lf-agent-poc"),
    # The environment exists but reports no usable static IP (N3).
    "show-returns-empty": ({"AZ_STUB_GROUP_EXISTS": "true", "AZ_STUB_ENV_COUNT": "1", "AZ_STUB_SHOW_OUTPUT": ""},
                           "exists but reports no usable static IP: ''"),
    "show-returns-none": ({"AZ_STUB_GROUP_EXISTS": "true", "AZ_STUB_ENV_COUNT": "1", "AZ_STUB_SHOW_OUTPUT": "None"},
                          "exists but reports no usable static IP: 'None'"),
}


@pytest.mark.parametrize("case", sorted(_BAD_LOOKUPS))
def test_deploy_script_stops_on_an_unclear_environment_lookup(case, tmp_path):
    env, message = _BAD_LOOKUPS[case]
    for args, extra in (((), {}), (("--apply",), {}), (("--apply",), {"LF_POC_GATEWAY_STATIC_IP": "10.40.0.200"})):
        proc, calls = _run_deploy(tmp_path, *args, env_extra={**env, **extra})
        assert proc.returncode == 1, (args, extra, proc.stdout)
        assert message in proc.stderr, (args, extra, proc.stderr)
        assert not any(c[0] == "deployment" for c in calls), calls
        _assert_no_side_effect_calls(calls)


def test_deploy_script_second_pass_passes_the_static_ip_to_what_if_and_create(tmp_path):
    """WI#24 second pass: the value matches the deployed static IP, and the same gatewayStaticIp
    goes to the what-if and to the create."""
    proc, calls = _run_deploy(tmp_path, "--apply", env_extra={"LF_POC_GATEWAY_STATIC_IP": "10.40.0.200",
                                                              "AZ_STUB_GATEWAY_STATIC_IP": "10.40.0.200"})
    assert proc.returncode == 0, proc.stderr
    deploys = [c for c in calls if c[0] == "deployment"]
    assert [c[:3] for c in deploys] == [["deployment", "sub", "what-if"], ["deployment", "sub", "create"]], calls
    for call in deploys:
        i = call.index("--parameters")
        assert call[i + 1] == "gatewayStaticIp=10.40.0.200", call
        assert call.count("--parameters") == 1, call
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
        proc, calls = _run_deploy(tmp_path, *args, env_extra={"LF_POC_GATEWAY_STATIC_IP": value,
                                                              "AZ_STUB_GATEWAY_STATIC_IP": "10.40.0.200"})
        assert proc.returncode == 1, proc.stdout
        assert message in proc.stderr, proc.stderr
        assert calls == [], calls


def test_deploy_script_refuses_a_static_ip_that_differs_from_the_deployed_one(tmp_path):
    for args in ((), ("--apply",)):
        proc, calls = _run_deploy(tmp_path, *args, env_extra={"LF_POC_GATEWAY_STATIC_IP": "10.40.0.201",
                                                              "AZ_STUB_GATEWAY_STATIC_IP": "10.40.0.200"})
        assert proc.returncode == 1, proc.stdout
        assert "does not match cae-lf-agent-poc's deployed static IP 10.40.0.200" in proc.stderr, proc.stderr
        assert not any(c[0] == "deployment" for c in calls), calls


def test_deploy_script_apply_refuses_to_widen_back_when_the_variable_is_unset(tmp_path):
    """Gateway environment deployed, variable unset: --apply refuses (no deployment call at all)."""
    proc, calls = _run_deploy(tmp_path, "--apply", env_extra={"AZ_STUB_GATEWAY_STATIC_IP": "10.40.0.200"})
    assert proc.returncode == 1, proc.stdout
    assert "set LF_POC_GATEWAY_STATIC_IP=10.40.0.200" in proc.stderr, proc.stderr
    assert not any(c[0] == "deployment" for c in calls), calls


def test_deploy_script_dry_run_warns_when_the_variable_is_unset(tmp_path):
    """Gateway environment deployed, variable unset: a dry run warns and previews without parameters."""
    proc, calls = _run_deploy(tmp_path, env_extra={"AZ_STUB_GATEWAY_STATIC_IP": "10.40.0.200"})
    assert proc.returncode == 0, proc.stderr
    assert "WARNING" in proc.stderr and "--apply would refuse" in proc.stderr, proc.stderr
    assert [c[:3] for c in calls if c[0] == "deployment"] == [["deployment", "sub", "what-if"]], calls
    assert not any("--parameters" in c for c in calls), calls


def test_deploy_script_refuses_a_static_ip_before_the_environment_exists(tmp_path):
    """First pass with the variable set: the address cannot be known yet, so the script stops."""
    proc, calls = _run_deploy(tmp_path, "--apply", env_extra={"LF_POC_GATEWAY_STATIC_IP": "10.40.0.200"})
    assert proc.returncode == 1, proc.stdout
    assert "does not exist yet" in proc.stderr, proc.stderr
    assert not any(c[0] == "deployment" for c in calls), calls


def test_deploy_script_stops_when_the_environment_lookup_fails(tmp_path):
    """A failed read of an existing environment stops the script rather than assuming a first pass."""
    proc, calls = _run_deploy(tmp_path, "--apply", env_extra={"AZ_STUB_GATEWAY_STATIC_IP": "10.40.0.200",
                                                              "AZ_STUB_SHOW_ERROR": "(AuthorizationFailed) nope"})
    assert proc.returncode == 1, proc.stdout
    assert "could not read gateway environment cae-lf-agent-poc" in proc.stderr, proc.stderr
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
        # Besides these, only the template build (`az <cli> build`) runs.
        assert c[0] in ("account", "deployment", "group", "resource") or c[1:2] == ["build"], f"unexpected az call: {c}"
        if c[0] in ("account", "deployment", "group", "resource"):
            i = c.index("--subscription")
            assert c[i + 1] == "development-platfrom-st", c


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


def _check_what_if(result: dict, sub_id: str, gateway_static_ip: str = "") -> None:
    """What-if contract, valid both before the first deploy (all Create) and on an already
    deployed RG (NoChange / Modify, plus Ignore for resources not in the template).
    `gateway_static_ip`: the operator's second-pass value (empty on the first pass); the
    sandbox-to-gateway rules must target exactly its /32, else exactly the gateway subnet."""
    location, rg_name = _const("location"), _const("resourceGroupName")
    rg_id = f"/subscriptions/{sub_id}/resourceGroups/{rg_name}".lower()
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
        assert rid.lower() == rg_id or rid.lower().startswith(rg_id + "/"), f"outside {rg_name}: {rid}"
        if ct == "Ignore":
            # Exists in the RG but is not in the template; what-if has no `after` for it.
            continue
        assert ct in ("Create", "NoChange", "Modify", "Deploy"), f"unexpected changeType {ct}: {rid}"
        after = c.get("after")
        assert after, f"{ct} without an `after` payload: {rid}"
        if "location" in after:
            # Mirrors _check_placement: only the GLOBAL_LOCATION_TYPES are 'global'.
            want = "global" if after.get("type") in GLOBAL_LOCATION_TYPES else location
            assert after["location"] == want, f"resource placed outside {want}: {rid} location={after['location']}"
        # Mirrors _check_identities. A read-back may report an explicit `None` identity.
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
        bound = (subnets[name].get("networkSecurityGroup") or {}).get("id", "")
        assert bound.lower() == nsgs[SUBNET_NSGS[name]]["id"].lower(), (
            f"subnet {name} is not bound to its NSG {SUBNET_NSGS[name]}: {subnets[name].get('networkSecurityGroup')}")
    for name in (ACA_SUBNET_NAME, SANDBOX_SUBNET_NAME):
        delegated = [d["properties"]["serviceName"] for d in subnets[name].get("delegations") or []]
        assert delegated == ["Microsoft.App/environments"], f"subnet {name} delegation drifted: {delegated}"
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
             **{f"<{k}>": EXPECTED_ENDPOINT_IPS[v] for k, v in (
                 ("registry-ip", "registryEndpointIp"), ("data-ip", "registryDataEndpointIp"),
                 ("sandbox-registry-ip", "sandboxRegistryEndpointIp"),
                 ("sandbox-data-ip", "sandboxRegistryDataEndpointIp"))}}
    for name, nsg in nsgs.items():
        _check_nsg(name, nsg["properties"]["securityRules"], subst)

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
    (law,) = by_type["Microsoft.OperationalInsights/workspaces"]
    lp = law["properties"]
    assert (lp.get("sku") or {}).get("name") == "PerGB2018", f"workspace SKU drifted: {lp.get('sku')}"
    if "disableLocalAuth" in (lp.get("features") or {}):
        assert lp["features"]["disableLocalAuth"] is True, f"workspace local auth is not disabled: {lp['features']}"

    # Resolved diagnostic settings: one on each environment, to the PoC workspace, nothing else.
    covered = []
    for diag in by_type["Microsoft.Insights/diagnosticSettings"]:
        on = [n for n, e in envs.items()
              if diag["id"].lower().startswith(e["id"].lower() + "/providers/microsoft.insights/diagnosticsettings/")]
        assert len(on) == 1, f"diagnostic setting is not on an environment: {diag['id']}"
        covered.append(on[0])
        dp = diag["properties"]
        assert (dp.get("workspaceId") or "").lower() == law["id"].lower(), (
            f"diagnostic workspace is not the PoC workspace: {dp.get('workspaceId')}")
        for key, value in dp.items():
            assert key in ("workspaceId", "logs") or not value, f"diagnostic setting has an extra sink: {key}={value!r}"
        _check_diag_logs(dp.get("logs", []), resolved=True)
    assert sorted(covered) == sorted(ENVIRONMENTS), f"diagnostic settings do not cover each environment once: {covered}"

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

    # Resolved role assignments: AcrPull on the gateway registry, one per pull identity.
    identities = {i["id"].lower(): i for i in by_type["Microsoft.ManagedIdentity/userAssignedIdentities"]}
    assert {i["name"] for i in identities.values()} == PULL_IDENTITY_NAMES
    granted = set()
    for ra in by_type["Microsoft.Authorization/roleAssignments"]:
        assert ra["id"].lower().startswith(registries["gateway"]["id"].lower() + "/providers/microsoft.authorization/"), (
            f"role assignment not scoped to the registry: {ra['id']}")
        assert ra["properties"]["roleDefinitionId"].lower().endswith(
            f"/roleDefinitions/{ACR_PULL_ROLE_ID}".lower()), f"role is not AcrPull: {ra['properties']['roleDefinitionId']}"
        principal = ra["properties"]["principalId"]
        # Before the first deploy the principal is a reference to the identity; afterwards it
        # is that identity's resolved principal id.
        match = [iid for iid, i in identities.items()
                 if iid in principal.lower() or principal == i.get("properties", {}).get("principalId")]
        assert len(match) == 1, f"AcrPull principal is not one of the pull identities: {principal}"
        granted.add(match[0])
    assert granted == set(identities), "AcrPull does not cover exactly the two identities"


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
    deployed["changes"] = [c for c in deployed["changes"] if c["changeType"] != "Unsupported"]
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
    law_id = prov + "Microsoft.OperationalInsights/workspaces/log-lf-agent-poc"
    nsg_ids = {name: prov + "Microsoft.Network/networkSecurityGroups/" + name for name in EXPECTED_NSG_RULES}
    vnet_id = prov + "Microsoft.Network/virtualNetworks/vnet-lf-agent-poc"
    env_ids = {name: prov + "Microsoft.App/managedEnvironments/" + name for name in ENVIRONMENTS}
    acr_ids = {role: prov + f"Microsoft.ContainerRegistry/registries/{pfx}synthetic"
               for role, pfx in REGISTRY_NAME_PREFIXES.items()}
    pe_ids = {role: prov + f"Microsoft.Network/privateEndpoints/pe-{pfx}synthetic"
              for role, pfx in REGISTRY_NAME_PREFIXES.items()}
    zone_id = prov + "Microsoft.Network/privateDnsZones/" + PRIVATE_DNS_ZONE
    ids = {n: prov + "Microsoft.ManagedIdentity/userAssignedIdentities/" + n for n in sorted(PULL_IDENTITY_NAMES)}
    subst = {"<infra>": prefixes[ACA_SUBNET_NAME], "<sandbox>": prefixes[SANDBOX_SUBNET_NAME],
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
        props = {"addressPrefix": prefixes[name], "networkSecurityGroup": {"id": nsg_ids[SUBNET_NSGS[name]]}}
        if name == PE_SUBNET_NAME:
            props["privateEndpointNetworkPolicies"] = "Enabled"
        else:
            props["delegations"] = [{"name": "Microsoft.App.environments",
                                     "properties": {"serviceName": "Microsoft.App/environments"}}]
        return {"name": name, "properties": props}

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

    def diagnostics(name: str) -> dict:
        return res("Microsoft.Insights/diagnosticSettings",
                   env_ids[name] + "/providers/Microsoft.Insights/diagnosticSettings/to-log-analytics", properties={
                       "logs": [{"category": c, "enabled": True} for c in EXPECTED_LOG_CATEGORIES],
                       "workspaceId": law_id})

    afters = [
        {"apiVersion": "synthetic", "id": rg_id, "name": rg, "type": "Microsoft.Resources/resourceGroups",
         "location": loc},
        res("Microsoft.OperationalInsights/workspaces", law_id, location=loc,
            properties={"retentionInDays": 30, "sku": {"name": "PerGB2018"},
                        "workspaceCapping": {"dailyQuotaGb": 1}}),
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
        *[environment(name) for name in ENVIRONMENTS],
        *[diagnostics(name) for name in ENVIRONMENTS],
    ]
    return {"status": "Succeeded", "error": None,
            "changes": [{"changeType": "Create", "resourceId": a["id"], "before": None, "after": a} for a in afters]
            + [_unsupported_dns_change(rg_id, symbol) for symbol in GATEWAY_DNS_TYPES]}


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
                "Microsoft.ManagedIdentity/userAssignedIdentities/id-lf-gateway")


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


def _wi_fourth_subnet(r):
    _after_of(r, "Microsoft.Network/virtualNetworks")["properties"]["subnets"].append(
        {"name": "snet-other", "properties": {"addressPrefix": "10.40.3.0/27"}})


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


WHAT_IF_NEGATIVES = {
    "extra-create-public-ip": (_wi_extra_public_ip, r"what-if inventory drifted"),
    "delete": (_wi_delete, r"^Delete: "),
    "unsupported": (_wi_unsupported, r"^Unsupported: "),
    "create-outside-rg": (_wi_outside_rg, r"outside rg-lf-agent-poc"),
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
                                    r"nsg-lf-aca-infra Outbound rules drifted: .*'AllowPlatformAcrPullOutbound'"),
    "nsg-storage-service-tag-added": (lambda r: _wi_nsg_add_outbound(r, "AllowStorageOutbound", "Storage.SwedenCentral", 250),
                                      r"nsg-lf-aca-infra Outbound rules drifted: .*'AllowStorageOutbound'"),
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
                               r"subnet snet-private-endpoints is not bound to its NSG nsg-lf-private-endpoints"),
    "pe-subnet-policies-disabled": (_wi_pe_subnet_policies,
                                    r"private-endpoint subnet network policies drifted: [']Disabled[']"),
    "fourth-subnet": (_wi_fourth_subnet,
                      r"subnets drifted: \['snet-aca-infra', 'snet-private-endpoints', 'snet-aca-sandbox', 'snet-other'\]"),
    "env-on-private-endpoint-subnet": (_wi_env_on_pe_subnet,
                                       r"environment subnet is not the pinned subnet: cae-lf-agent-poc: .*snet-private-endpoints"),
    "law-local-auth-enabled": (_wi_law_local_auth, r"workspace local auth is not disabled"),
    "system-assigned-identity": (_wi_system_assigned_identity, r"resource carries a managed identity block"),
    "env-foreign-subnet": (_wi_foreign_subnet, r"environment subnet is not the pinned subnet: .*vnet-other"),
    "env-shared-infrastructure-rg": (_wi_shared_infrastructure_rg,
                                     r"environment infrastructure resource group drifted: rg-shared-platform"),
    "law-sku-changed": (_wi_law_sku_read_back, r"workspace SKU drifted: .*'Standalone'"),
    # WI#24: the sandbox environment on its own subnet and NSG.
    "sandbox-env-on-gateway-subnet": (_wi_sandbox_env_on_gateway_subnet,
                                      r"environment subnet is not the pinned subnet: cae-lf-sandbox: .*snet-aca-infra"),
    "sandbox-env-shares-gateway-infrastructure-rg": (_wi_sandbox_env_shares_infra_rg,
                                                     r"environment infrastructure resource group drifted: rg-lf-agent-poc-aca-infra"),
    "sandbox-env-mtls-off": (_wi_sandbox_env_mtls_off, r"mTLS between apps is off: cae-lf-sandbox"),
    "sandbox-env-diag-missing": (_wi_sandbox_diag_missing, r"what-if inventory drifted: .*'Microsoft.Insights/diagnosticSettings': 1"),
    "sandbox-subnet-on-pe-nsg": (_wi_sandbox_subnet_on_nsg(PE_NSG),
                                 r"subnet snet-aca-sandbox is not bound to its NSG nsg-lf-aca-sandbox"),
    "sandbox-subnet-on-gateway-nsg": (_wi_sandbox_subnet_on_nsg(GATEWAY_NSG),
                                      r"subnet snet-aca-sandbox is not bound to its NSG nsg-lf-aca-sandbox"),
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
                                            r"nsg-lf-aca-sandbox Outbound AllowGatewayOutbound: .*'10\.40\.0\.0/16'"),
    "sandbox-nsg-reaches-gateway-registry": (
        _wi_sandbox_rule_to("AllowSandboxAcrRegistryEndpointOutbound", EXPECTED_ENDPOINT_IPS["registryEndpointIp"]),
        r"nsg-lf-aca-sandbox Outbound AllowSandboxAcrRegistryEndpointOutbound: .*'10\.40\.1\.4'"),
    "sandbox-nsg-dns-any-port": (_wi_sandbox_dns_any_port, r"nsg-lf-aca-sandbox Outbound AllowSandboxAzureDnsOutbound: "),
    "gateway-nsg-inbound-from-whole-vnet": (_wi_gateway_inbound_from(EXPECTED_MAIN_PARAMS["vnetAddressPrefix"]),
                                            r"nsg-lf-aca-infra Inbound AllowSandboxToGatewayInbound: .*'10\.40\.0\.0/16'"),
    "pe-nsg-allows-outbound": (_wi_pe_nsg_allows_outbound,
                               r"nsg-lf-private-endpoints Outbound rules drifted: .*'AllowEndpointOutbound'"),
    # WI#24: the anonymous-pull sandbox registry, its endpoint, and no role assignment on it.
    "sandbox-acr-anonymous-pull-off": (_wi_sandbox_acr_anonymous_pull_off,
                                       r"sandbox registry properties drifted: anonymousPullEnabled=False"),
    "sandbox-acr-public-network-access": (_wi_sandbox_acr_public_access,
                                          r"sandbox registry public network access is not disabled: [']Enabled[']"),
    "sandbox-acr-admin-user": (_wi_sandbox_acr_admin_user, r"sandbox registry admin user is enabled: True"),
    "acrpull-on-sandbox-registry": (_wi_acrpull_on_sandbox_registry, r"role assignment not scoped to the registry: .*acrlfsandbox"),
    "sandbox-pe-on-gateway-endpoint-ips": (_wi_sandbox_pe_on_gateway_ips,
                                           r"sandbox private endpoint IP configurations drifted: .*'10\.40\.1\.4'"),
    "sandbox-pe-targets-gateway-registry": (_wi_sandbox_pe_targets_gateway_registry,
                                            r"gateway registry has more than one private endpoint: .*pe-acrlfsandbox"),
    "sandbox-pe-in-sandbox-subnet": (_wi_sandbox_pe_in_sandbox_subnet,
                                     r"sandbox private endpoint is not in the private-endpoint subnet: .*snet-aca-sandbox"),
    # The Unsupported exception is exactly the gateway DNS module before the gateway environment exists.
    "unsupported-gateway-dns-on-deployed-env": (_wi_unsupported_on_deployed_env,
                                                r"Unsupported gateway DNS changes on a deployed gateway environment"),
    "unsupported-dns-named-from-sandbox-env": (_wi_unsupported_from_sandbox_env, r"^Unsupported: .*cae-lf-sandbox"),
    "unsupported-other-module": (_wi_unsupported_other_module, r"^Unsupported: .*resources\.network\."),
    "unsupported-dns-id-in-other-rg": (_wi_unsupported_dns_in_other_rg, r"^Unsupported: .*rg-other"),
    "unsupported-dns-id-shape-not-the-symbol": (_wi_unsupported_dns_wrong_shape, r"^Unsupported: .*virtualNetworkLinks"),
    "unsupported-dns-payload-type-not-the-symbol": (_wi_unsupported_dns_wrong_type, r"^Unsupported: .*publicIPAddresses"),
    "gateway-dns-link-missing": (_wi_gateway_dns_link_dropped,
                                 r"gateway DNS what-if drifted: Unsupported|what-if inventory drifted"),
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
        assert [s["name"] for s in _after_of(result, "Microsoft.Network/virtualNetworks")["properties"]["subnets"]] == [
            SANDBOX_SUBNET_NAME, PE_SUBNET_NAME, ACA_SUBNET_NAME]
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
    # LF_POC_GATEWAY_STATIC_IP set it previews the operator's second pass, like infra/deploy.sh.
    argv = ["deployment", "sub", "what-if", "--subscription", SUBSCRIPTION, "--location", _const("location"),
            "--name", "lf-poc-whatif-test", "--template-file", str(MAIN),
            "--result-format", "FullResourcePayloads", "--no-pretty-print", "-o", "json"]
    if GATEWAY_STATIC_IP:
        argv += ["--parameters", f"gatewayStaticIp={GATEWAY_STATIC_IP}"]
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
