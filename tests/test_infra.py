"""Tests for the PoC's Azure runtime templates (WI#12, ``infra/``).

Scope: authoring and validation only. Nothing here deploys anything. The only
real Azure calls are ``az account show`` and ``az deployment sub what-if``, which
are read-only. ``infra/deploy.sh`` is run only against a stub ``az`` on PATH that
records its arguments; the real deployment is the operator's.

Hosts (does not itself satisfy) R-SANDBOX-* / R-EGRESS-GATEWAY on the ACA
substrate. The NSG asserted here limits egress to the in-environment gateway path
PLUS the documented ACA platform service tags. Those tags are tenant-wide, so on
ACA this NSG alone does NOT give the gateway-only property (docs/poc-design.md,
"Azure runtime", residual risks; the operator chose Azure Firewall, WI#16).

Plain tests compile every template with Bicep (the standalone ``bicep`` CLI if it
is present, otherwise ``az bicep``) and check the compiled ARM JSON. The security
contract is checked over the WHOLE compiled tree (main.bicep plus every nested
module template), so a resource added in any module is seen. Each contract check
is shown to bite by ``test_tree_contract_rejects_mutation``, which compiles
mutated scratch copies of ``infra/``. Warnings count as failures. Tests marked
``azure`` need an active ``az login`` session. They run by default and fail,
rather than skip, when there is none.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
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

# Built-in role: AcrPull. The only role the templates may assign.
ACR_PULL_ROLE_ID = "7f951dda-4ed3-4680-a7ca-43fe172d538d"
PULL_IDENTITY_NAMES = {"id-lf-sandbox-pull", "id-lf-gateway"}

# Every resource declaration in the compiled tree (main + nested modules), by type:
# type -> number of declarations. A type that is not listed (public IP, NAT
# gateway, route table, peering, child subnet or security rule, private endpoint,
# role definition, ...) fails, and so does a second declaration of a listed type
# (a second NSG, VNet, registry, ...). `existing` references are pinned separately.
EXPECTED_TREE_DECLARATIONS = {
    "Microsoft.Resources/resourceGroups": 1,
    "Microsoft.Resources/deployments": 5,
    "Microsoft.OperationalInsights/workspaces": 1,
    "Microsoft.Network/networkSecurityGroups": 1,
    "Microsoft.Network/virtualNetworks": 1,
    "Microsoft.ManagedIdentity/userAssignedIdentities": 2,
    "Microsoft.ContainerRegistry/registries": 1,
    "Microsoft.Authorization/roleAssignments": 1,  # one copy loop over the two pull identities
    "Microsoft.App/managedEnvironments": 1,
    "Microsoft.Insights/diagnosticSettings": 1,
}
EXPECTED_TREE_EXISTING = {"Microsoft.ManagedIdentity/userAssignedIdentities": 1}
# Only these declarations may be copy loops (a loop would multiply anything else).
EXPECTED_COPY_LOOPS = {
    ("Microsoft.Authorization/roleAssignments", False),
    ("Microsoft.ManagedIdentity/userAssignedIdentities", True),  # the `existing` lookup
}

# Resolved what-if inventory (deployments are not resources): type -> count.
EXPECTED_WHAT_IF_RESOURCES = {
    "Microsoft.Resources/resourceGroups": 1,
    "Microsoft.OperationalInsights/workspaces": 1,
    "Microsoft.Network/networkSecurityGroups": 1,
    "Microsoft.Network/virtualNetworks": 1,
    "Microsoft.ManagedIdentity/userAssignedIdentities": 2,
    "Microsoft.ContainerRegistry/registries": 1,
    "Microsoft.Authorization/roleAssignments": 2,
    "Microsoft.App/managedEnvironments": 1,
    "Microsoft.Insights/diagnosticSettings": 1,
}

# The complete NSG rule set, per direction:
#   name -> (access, priority, protocol, source, source port, destination, destination port).
# "<subnet>" is the ACA infrastructure subnet prefix and "<acr-tag>" the regional
# ACR service tag. Any rule that is added, removed, widened, narrowed, reordered
# or renamed fails the tests. Every Allow besides the gateway path is an ACA
# platform dependency on a tenant-wide service tag; see docs/poc-design.md for
# why that is a residual exfiltration channel.
EXPECTED_OUTBOUND = {
    # The gateway path: sandbox job -> internal gateway app, same subnet.
    "AllowGatewayPathIntraSubnet": ("Allow", 100, "*", "<subnet>", "*", "<subnet>", "*"),
    # ACA platform dependencies (tenant-wide tags; not gateway-only).
    "AllowAzureDnsOutbound": ("Allow", 200, "*", "<subnet>", "*", "168.63.129.16", "53"),
    "AllowPlatformMcrOutbound": ("Allow", 210, "Tcp", "<subnet>", "*", "MicrosoftContainerRegistry", "443"),
    "AllowPlatformMcrFrontDoorOutbound": ("Allow", 211, "Tcp", "<subnet>", "*", "AzureFrontDoor.FirstParty", "443"),
    "AllowPlatformEntraIdOutbound": ("Allow", 220, "Tcp", "<subnet>", "*", "AzureActiveDirectory", "443"),
    "AllowPlatformAzureMonitorOutbound": ("Allow", 230, "Tcp", "<subnet>", "*", "AzureMonitor", "443"),
    "AllowPlatformAcrPullOutbound": ("Allow", 240, "Tcp", "<subnet>", "*", "<acr-tag>", "443"),
    "DenyAllOutbound": ("Deny", 4096, "*", "*", "*", "*", "*"),
}
EXPECTED_INBOUND = {
    "AllowIntraSubnetInbound": ("Allow", 100, "*", "<subnet>", "*", "<subnet>", "*"),
    "AllowAzureLoadBalancerInbound": ("Allow", 110, "*", "AzureLoadBalancer", "*", "<subnet>", "*"),
    "DenyAllInbound": ("Deny", 4096, "*", "*", "*", "*", "*"),
}
RULE_FIELDS = ("access", "priority", "protocol", "sourceAddressPrefix", "sourcePortRange",
               "destinationAddressPrefix", "destinationPortRange")
# Anything else on a rule (plural prefixes/ranges, application security groups, ...)
# could quietly widen it, so it must be absent or empty. Read-only state is tolerated.
RULE_TOLERATED_KEYS = {"description", "direction", "provisioningState", *RULE_FIELDS}

SUBNET_KEYS = {"addressPrefix", "networkSecurityGroup", "delegations"}
VNET_KEYS = {"addressSpace", "subnets"}

SECRET_NAME = re.compile(r"key|secret|password|connection|token|credential", re.I)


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


_BUILD_DIR = Path(tempfile.mkdtemp(prefix="lf-bicep-"))


@cache
def _build(template: Path) -> tuple[dict, str]:
    """Compile one template; return (ARM JSON, diagnostics text)."""
    tag = hashlib.sha256(str(template.resolve()).encode()).hexdigest()[:12]
    out = _BUILD_DIR / f"{template.stem}-{tag}.json"
    env = dict(os.environ)
    # The standalone bicep binary is a .NET single-file bundle; give it a writable
    # extraction dir so it also runs where $HOME is read-only.
    env.setdefault("DOTNET_BUNDLE_EXTRACT_BASE_DIR", str(_BUILD_DIR / "dotnet"))
    proc = subprocess.run(
        [*_bicep_cmd(), str(template), "--outfile", str(out)],
        capture_output=True, text=True, env=env, timeout=300,
    )
    diagnostics = "\n".join(
        line for line in (proc.stdout + proc.stderr).splitlines()
        if line.strip() and "new Bicep release" not in line
    )
    if proc.returncode != 0:
        pytest.fail(f"bicep build failed for {template}:\n{diagnostics}")
    return json.loads(out.read_text()), diagnostics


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


def _check_nsg(rules: list[dict], subnet: str, acr_tag: str) -> None:
    """The NSG contract, applied to compiled rules (expressions) or resolved ones."""
    subst = {"<subnet>": subnet, "<acr-tag>": acr_tag}
    by_dir: dict[str, dict[str, tuple]] = {"Inbound": {}, "Outbound": {}}
    for rule in rules:
        p = rule["properties"]
        # Azure rejects NSG rule descriptions longer than 140 characters.
        assert len(p.get("description") or "") <= 140, f"{rule['name']}: description over 140 chars"
        for key, value in p.items():
            assert key in RULE_TOLERATED_KEYS or not value, f"{rule['name']}: sets {key}={value!r}"
        assert rule["name"] not in by_dir[p["direction"]], f"duplicate rule {rule['name']}"
        by_dir[p["direction"]][rule["name"]] = tuple(p.get(f) for f in RULE_FIELDS)

    for direction, expected in (("Outbound", EXPECTED_OUTBOUND), ("Inbound", EXPECTED_INBOUND)):
        want = {name: tuple(subst.get(v, v) for v in spec) for name, spec in expected.items()}
        got = by_dir[direction]
        assert set(got) == set(want), f"{direction} rules drifted: {sorted(got)}"
        for name in want:
            assert got[name] == want[name], f"{direction} {name}: {got[name]} != {want[name]}"


# --------------------------------------------------------------------------- tree contract
# Each check takes the compiled main.bicep (the whole nested tree) and raises
# AssertionError on violation. test_tree_contract_rejects_mutation proves each bites.


def _check_deployments_inline(main: dict) -> None:
    """Every module deployment carries its template inline (enforced while walking)."""
    for _ in _tree(main):
        pass


def _check_no_child_security_rules(main: dict) -> None:
    """NSG rules exist only inline in the one NSG, where _check_network pins them exactly."""
    for r, _, _ in _tree(main):
        rtype = r.get("type", "").lower()
        assert not rtype.endswith("/securityrules"), f"child security rule resource: {r.get('name')}"
        assert not rtype.endswith("/subnets"), f"child subnet resource: {r.get('name')}"


def _check_resource_inventory(main: dict) -> None:
    """The set of resource types, and the count of each, equals the allowlist."""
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


def _check_role_assignments(main: dict) -> None:
    """Every role assignment in the tree is AcrPull, scoped to the registry, for exactly
    the two pull identities."""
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

    # Scope: the registry declared in the same template, nothing wider.
    registry = _one(tpl, "Microsoft.ContainerRegistry/registries")
    assert registry["name"] == "[parameters('name')]"
    assert ra.get("scope") == "[format('Microsoft.ContainerRegistry/registries/{0}', parameters('name'))]", (
        f"role assignment not scoped to the registry: {ra.get('scope')}")

    # Principals: one assignment per entry of pullIdentityNames, each the principal of
    # the user-assigned identity of that name.
    assert ra.get("copy", {}).get("count") == "[length(parameters('pullIdentityNames'))]", ra.get("copy")
    loop_name = ra["copy"]["name"]
    lookup = [r for r in _resources(tpl) if r.get("existing")]
    assert len(lookup) == 1, "expected one identity lookup"
    (ident,) = lookup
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


def _check_network(main: dict) -> None:
    """One VNet, one delegated subnet bound to the one NSG, and the exact rule set."""
    nsg, nsg_tpl, _ = _tree_one(main, "Microsoft.Network/networkSecurityGroups")
    _check_nsg(
        nsg["properties"]["securityRules"],
        subnet="[parameters('infraSubnetPrefix')]",
        acr_tag="[format('AzureContainerRegistry.{0}', variables('serviceTagRegion'))]",
    )
    assert set(nsg["properties"]) == {"securityRules"}, sorted(nsg["properties"])

    vnet, vnet_tpl, _ = _tree_one(main, "Microsoft.Network/virtualNetworks")
    assert vnet_tpl is nsg_tpl, "VNet and NSG must be declared together"
    assert set(vnet["properties"]) == VNET_KEYS, f"VNet properties drifted: {sorted(vnet['properties'])}"
    subnets = vnet["properties"]["subnets"]
    assert len(subnets) == 1, f"expected one subnet, got {len(subnets)}"
    sp = subnets[0]["properties"]
    # Pinned keys: no route table, NAT gateway, service endpoints or private-endpoint policy.
    assert set(sp) == SUBNET_KEYS, f"subnet properties drifted: {sorted(sp)}"
    assert sp["addressPrefix"] == "[parameters('infraSubnetPrefix')]"
    assert sp["networkSecurityGroup"] == {
        "id": f"[resourceId('Microsoft.Network/networkSecurityGroups', {nsg['name'][1:-1]})]"}
    assert [d["properties"]["serviceName"] for d in sp["delegations"]] == ["Microsoft.App/environments"]


def _check_environment(main: dict) -> None:
    env, _, _ = _tree_one(main, "Microsoft.App/managedEnvironments")
    p = env["properties"]
    assert p["vnetConfiguration"]["internal"] is True, "environment is not internal"
    assert p["vnetConfiguration"]["infrastructureSubnetId"] == "[parameters('infraSubnetId')]"
    assert p["peerAuthentication"]["mtls"]["enabled"] is True, "mTLS between apps is off"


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
    """The one diagnostic setting: on the environment, to the PoC workspace only, exactly the
    expected categories enabled, and no other sink (storage, event hub, partner, metrics)."""
    diag, tpl, deployment = _tree_one(main, "Microsoft.Insights/diagnosticSettings")
    env = _one(tpl, "Microsoft.App/managedEnvironments")
    assert diag.get("scope") == f"[format('Microsoft.App/managedEnvironments/{{0}}', {env['name'][1:-1]})]", (
        f"diagnostic setting is not on the environment: {diag.get('scope')}")
    p = diag["properties"]
    assert set(p) == {"workspaceId", "logs"}, f"diagnostic setting sinks drifted: {sorted(p)}"
    _check_diag_logs(p["logs"], resolved=False)

    # workspaceId is the parameter main wires from the logs module's workspace id output.
    assert p["workspaceId"] == "[parameters('logAnalyticsWorkspaceId')]", p["workspaceId"]
    passed = deployment["properties"]["parameters"]["logAnalyticsWorkspaceId"]["value"]
    m = re.fullmatch(r"\[reference\('(\w+)'\)\.outputs\.(\w+)\.value\]", passed)
    assert m, f"diagnostic workspace is not wired from a module output: {passed}"
    assert isinstance(main["resources"], dict), "expected symbolic-name resources (languageVersion 2.0)"
    law_tpl = _nested(main["resources"][m.group(1)])
    law = _one(law_tpl, "Microsoft.OperationalInsights/workspaces")
    assert law_tpl["outputs"][m.group(2)]["value"] == (
        f"[resourceId('Microsoft.OperationalInsights/workspaces', {law['name'][1:-1]})]"), (
        f"diagnostic workspace output is not the workspace id: {law_tpl['outputs'][m.group(2)]}")


TREE_CHECKS = {
    "deployments_inline": _check_deployments_inline,
    "diagnostics": _check_diagnostics,
    "no_child_security_rules": _check_no_child_security_rules,
    "resource_inventory": _check_resource_inventory,
    "role_assignments": _check_role_assignments,
    "network": _check_network,
    "environment": _check_environment,
}


# --------------------------------------------------------------------------- build


def test_templates_exist():
    names = {t.relative_to(INFRA).as_posix() for t in TEMPLATES}
    assert {"main.bicep", "constants.bicep", "modules/network.bicep",
            "modules/containerAppsEnv.bicep", "modules/acr.bicep",
            "modules/logAnalytics.bicep", "modules/identities.bicep"} <= names


@pytest.mark.parametrize("template", TEMPLATES, ids=lambda t: t.relative_to(INFRA).as_posix())
def test_bicep_build_is_clean(template):
    _, diagnostics = _build(template)
    assert not re.search(r"\b(Warning|Error)\b", diagnostics), diagnostics


# --------------------------------------------------------------------------- placement


def test_main_is_subscription_scope_and_creates_the_one_rg():
    tpl, _ = _build(MAIN)
    assert "subscriptionDeploymentTemplate" in tpl["$schema"]
    rg = _one(tpl, "Microsoft.Resources/resourceGroups")
    assert rg["name"] == "[variables('resourceGroupName')]"
    assert tpl["variables"]["resourceGroupName"] == "rg-lf-agent-poc"
    assert tpl["variables"]["location"] == "swedencentral"
    # Every module deploys into that RG, and nothing else is created at subscription scope.
    for r in _resources(tpl):
        if r["type"] == "Microsoft.Resources/deployments":
            assert r["resourceGroup"] == "[variables('resourceGroupName')]", r["name"]
            assert "subscriptionId" not in r, r["name"]
        else:
            assert r["type"] == "Microsoft.Resources/resourceGroups", r["type"]
    # Modules do not nest further deployments.
    for r, _, deployment in _tree(tpl):
        if deployment is not None:
            assert r["type"] != "Microsoft.Resources/deployments", f"nested deployment {r['name']}"


def test_region_is_single_sourced():
    """Mini region guard: placement literals live in constants.bicep only."""
    literals = [_const("location"), _const("serviceTagRegion"), _const("resourceGroupName")]
    for t in TEMPLATES:
        if t == CONSTANTS:
            continue
        code = _strip_comments(t.read_text())
        rel = t.relative_to(ROOT)
        for lit in literals:
            assert lit.lower() not in code.lower(), f"{rel}: hardcodes {lit!r}"
        assert not re.search(r"\b(resourceGroup|deployment)\(\)\.location", code), f"{rel}: defaults location"
        assert not re.search(r"\blocation:\s*'", code), f"{rel}: literal location"
        assert not re.search(r"^\s*param\s+location\b", code, re.M), f"{rel}: location must not be a param"
    assert _const("serviceTagRegion").lower() == _const("location").lower()


# --------------------------------------------------------------------------- tree contract


def test_resource_inventory_is_exactly_the_allowlist():
    tpl, _ = _build(MAIN)
    _check_resource_inventory(tpl)


def test_nsg_rules_are_inline_only():
    tpl, _ = _build(MAIN)
    _check_no_child_security_rules(tpl)


def test_nsg_limits_egress_to_gateway_path_and_aca_platform_tags():
    """Gateway path + the documented platform service tags, nothing else. Not gateway-only:
    the platform tags are tenant-wide (docs/poc-design.md residual risks; WI#16 closes it)."""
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
    tpl, _ = _build(MAIN)
    _check_environment(tpl)
    env_tpl, _ = _build(INFRA / "modules" / "containerAppsEnv.bicep")
    env = _one(env_tpl, "Microsoft.App/managedEnvironments")["properties"]
    assert env["zoneRedundant"] is False
    assert [p["workloadProfileType"] for p in env["workloadProfiles"]] == ["Consumption"]
    # azure-monitor + diagnostic setting: the workspace shared key is never needed.
    assert env["appLogsConfiguration"] == {"destination": "azure-monitor"}
    diag = _one(env_tpl, "Microsoft.Insights/diagnosticSettings")["properties"]
    assert diag["workspaceId"] == "[parameters('logAnalyticsWorkspaceId')]"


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
_APPEND = "<append>"
MUTATIONS = {
    # name: (file, anchor or _APPEND, replacement, check that must fail, regex its message must match)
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
        "resource_inventory", r"resource counts drifted: .*'Microsoft.Network/networkSecurityGroups': 2"),
    # Subnet attaches an external NAT gateway by id: no new resource, pinned subnet keys.
    "network-subnet-nat-gateway-by-id": (
        "modules/network.bicep", "          delegations: [",
        "          natGateway: {\n            id: '/subscriptions/x/resourceGroups/y/providers/"
        "Microsoft.Network/natGateways/z'\n          }\n          delegations: [",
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
        "modules/network.bicep", "          priority: 110\n          protocol: '*'",
        "          priority: 110\n          protocol: 'Tcp'",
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
}


@pytest.mark.parametrize("mutation", sorted(MUTATIONS))
def test_tree_contract_rejects_mutation(mutation, tmp_path):
    """Each contract check bites: compile a mutated scratch copy of infra/ and expect the
    intended check to fail with the intended message. The mutation must still compile, so
    the check (not Bicep) rejects it."""
    rel, old, new, check, message = MUTATIONS[mutation]
    scratch = tmp_path / "infra"
    shutil.copytree(INFRA, scratch)
    target = scratch / rel
    src = target.read_text()
    if old == _APPEND:
        src += new
    else:
        assert src.count(old) == 1, f"mutation anchor not unique in {rel}"
        src = src.replace(old, new)
    target.write_text(src)

    tpl, _ = _build(scratch / "main.bicep")
    with pytest.raises(AssertionError, match=message):
        TREE_CHECKS[check](tpl)


def test_tree_contract_accepts_unmutated_scratch_copy(tmp_path):
    """Control for the mutation test: the copy mechanism alone does not trip any check."""
    scratch = tmp_path / "infra"
    shutil.copytree(INFRA, scratch)
    tpl, _ = _build(scratch / "main.bicep")
    for check in TREE_CHECKS.values():
        check(tpl)


def _link_module(tpl: dict, symbol: str, *, lower_type: bool = False) -> None:
    dep = tpl["resources"][symbol]
    del dep["properties"]["template"]
    dep["properties"]["templateLink"] = {"uri": "https://example.invalid/unreviewed.json"}
    if lower_type:
        dep["type"] = dep["type"].lower()


@pytest.mark.parametrize("case", ["templateLink", "templateLink-lowercase-type", "template-missing"])
def test_tree_contract_rejects_linked_or_missing_module_template(case):
    """Bicep only emits inline module templates for local modules, so this is synthetic: a
    deployment whose content is not in the compiled tree must fail the walk."""
    tpl = copy.deepcopy(_build(MAIN)[0])
    if case == "template-missing":
        del tpl["resources"]["network"]["properties"]["template"]
        message = r"deployment lf-poc-network has no inline template"
    else:
        _link_module(tpl, "network", lower_type=case.endswith("lowercase-type"))
        message = r"deployment lf-poc-network uses templateLink"
    with pytest.raises(AssertionError, match=message):
        TREE_CHECKS["deployments_inline"](tpl)


# --------------------------------------------------------------------------- credentials


def test_no_stored_credentials_in_sources():
    for t in TEMPLATES:
        code = _strip_comments(t.read_text())
        rel = t.relative_to(ROOT)
        assert not re.search(r"\blist[A-Za-z]*\(", code), f"{rel}: calls a list*() key/secret function"
        assert "@secure" not in code, f"{rel}: declares a secure (secret) parameter"
        assert not re.search(r"sharedKey|connectionString|password|accountKey|clientSecret|customerId",
                             code, re.I), f"{rel}: credential-shaped property"


def test_no_stored_credentials_in_compiled_templates():
    tpl, _ = _build(MAIN)
    blob = json.dumps(tpl)
    assert not re.search(r"\blist[A-Za-z]*\(", blob), "compiled template calls list*()"
    for t in _walk_templates(tpl):
        for section in ("parameters", "outputs"):
            for name, decl in t.get(section, {}).items():
                assert decl.get("type", "").lower() not in ("securestring", "secureobject"), f"{section}.{name}"
                assert not decl.get("metadata", {}).get("__bicep_secure"), f"{section}.{name}"
        for name in t.get("outputs", {}):
            assert not SECRET_NAME.search(name), f"output {name!r} looks like a credential"


# DEFERRED: WI#18 — these (and the zoneRedundant check above) read the module files
# in isolation, not the tree main.bicep deploys; a decoy module bypasses them.
def test_registry_and_workspace_have_local_auth_disabled():
    acr_tpl, _ = _build(INFRA / "modules" / "acr.bicep")
    acr = _one(acr_tpl, "Microsoft.ContainerRegistry/registries")
    assert acr["sku"]["name"] == "Basic"
    assert acr["properties"]["adminUserEnabled"] is False

    law_tpl, _ = _build(INFRA / "modules" / "logAnalytics.bicep")
    law = _one(law_tpl, "Microsoft.OperationalInsights/workspaces")["properties"]
    assert law["features"]["disableLocalAuth"] is True
    assert law["sku"]["name"] == "PerGB2018"


def test_identities_are_user_assigned_managed_identities_only():
    tpl, _ = _build(INFRA / "modules" / "identities.bicep")
    types = {r["type"] for r in _resources(tpl)}
    assert types == {"Microsoft.ManagedIdentity/userAssignedIdentities"}


# --------------------------------------------------------------------------- operator script + gate

_AZ_STUB = r"""#!/usr/bin/env bash
# Test stub for `az`: records argv (fields separated by \x1f) and returns canned output.
# argv is captured first so logging cannot consume it before the `case` below.
args=("$@")
{ printf '%s' "${args[0]-}"; for a in "${args[@]:1}"; do printf '\x1f%s' "$a"; done; printf '\n'; } >> "$AZ_STUB_LOG"
case "${args[*]}" in
  "account show"*) printf 'stub-subscription\tstub-user\n' ;;
  "deployment sub what-if"*) echo "Resource changes: (stub what-if)" ;;
esac
exit 0
"""


def _run_deploy(tmp_path: Path, *args: str) -> tuple[subprocess.CompletedProcess, list[list[str]]]:
    """Run infra/deploy.sh with a stub `az` first (and only) on PATH; return its az calls."""
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    stub = bindir / "az"
    stub.write_text(_AZ_STUB)
    stub.chmod(0o755)
    log = tmp_path / "az-calls.log"
    log.write_text("")
    env = {"PATH": f"{bindir}:/usr/bin:/bin", "AZ_STUB_LOG": str(log), "HOME": str(tmp_path)}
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


def test_deploy_script_rejects_unknown_arguments_without_calling_az(tmp_path):
    proc, calls = _run_deploy(tmp_path, "--yes")
    assert proc.returncode == 2
    assert calls == []


def _assert_no_side_effect_calls(calls: list[list[str]]) -> None:
    for c in calls:
        assert not _is(c, "account", "set"), "deploy.sh must not change the CLI default subscription"
        assert not _is(c, "group"), f"deploy.sh must not create/delete groups directly: {c}"
        if c[0] in ("account", "deployment"):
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


def _check_what_if(result: dict, sub_id: str) -> None:
    """What-if contract, valid both before the first deploy (all Create) and on an already
    deployed RG (NoChange / Modify, plus Ignore for resources not in the template)."""
    location, rg_name = _const("location"), _const("resourceGroupName")
    rg_id = f"/subscriptions/{sub_id}/resourceGroups/{rg_name}".lower()
    assert result["status"] == "Succeeded", result.get("error")
    changes = result["changes"]
    assert changes, "what-if reported no changes"

    by_type: dict[str, list[dict]] = {}
    for c in changes:
        rid, ct = c["resourceId"], c["changeType"]
        assert ct not in ("Delete", "Unsupported"), f"{ct}: {rid} {_change_type(c)} {c.get('unsupportedReason')}"
        assert rid.lower() == rg_id or rid.lower().startswith(rg_id + "/"), f"outside {rg_name}: {rid}"
        if ct == "Ignore":
            # Exists in the RG but is not in the template; what-if has no `after` for it.
            continue
        assert ct in ("Create", "NoChange", "Modify", "Deploy"), f"unexpected changeType {ct}: {rid}"
        after = c.get("after")
        assert after, f"{ct} without an `after` payload: {rid}"
        if "location" in after:
            assert after["location"] == location, rid
        by_type.setdefault(after["type"], []).append(after)

    counts = {t: len(v) for t, v in by_type.items()}
    assert counts == EXPECTED_WHAT_IF_RESOURCES, f"what-if inventory drifted: {counts}"

    # Resolved NSG: the same contract, now with real values.
    (vnet,) = by_type["Microsoft.Network/virtualNetworks"]
    (subnet,) = vnet["properties"]["subnets"]
    (nsg,) = by_type["Microsoft.Network/networkSecurityGroups"]
    _check_nsg(nsg["properties"]["securityRules"], subnet=subnet["properties"]["addressPrefix"],
               acr_tag=f"AzureContainerRegistry.{_const('serviceTagRegion')}")

    (env,) = by_type["Microsoft.App/managedEnvironments"]
    assert env["properties"]["vnetConfiguration"]["internal"] is True, "environment is not internal"
    assert env["properties"]["peerAuthentication"]["mtls"]["enabled"] is True, "mTLS between apps is off"
    assert env["properties"]["zoneRedundant"] is False
    assert "logAnalyticsConfiguration" not in env["properties"].get("appLogsConfiguration", {})

    # Resolved diagnostic setting: on the environment, to the PoC workspace, nothing else.
    (law,) = by_type["Microsoft.OperationalInsights/workspaces"]
    (diag,) = by_type["Microsoft.Insights/diagnosticSettings"]
    assert diag["id"].lower().startswith(
        env["id"].lower() + "/providers/microsoft.insights/diagnosticsettings/"), diag["id"]
    dp = diag["properties"]
    assert (dp.get("workspaceId") or "").lower() == law["id"].lower(), (
        f"diagnostic workspace is not the PoC workspace: {dp.get('workspaceId')}")
    for key, value in dp.items():
        assert key in ("workspaceId", "logs") or not value, f"diagnostic setting has an extra sink: {key}={value!r}"
    _check_diag_logs(dp.get("logs", []), resolved=True)

    (acr,) = by_type["Microsoft.ContainerRegistry/registries"]
    assert acr["sku"]["name"] == "Basic" and acr["properties"]["adminUserEnabled"] is False

    # Resolved role assignments: AcrPull on the registry, one per pull identity.
    identities = {i["id"].lower(): i for i in by_type["Microsoft.ManagedIdentity/userAssignedIdentities"]}
    assert {i["name"] for i in identities.values()} == PULL_IDENTITY_NAMES
    granted = set()
    for ra in by_type["Microsoft.Authorization/roleAssignments"]:
        assert ra["id"].lower().startswith(acr["id"].lower() + "/providers/microsoft.authorization/"), (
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


def _as_deployed(result: dict, change_type: str = "NoChange") -> dict:
    """The same what-if as an already-deployed RG would report it (SIMULATED: no deployment
    exists yet): every entry relabelled `change_type` with resolved principal ids, plus an
    Ignore entry (no `after`) for a resource the template does not manage."""
    deployed = copy.deepcopy(result)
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
        if c["after"]["type"] == "Microsoft.Insights/diagnosticSettings":
            # Read-back shape of a deployed diagnostic setting: empty sinks, retention policy.
            c["after"]["properties"].update(
                storageAccountId=None, eventHubAuthorizationRuleId=None, eventHubName=None,
                marketplacePartnerId=None, serviceBusRuleId=None, metrics=[])
            for log in c["after"]["properties"]["logs"]:
                log.update(categoryGroup=None, retentionPolicy={"days": 0, "enabled": False})
    rg = next(c for c in deployed["changes"] if c["after"]["type"] == "Microsoft.Resources/resourceGroups")
    deployed["changes"].append({"changeType": "Ignore", "resourceId": rg["resourceId"] +
                                "/providers/Microsoft.Insights/actionGroups/unmanaged",
                                "after": None, "before": None})
    return deployed


_FAKE_SUB = "00000000-0000-0000-0000-000000000000"


def _synthetic_what_if() -> dict:
    """A first-deploy what-if result shaped like the live FullResourcePayloads answer."""
    loc, rg = _const("location"), _const("resourceGroupName")
    rg_id = f"/subscriptions/{_FAKE_SUB}/resourceGroups/{rg}"
    prov = rg_id + "/providers/"
    prefix = "10.40.0.0/24"
    law_id = prov + "Microsoft.OperationalInsights/workspaces/log-lf-agent-poc"
    nsg_id = prov + "Microsoft.Network/networkSecurityGroups/nsg-lf-aca-infra"
    vnet_id = prov + "Microsoft.Network/virtualNetworks/vnet-lf-agent-poc"
    env_id = prov + "Microsoft.App/managedEnvironments/cae-lf-agent-poc"
    acr_id = prov + "Microsoft.ContainerRegistry/registries/acrlfagentpocsynthetic"
    ids = {n: prov + "Microsoft.ManagedIdentity/userAssignedIdentities/" + n for n in sorted(PULL_IDENTITY_NAMES)}
    subst = {"<subnet>": prefix, "<acr-tag>": f"AzureContainerRegistry.{_const('serviceTagRegion')}"}
    rules = [{"name": name, "properties": {"direction": direction, "description": name,
                                           **dict(zip(RULE_FIELDS, (subst.get(v, v) for v in spec)))}}
             for direction, expected in (("Inbound", EXPECTED_INBOUND), ("Outbound", EXPECTED_OUTBOUND))
             for name, spec in expected.items()]

    def res(rtype: str, rid: str, **extra) -> dict:
        return {"apiVersion": "synthetic", "id": rid, "name": rid.rsplit("/", 1)[-1], "type": rtype,
                "resourceGroup": rg, **extra}

    afters = [
        {"apiVersion": "synthetic", "id": rg_id, "name": rg, "type": "Microsoft.Resources/resourceGroups",
         "location": loc},
        res("Microsoft.OperationalInsights/workspaces", law_id, location=loc,
            properties={"retentionInDays": 30, "sku": {"name": "PerGB2018"}}),
        res("Microsoft.Network/networkSecurityGroups", nsg_id, location=loc, properties={"securityRules": rules}),
        res("Microsoft.Network/virtualNetworks", vnet_id, location=loc, properties={
            "addressSpace": {"addressPrefixes": ["10.40.0.0/16"]},
            "subnets": [{"name": "snet-aca-infra", "properties": {
                "addressPrefix": prefix, "networkSecurityGroup": {"id": nsg_id},
                "delegations": [{"name": "Microsoft.App.environments",
                                 "properties": {"serviceName": "Microsoft.App/environments"}}]}}]}),
        *[res("Microsoft.ManagedIdentity/userAssignedIdentities", iid, location=loc) for iid in ids.values()],
        res("Microsoft.ContainerRegistry/registries", acr_id, location=loc, sku={"name": "Basic"},
            properties={"adminUserEnabled": False, "zoneRedundancy": "Disabled"}),
        *[res("Microsoft.Authorization/roleAssignments",
              f"{acr_id}/providers/Microsoft.Authorization/roleAssignments/00000000-0000-0000-0000-00000000000{n}",
              properties={"principalId": f"[reference('{iid}', '2023-01-31').principalId]",
                          "roleDefinitionId": f"/subscriptions/{_FAKE_SUB}/providers/Microsoft.Authorization/"
                                              f"roleDefinitions/{ACR_PULL_ROLE_ID}"})
          for n, iid in enumerate(ids.values())],
        res("Microsoft.App/managedEnvironments", env_id, location=loc, properties={
            "appLogsConfiguration": {"destination": "azure-monitor"},
            "peerAuthentication": {"mtls": {"enabled": True}},
            "vnetConfiguration": {"infrastructureSubnetId": vnet_id + "/subnets/snet-aca-infra", "internal": True},
            "zoneRedundant": False}),
        res("Microsoft.Insights/diagnosticSettings",
            env_id + "/providers/Microsoft.Insights/diagnosticSettings/to-log-analytics", properties={
                "logs": [{"category": c, "enabled": True} for c in EXPECTED_LOG_CATEGORIES],
                "workspaceId": law_id}),
    ]
    return {"status": "Succeeded", "error": None,
            "changes": [{"changeType": "Create", "resourceId": a["id"], "before": None, "after": a}
                        for a in afters]}


def _after_of(result: dict, rtype: str) -> dict:
    return next(c["after"] for c in result["changes"] if (c.get("after") or {}).get("type") == rtype)


def _add_create(result: dict, rtype: str, rid: str) -> None:
    result["changes"].append({"changeType": "Create", "resourceId": rid, "before": None, "after": {
        "id": rid, "type": rtype, "name": rid.rsplit("/", 1)[-1], "location": _const("location")}})


def _rg_id(result: dict) -> str:
    return _after_of(result, "Microsoft.Resources/resourceGroups")["id"]


def _wi_extra_public_ip(r):
    _add_create(r, "Microsoft.Network/publicIPAddresses",
                _rg_id(r) + "/providers/Microsoft.Network/publicIPAddresses/pip-sneaky")


def _wi_delete(r):
    nsg = next(c for c in r["changes"] if c["after"]["type"] == "Microsoft.Network/networkSecurityGroups")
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


def _wi_nsg_widened(r):
    for rule in _after_of(r, "Microsoft.Network/networkSecurityGroups")["properties"]["securityRules"]:
        if rule["name"] == "AllowPlatformAzureMonitorOutbound":
            rule["properties"]["destinationAddressPrefix"] = "Internet"


def _wi_diag_storage_sink(r):
    _after_of(r, "Microsoft.Insights/diagnosticSettings")["properties"]["storageAccountId"] = (
        f"/subscriptions/{_FAKE_SUB}/resourceGroups/x/providers/Microsoft.Storage/storageAccounts/z")


def _wi_diag_console_disabled(r):
    _after_of(r, "Microsoft.Insights/diagnosticSettings")["properties"]["logs"][0]["enabled"] = False


def _wi_mtls_off(r):
    _after_of(r, "Microsoft.App/managedEnvironments")["properties"]["peerAuthentication"]["mtls"]["enabled"] = False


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
}


@pytest.mark.parametrize("state", ["first-deploy", "deployed-NoChange", "deployed-Modify"])
def test_what_if_contract_accepts_both_deployment_states(state):
    """First deploy (all Create) and an already-deployed RG (NoChange/Modify, resolved principal
    ids, read-back diagnostic defaults, an Ignore entry without `after`) both pass."""
    result = _synthetic_what_if()
    if state != "first-deploy":
        result = _as_deployed(result, change_type=state.split("-", 1)[1])
        assert any(c["changeType"] == "Ignore" and c["after"] is None for c in result["changes"])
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

    # what-if is read-only: no deployment, no resource group, nothing is created.
    argv = ["deployment", "sub", "what-if", "--subscription", SUBSCRIPTION, "--location", _const("location"),
            "--name", "lf-poc-whatif-test", "--template-file", str(MAIN),
            "--result-format", "FullResourcePayloads", "--no-pretty-print", "-o", "json"]
    assert argv[:3] == ["deployment", "sub", "what-if"]
    proc = _az(*argv, timeout=600)
    assert proc.returncode == 0, f"what-if failed:\n{proc.stderr.strip()[-2000:]}"
    result = json.loads(proc.stdout)

    # The live answer, whichever state the RG is in (not yet deployed, or deployed).
    _check_what_if(result, sub_id)
    # Until an operator runs a real post-apply what-if, the deployed state is simulated from
    # the live first-deploy answer (the synthetic tests above cover the same logic offline).
    if {c["changeType"] for c in result["changes"]} <= {"Create"}:
        _check_what_if(_as_deployed(result), sub_id)
