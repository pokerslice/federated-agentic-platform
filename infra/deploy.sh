#!/usr/bin/env bash
# Operator-run deployment of the PoC Azure runtime (WI#12).
#
#   infra/deploy.sh            dry run (default): bicep build + subscription what-if.
#                              Read-only; creates nothing.
#   infra/deploy.sh --apply    the same what-if, then `az deployment sub create
#                              --confirm-with-what-if`, which asks for an
#                              interactive y/N before anything is created, then a
#                              read-only `az deployment sub list` to report whether
#                              the deployment was recorded (a declined prompt is not).
#
#   FAP_POC_GATEWAY_STATIC_IP=<ip>  second deployment pass (WI#24): the gateway
#                              environment's static IP (the containerAppsEnvironmentStaticIp
#                              output). Pins the sandbox-to-gateway NSG rules to <ip>/32.
#                              Must be a plain IPv4 address inside the gateway subnet and,
#                              once that environment exists, equal its deployed static IP.
#                              With the environment deployed and the variable unset,
#                              --apply refuses (it would widen the rules back to the whole
#                              gateway subnet) and a dry run warns.
#   FAP_POC_PUSH_HOST_SSH_PUBLIC_KEY=<key>  required (WI#27): the push host admin user's SSH
#                              public key, OpenSSH one-line form (ssh-ed25519 or ssh-rsa).
#                              Not a secret and never used: password login is off and nothing
#                              reaches the VM's SSH port (run-command only). Keep the same value
#                              for every run; Azure does not change a VM's SSH keys in place.
#                              Once the VM exists, the script compares the value with the
#                              deployed key (read-only, never printed): --apply refuses a
#                              different key, a dry run warns.
#   FAP_POC_SUBSCRIPTION=<name>     target subscription (default development-platfrom-st).
# ----
# Only a human operator runs this. Agents and CI never run it (docs/poc-design.md,
# "Azure runtime"). It needs an active `az login` session with rights to create a
# resource group and role assignments in the target subscription, and (WI#16) to create
# a flow log under the existing Network Watcher in NetworkWatcherRG. It never runs
# `az account set`: every call passes --subscription, so your CLI default is not
# changed.
#
# Second deployment pass (WI#24): after the first --apply, set FAP_POC_GATEWAY_STATIC_IP
# to the containerAppsEnvironmentStaticIp output and deploy again; keep it set for every
# later run. Before any deployment call the script checks the value (strict IPv4, inside
# the gateway subnet read from main.bicep's infraSubnetPrefix default) and reads the
# deployed gateway environment's static IP read-only (`az group exists`, `az resource
# list`, `az resource show`; existence is never inferred from error text): a mismatch
# always stops it, as does a set value while that environment does not exist yet (the
# address is only known after the first pass). main.bicep rejects an address outside the
# gateway subnet on its own as well.
#
# Push host (WI#27). One-time prerequisites, both operator-run: the subscription feature
# Microsoft.Compute/EncryptionAtHost must be Registered (the VM sets encryption at host;
# --apply checks it read-only with `az feature show` and stops otherwise, a dry run warns),
# and a public key for FAP_POC_PUSH_HOST_SSH_PUBLIC_KEY. To make one whose private half nobody
# keeps (docs/poc-design.md, push runbook):
#   d="$(mktemp -d)" && ssh-keygen -q -t ed25519 -N '' -C fap-push-placeholder -f "$d/k" \
#     && cat "$d/k.pub" && rm -rf "$d"
#
# Push host cloud-init (WI#27, fix round 2): Azure does not change customData on an existing
# VM, and this script cannot read it back to compare. After an edit to
# infra/push-host/cloud-init.yaml, delete the VM first (its OS disk and NIC go with it), then
# deploy; a reimage would rerun the old cloud-init:
#   az vm delete -g rg-fap-agent-poc -n vm-fap-push --subscription development-platfrom-st
#
# Teardown (deletes everything, including both ACA-managed infrastructure RGs). The VNet
# flow log (WI#16) lives under the subscription's Network Watcher in NetworkWatcherRG, so
# the group delete does not remove it; delete it explicitly:
#   az group delete -n rg-fap-agent-poc --subscription development-platfrom-st
#   az network watcher flow-log delete --location swedencentral --name fl-fap-aca-sandbox \
#     --subscription development-platfrom-st
set -euo pipefail

SUBSCRIPTION="${FAP_POC_SUBSCRIPTION:-development-platfrom-st}"
INFRA_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TEMPLATE="$INFRA_DIR/main.bicep"
CONSTANTS="$INFRA_DIR/constants.bicep"

usage() {
  awk 'NR == 1 { next } /^# ----/ { exit } { sub(/^# ?/, ""); print }' "${BASH_SOURCE[0]}"
}

APPLY=0
case "${1:-}" in
  "") ;;
  --apply) APPLY=1 ;;
  -h|--help) usage; exit 0 ;;
  *) echo "deploy.sh: unknown argument: $1" >&2; usage >&2; exit 2 ;;
esac

die() { echo "deploy.sh: $*" >&2; exit 1; }

command -v az >/dev/null 2>&1 || die "az CLI not found"
[[ -f "$TEMPLATE" ]] || die "template not found: $TEMPLATE"

# Region and RG name come from the single source (constants.bicep), never from here.
read_const() {
  sed -n "s/^var $1 = '\\([^']*\\)'\$/\\1/p" "$CONSTANTS"
}
LOCATION="$(read_const location)"
RESOURCE_GROUP="$(read_const resourceGroupName)"
[[ -n "$LOCATION" && -n "$RESOURCE_GROUP" ]] || die "could not read location/resourceGroupName from $CONSTANTS"

# The gateway subnet and the gateway environment's name come from main.bicep, never from here.
read_main_param() {
  sed -n "s/^param $1 string = '\\([^']*\\)'\$/\\1/p" "$TEMPLATE"
}
GATEWAY_PREFIX="$(read_main_param infraSubnetPrefix)"
GATEWAY_ENV="$(awk "/^module environment /{m=1} m && /^    name: '/{sub(/^    name: '/, \"\"); sub(/'\$/, \"\"); print; exit}" "$TEMPLATE")"
[[ -n "$GATEWAY_PREFIX" && -n "$GATEWAY_ENV" ]] || die "could not read infraSubnetPrefix/the gateway environment name from $TEMPLATE"

# Strict dotted-quad IPv4 (four octets 0-255, no leading zeros) -> 32-bit integer.
ipv4_int() {
  local re='^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})$'
  [[ "$1" =~ $re ]] || return 1
  local o1="${BASH_REMATCH[1]}" o2="${BASH_REMATCH[2]}" o3="${BASH_REMATCH[3]}" o4="${BASH_REMATCH[4]}"
  (( o1 <= 255 && o2 <= 255 && o3 <= 255 && o4 <= 255 )) || return 1
  echo $(( (o1 << 24) | (o2 << 16) | (o3 << 8) | o4 ))
}

# True if the IPv4 address $1 lies inside the CIDR prefix $2.
in_prefix() {
  local ip net len mask
  ip="$(ipv4_int "$1")" || return 1
  [[ "$2" =~ ^([^/]+)/([0-9]{1,2})$ ]] || return 1
  net="$(ipv4_int "${BASH_REMATCH[1]}")" || return 1
  len="${BASH_REMATCH[2]}"
  (( len <= 32 )) || return 1
  mask=$(( len == 0 ? 0 : (0xFFFFFFFF << (32 - len)) & 0xFFFFFFFF ))
  (( (ip & mask) == (net & mask) ))
}

# Second-pass value: checked before any az call.
STATIC_IP="${FAP_POC_GATEWAY_STATIC_IP:-}"
if [[ -n "$STATIC_IP" ]]; then
  ipv4_int "$STATIC_IP" >/dev/null \
    || die "FAP_POC_GATEWAY_STATIC_IP is not an IPv4 address (four octets 0-255, no leading zeros): $STATIC_IP"
  in_prefix "$STATIC_IP" "$GATEWAY_PREFIX" \
    || die "FAP_POC_GATEWAY_STATIC_IP $STATIC_IP is outside the gateway subnet $GATEWAY_PREFIX"
fi

# The push host's SSH public key (WI#27): checked before any az call. One line, an OpenSSH
# public key type and base64 body, an optional comment; never anything private.
PUSH_KEY="${FAP_POC_PUSH_HOST_SSH_PUBLIC_KEY:-}"
[[ -n "$PUSH_KEY" ]] || die "FAP_POC_PUSH_HOST_SSH_PUBLIC_KEY is not set: the push host needs an SSH public key" \
  "(see the header of this script for a one-line way to make one)"
key_re='^(ssh-ed25519|ssh-rsa) [A-Za-z0-9+/]+={0,2}( [^[:space:]]+)?$'
[[ "$PUSH_KEY" =~ $key_re && "$PUSH_KEY" != *PRIVATE* ]] \
  || die "FAP_POC_PUSH_HOST_SSH_PUBLIC_KEY is not a one-line OpenSSH public key (ssh-ed25519 or ssh-rsa)"

# Fail fast: an active session that can see the target subscription.
ACCOUNT="$(az account show --subscription "$SUBSCRIPTION" --query '{name:name, user:user.name}' -o tsv 2>/dev/null)" \
  || die "no az session for subscription '$SUBSCRIPTION' (run: az login)"
echo "subscription: $SUBSCRIPTION  ($ACCOUNT)"
echo "region:       $LOCATION"
echo "rg:           $RESOURCE_GROUP"

# The push host sets encryption at host, which needs this subscription feature (WI#27).
# Read-only; decided from the exact state string only. --apply stops unless Registered (a
# failed deployment can leave the firewall running); a dry run warns.
EAH_STATE="$(az feature show --namespace Microsoft.Compute --name EncryptionAtHost \
  --subscription "$SUBSCRIPTION" --query properties.state -o tsv 2>/dev/null)" || EAH_STATE="unknown (lookup failed)"
if [[ "$EAH_STATE" != "Registered" ]]; then
  eah_msg="feature Microsoft.Compute/EncryptionAtHost is '$EAH_STATE', not Registered; the push host needs it:"
  eah_msg="$eah_msg az feature register --namespace Microsoft.Compute --name EncryptionAtHost --subscription $SUBSCRIPTION"
  eah_msg="$eah_msg (then, once it reports Registered: az provider register -n Microsoft.Compute --subscription $SUBSCRIPTION)"
  [[ "$APPLY" -ne 1 ]] || die "$eah_msg"
  echo "deploy.sh: WARNING: $eah_msg; --apply would refuse" >&2
fi

# The deployed gateway environment's static IP (read-only). Existence is decided from
# structured answers only, never from error text: an exact true/false from `group exists`,
# then an exact 0/1 count of environments of that name, then `resource show` only when the
# count is 1. Any other answer or a non-zero exit stops the script rather than guessing.
[[ "$GATEWAY_ENV" =~ ^[a-z0-9-]+$ ]] || die "unexpected gateway environment name in $TEMPLATE: $GATEWAY_ENV"
RG_EXISTS="$(az group exists --name "$RESOURCE_GROUP" --subscription "$SUBSCRIPTION")" \
  || die "could not check whether resource group $RESOURCE_GROUP exists"
case "$RG_EXISTS" in
  false) ENV_COUNT=0 ;;
  true)
    ENV_COUNT="$(az resource list --resource-group "$RESOURCE_GROUP" --subscription "$SUBSCRIPTION" \
      --resource-type Microsoft.App/managedEnvironments --query "length([?name=='$GATEWAY_ENV'])" -o tsv)" \
      || die "could not list environments in $RESOURCE_GROUP"
    [[ "$ENV_COUNT" == 0 || "$ENV_COUNT" == 1 ]] \
      || die "unexpected count of environments named $GATEWAY_ENV in $RESOURCE_GROUP: '$ENV_COUNT'"
    ;;
  *) die "unexpected answer from az group exists for $RESOURCE_GROUP: '$RG_EXISTS'" ;;
esac
DEPLOYED_IP=""
if [[ "$ENV_COUNT" == 1 ]]; then
  DEPLOYED_IP="$(az resource show --subscription "$SUBSCRIPTION" --resource-group "$RESOURCE_GROUP" \
    --name "$GATEWAY_ENV" --resource-type Microsoft.App/managedEnvironments \
    --query properties.staticIp -o tsv)" \
    || die "could not read gateway environment $GATEWAY_ENV"
  ipv4_int "$DEPLOYED_IP" >/dev/null \
    || die "gateway environment $GATEWAY_ENV exists but reports no usable static IP: '$DEPLOYED_IP'"
fi

# The push host's deployed SSH public key (WI#27, fix round 1 R9), read-only. Azure does not
# change a VM's SSH keys in place, so a different key would fail the deployment part-way, with
# the firewall already billing. Existence is decided like the environment's (an exact 0/1
# count, then a show); the keys are compared by type and body (a comment is ignored) and are
# never printed.
PUSH_VM="$(awk "/^module pushHost /{m=1} m && /^    name: '/{sub(/^    name: '/, \"\"); sub(/'\$/, \"\"); print; exit}" "$TEMPLATE")"
[[ "$PUSH_VM" =~ ^[a-z0-9-]+$ ]] || die "could not read the push host VM name from $TEMPLATE: '$PUSH_VM'"
VM_COUNT=0
if [[ "$RG_EXISTS" == true ]]; then
  VM_COUNT="$(az resource list --resource-group "$RESOURCE_GROUP" --subscription "$SUBSCRIPTION" \
    --resource-type Microsoft.Compute/virtualMachines --query "length([?name=='$PUSH_VM'])" -o tsv)" \
    || die "could not list virtual machines in $RESOURCE_GROUP"
  [[ "$VM_COUNT" == 0 || "$VM_COUNT" == 1 ]] \
    || die "unexpected count of virtual machines named $PUSH_VM in $RESOURCE_GROUP: '$VM_COUNT'"
fi
if [[ "$VM_COUNT" == 1 ]]; then
  DEPLOYED_KEY="$(az resource show --subscription "$SUBSCRIPTION" --resource-group "$RESOURCE_GROUP" \
    --name "$PUSH_VM" --resource-type Microsoft.Compute/virtualMachines \
    --query 'properties.osProfile.linuxConfiguration.ssh.publicKeys[0].keyData' -o tsv)" \
    || die "could not read push host $PUSH_VM's SSH public key"
  read -r deployed_type deployed_body _ <<<"$DEPLOYED_KEY" || true
  read -r push_type push_body _ <<<"$PUSH_KEY"
  [[ "${deployed_type:-}" =~ ^(ssh-ed25519|ssh-rsa)$ && "${deployed_body:-}" =~ ^[A-Za-z0-9+/]+={0,2}$ ]] \
    || die "push host $PUSH_VM exists but reports no usable SSH public key"
  if [[ "$deployed_type $deployed_body" != "$push_type $push_body" ]]; then
    key_msg="FAP_POC_PUSH_HOST_SSH_PUBLIC_KEY differs from the key deployed on $PUSH_VM, and Azure does not"
    key_msg="$key_msg change a VM's SSH keys in place (the deployment would fail part-way). Pass the deployed"
    key_msg="$key_msg key (az vm show -g $RESOURCE_GROUP -n $PUSH_VM --subscription $SUBSCRIPTION --query"
    key_msg="$key_msg osProfile.linuxConfiguration.ssh.publicKeys[0].keyData -o tsv) or delete the VM first"
    [[ "$APPLY" -ne 1 ]] || die "$key_msg"
    echo "deploy.sh: WARNING: $key_msg; --apply would refuse" >&2
  fi
fi

# The same parameters go to what-if and create, as one --parameters list: the push host's
# public key always, gatewayStaticIp on the second pass.
PARAMS=(--parameters "pushHostSshPublicKey=$PUSH_KEY")
if [[ -z "$DEPLOYED_IP" ]]; then
  [[ -z "$STATIC_IP" ]] || die "FAP_POC_GATEWAY_STATIC_IP is set but gateway environment $GATEWAY_ENV" \
    "does not exist yet; its static IP is only known after the first pass (unset it)"
  echo "gateway:      whole gateway subnet (first pass; $GATEWAY_ENV not deployed yet)"
elif [[ -n "$STATIC_IP" ]]; then
  [[ "$STATIC_IP" == "$DEPLOYED_IP" ]] \
    || die "FAP_POC_GATEWAY_STATIC_IP $STATIC_IP does not match $GATEWAY_ENV's deployed static IP $DEPLOYED_IP"
  PARAMS+=("gatewayStaticIp=$STATIC_IP")
  echo "gateway:      $STATIC_IP/32 (second pass; matches the deployed static IP)"
elif [[ "$APPLY" -eq 1 ]]; then
  die "$GATEWAY_ENV is deployed (static IP $DEPLOYED_IP): set FAP_POC_GATEWAY_STATIC_IP=$DEPLOYED_IP;" \
    "without it the sandbox-to-gateway rules widen back to the whole gateway subnet"
else
  echo "deploy.sh: WARNING: $GATEWAY_ENV is deployed (static IP $DEPLOYED_IP) but" \
    "FAP_POC_GATEWAY_STATIC_IP is unset; this what-if previews the rules widened back to the" \
    "whole gateway subnet, and --apply would refuse" >&2
  echo "gateway:      whole gateway subnet (dry run only; --apply needs FAP_POC_GATEWAY_STATIC_IP=$DEPLOYED_IP)"
fi

echo "== bicep build"
az bicep build --file "$TEMPLATE" --stdout >/dev/null

DEPLOYMENT_NAME="fap-agent-poc-$(date -u +%Y%m%d%H%M%S)"

echo "== what-if (read-only)"
az deployment sub what-if \
  --subscription "$SUBSCRIPTION" \
  --location "$LOCATION" \
  --name "$DEPLOYMENT_NAME" \
  --template-file "$TEMPLATE" \
  "${PARAMS[@]}"

if [[ "$APPLY" -ne 1 ]]; then
  echo "dry run only; nothing was created. Re-run with --apply to deploy."
  exit 0
fi

teardown_hint() {
  echo "Teardown: az group delete -n $RESOURCE_GROUP --subscription $SUBSCRIPTION"
  echo "     and: az network watcher flow-log delete --location $LOCATION --name fl-fap-aca-sandbox --subscription $SUBSCRIPTION"
}

echo "== deploy (confirm the what-if above to proceed)"
# A failed deployment can leave resources running, Azure Firewall Basic among them (about
# USD 290 a month): fix and deploy again, or tear down (WI#16).
if ! az deployment sub create \
  --subscription "$SUBSCRIPTION" \
  --location "$LOCATION" \
  --name "$DEPLOYMENT_NAME" \
  --template-file "$TEMPLATE" \
  "${PARAMS[@]}" \
  --confirm-with-what-if; then
  echo "deploy.sh: deployment failed or was aborted; it may have created resources that keep" \
    "running and billing (Azure Firewall Basic is about USD 290 a month). Check, then fix and" \
    "deploy again, or tear down:" >&2
  teardown_hint >&2
  exit 1
fi

# A declined --confirm-with-what-if prompt also exits 0, so the outcome is read back
# (read-only) from the deployment record rather than assumed: a declined prompt leaves no
# record of this deployment name (unique to the second), so the answer is its state or empty.
# Decided from that structured answer only, never from az's text output.
if ! STATE="$(az deployment sub list --subscription "$SUBSCRIPTION" \
  --query "[?name=='$DEPLOYMENT_NAME'].properties.provisioningState" -o tsv)"; then
  echo "deploy.sh: could not read back deployment $DEPLOYMENT_NAME. If you declined the prompt," \
    "nothing was created; otherwise check it in the portal and tear down if needed:" >&2
  teardown_hint >&2
  exit 1
fi
case "$STATE" in
  "") echo "no deployment $DEPLOYMENT_NAME was recorded: the prompt was declined, nothing was created." ;;
  Succeeded)
    echo "deployed ($DEPLOYMENT_NAME: Succeeded)."
    teardown_hint
    ;;
  *)
    echo "deploy.sh: deployment $DEPLOYMENT_NAME reports state '$STATE'; it may have created" \
      "resources that keep running and billing. Check, then fix and deploy again, or tear down:" >&2
    teardown_hint >&2
    exit 1
    ;;
esac
