#!/usr/bin/env bash
# Operator-run deployment of the PoC Azure runtime (WI#12).
#
#   infra/deploy.sh            dry run (default): bicep build + subscription what-if.
#                              Read-only; creates nothing.
#   infra/deploy.sh --apply    the same what-if, then `az deployment sub create
#                              --confirm-with-what-if`, which asks for an
#                              interactive y/N before anything is created.
#
# Only a human operator runs this. Agents and CI never run it (docs/poc-design.md,
# "Azure runtime"). It needs an active `az login` session with rights to create a
# resource group and role assignments in the target subscription. It never runs
# `az account set`: every call passes --subscription, so your CLI default is not
# changed.
#
# Teardown (deletes everything, including the ACA-managed infrastructure RG):
#   az group delete -n rg-lf-agent-poc --subscription development-platfrom-st
set -euo pipefail

SUBSCRIPTION="${LF_POC_SUBSCRIPTION:-development-platfrom-st}"
INFRA_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TEMPLATE="$INFRA_DIR/main.bicep"
CONSTANTS="$INFRA_DIR/constants.bicep"

usage() {
  sed -n '2,10p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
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

# Fail fast: an active session that can see the target subscription.
ACCOUNT="$(az account show --subscription "$SUBSCRIPTION" --query '{name:name, user:user.name}' -o tsv 2>/dev/null)" \
  || die "no az session for subscription '$SUBSCRIPTION' (run: az login)"
echo "subscription: $SUBSCRIPTION  ($ACCOUNT)"
echo "region:       $LOCATION"
echo "rg:           $RESOURCE_GROUP"

echo "== bicep build"
az bicep build --file "$TEMPLATE" --stdout >/dev/null

DEPLOYMENT_NAME="lf-agent-poc-$(date -u +%Y%m%d%H%M%S)"

echo "== what-if (read-only)"
az deployment sub what-if \
  --subscription "$SUBSCRIPTION" \
  --location "$LOCATION" \
  --name "$DEPLOYMENT_NAME" \
  --template-file "$TEMPLATE"

if [[ "$APPLY" -ne 1 ]]; then
  echo "dry run only; nothing was created. Re-run with --apply to deploy."
  exit 0
fi

echo "== deploy (confirm the what-if above to proceed)"
az deployment sub create \
  --subscription "$SUBSCRIPTION" \
  --location "$LOCATION" \
  --name "$DEPLOYMENT_NAME" \
  --template-file "$TEMPLATE" \
  --confirm-with-what-if

echo "deployed. Teardown: az group delete -n $RESOURCE_GROUP --subscription $SUBSCRIPTION"
