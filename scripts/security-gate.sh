#!/usr/bin/env bash
# The mandatory security checks (CLAUDE.md, section 9.5). Every check listed
# here must run and pass: one that fails, is skipped or no longer exists fails
# the gate, and with it the pull request or the release.
set -euo pipefail
cd "$(dirname "$0")/.."

# package <space> test, one per line.
required=(
  # 9.2: every route's access, reviewed, and enforced for each kind of caller.
  "github.com/xiaoxin2016/wvpn/internal/auth TestRouteInventory"
  "github.com/xiaoxin2016/wvpn/internal/auth TestEveryRouteEnforcesItsAccess"
  "github.com/xiaoxin2016/wvpn/internal/auth TestNonAdminIsRefused"
  "github.com/xiaoxin2016/wvpn/internal/auth TestCrossOriginPostIsRefused"
  "github.com/xiaoxin2016/wvpn/internal/rdp TestRouteInventory"
  "github.com/xiaoxin2016/wvpn/internal/rdp TestEveryRouteEnforcesItsAccess"
  "github.com/xiaoxin2016/wvpn/internal/rdp TestOnlyPermittedDesktopsAndHostsGetATicket"
  "github.com/xiaoxin2016/wvpn/cmd/webvpn TestNothingIsServedWithoutSigningIn"
  # 9.1: what a browser receives.
  "github.com/xiaoxin2016/wvpn/cmd/webvpn TestServedAssetsCarryNoComments"
  "github.com/xiaoxin2016/wvpn/internal/auth TestLoginPageRevealsNothing"
  # 9.2b, 9.4: refusals, response fields, paging.
  "github.com/xiaoxin2016/wvpn/internal/webvpn TestProxyEnforcesSitePolicy"
  "github.com/xiaoxin2016/wvpn/internal/auth TestResponsesCarryOnlyApprovedFields"
  "github.com/xiaoxin2016/wvpn/internal/auth TestSessionListPagingIsBounded"
  # 9.3b: a typed desktop is reached where the policy checked it.
  "github.com/xiaoxin2016/wvpn/internal/rdp TestATypedHostIsReachedAtTheAddressItWasCheckedAt"
  "github.com/xiaoxin2016/wvpn/internal/rdp TestAGuacdWithoutCertNameStillGetsTheAddress"
  # Data at rest.
  "github.com/xiaoxin2016/wvpn/internal/store TestConfigSecretsAreSealed"
  "github.com/xiaoxin2016/wvpn/internal/store TestUserListsAreSealed"
)

pkgs=() names=()
for r in "${required[@]}"; do
  pkgs+=("${r% *}") names+=("${r#* }")
done
pattern="^($(printf '%s\n' "${names[@]}" | sort -u | paste -sd'|'))\$"
mapfile -t uniq_pkgs < <(printf '%s\n' "${pkgs[@]}" | sort -u)

out=$(mktemp)
trap 'rm -f "$out"' EXIT
status=0
go test -count=1 -json -run "$pattern" "${uniq_pkgs[@]}" > "$out" || status=$?

fail=0
for r in "${required[@]}"; do
  pkg="${r% *}" name="${r#* }"
  result=$(jq -r --arg p "$pkg" --arg t "$name" \
    'select(.Package == $p and .Test == $t and (.Action == "pass" or .Action == "fail" or .Action == "skip")) | .Action' \
    "$out" | tail -n1)
  case "$result" in
    pass) echo "PASS  ${pkg#github.com/xiaoxin2016/wvpn/} $name" ;;
    "")   echo "MISSING  ${pkg#github.com/xiaoxin2016/wvpn/} $name: the check did not run"; fail=1 ;;
    *)    echo "${result^^}  ${pkg#github.com/xiaoxin2016/wvpn/} $name"; fail=1 ;;
  esac
done
if [ "$fail" -ne 0 ] || [ "$status" -ne 0 ]; then
  jq -r 'select(.Action == "output") | .Output' "$out" | grep -E -- '--- (FAIL|SKIP)|_test.go:[0-9]+:' || true
  echo "security gate: FAILED" >&2
  exit 1
fi
echo "security gate: all ${#required[@]} checks passed"
