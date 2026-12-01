#!/usr/bin/env bash
# fapi2: the OIDF FAPI 2.0 Security Profile Final OP plan (tests the engine's OAuth2/FAPI2 authorization server via
# auth-oidc). Its rig (busbar testing/oidf-conformance/oidf.py: the suite's runner, the consent and resource-server
# legs, admin-tokens loaded) is our own Python and is not yet ported to the Rust gate, so this row is NOT RUN: a red
# verdict that fails the job and blocks the qa release until the Rust driver exists (backlog). No copied Python.
set -uo pipefail
: "${CONFORMANCE_OUT:?}"
jq -n --arg t "${BUSBAR_CONFORMANCE_SUBJECT_TEXT:-}" '{suite:"fapi2", status:"not-run", armed:false,
  standard:"OpenID Foundation conformance suite: FAPI 2.0 Security Profile Final (tests engine OAuth2/FAPI2 authorization server via auth-oidc)",
  plan:("fapi2-security-profile-final-test-plan (OP); subject: " + $t), spec_version:"OIDF conformance-suite release-v5.3.3 (7d420f716e49)",
  reason:"OIDF rig not yet ported to the Rust gate"}' > "$CONFORMANCE_OUT/verdict.json"
cat "$CONFORMANCE_OUT/verdict.json"
exit 1
