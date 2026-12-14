#!/usr/bin/env bash
# Writes the offline fixture for test/sql/env/aws_secret_profile_dispatch.test and prints
# the environment the test needs. Typical use:
#
#   eval "$(scripts/credential_dispatch_test/start_fixture.sh)"
#   build/release/test/unittest test/sql/env/aws_secret_profile_dispatch.test
#
# Everything is local and deterministic: the config file carries one profile per credential
# source the dispatch understands (SSO with a missing token, SSO with an expired token,
# credential_process, static keys in the config file, static keys in the credentials file),
# and the SSO token cache is pre-seeded so no statement ever contacts a network endpoint.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STATE_DIR="${1:-$(mktemp -d /tmp/duckdb_aws_dispatch_fixture.XXXXXX)}"
PYTHON="${PYTHON:-python3}"

mkdir -p "$STATE_DIR/sso/cache"

cat > "$STATE_DIR/aws_config" <<EOF
[profile sso-missing-token]
sso_start_url = https://dispatch-test.awsapps.com/start
sso_region = eu-west-1
sso_account_id = 123456789012
sso_role_name = DispatchTestRole
region = eu-west-1

[sso-session dispatch-session]
sso_start_url = https://dispatch-test-2.awsapps.com/start
sso_region = eu-west-1
sso_registration_scopes = sso:account:access

[profile sso-expired-token]
sso_session = dispatch-session
sso_account_id = 123456789012
sso_role_name = DispatchTestRole
region = eu-west-1

[profile dispatch-process]
credential_process = $PYTHON -I $SCRIPT_DIR/credential_process.py
region = eu-west-1

[profile dispatch-config-keys]
aws_access_key_id = dispatch_config_only_key
aws_secret_access_key = dispatch_config_only_secret
region = eu-west-1

[profile dispatch-both-keys-and-process]
credential_process = $PYTHON -I $SCRIPT_DIR/credential_process.py
region = eu-west-1

[profile dispatch-login]
login_session = arn:aws:signin::123456789012:session/duckdb-dispatch-test
region = eu-west-1

[profile dispatch-no-source]
region = eu-west-1

[profile dispatch-merged-sso]
region = eu-west-1
EOF

cat > "$STATE_DIR/aws_credentials" <<EOF
[dispatch-credfile-keys]
aws_access_key_id = dispatch_credentials_file_key
aws_secret_access_key = dispatch_credentials_file_secret

[dispatch-both-keys-and-process]
aws_access_key_id = dispatch_both_static_key
aws_secret_access_key = dispatch_both_static_secret

[dispatch-merged-sso]
sso_start_url = https://dispatch-test.awsapps.com/start
sso_region = eu-west-1
sso_account_id = 123456789012
sso_role_name = DispatchTestRole
EOF

# The SDK keys the token cache on sha1(sso_session name) when the profile uses an
# sso-session block, and on sha1(sso_start_url) for legacy profiles. Seed an expired
# token for the sso-session profile; the legacy profile gets no cache entry at all.
"$PYTHON" -I - "$STATE_DIR" <<'EOF'
import hashlib
import json
import sys

state_dir = sys.argv[1]
hashed = hashlib.sha1(b"dispatch-session").hexdigest()
token = {
    "accessToken": "dispatch-expired-access-token",
    "expiresAt": "2020-01-01T00:00:00Z",
    "region": "eu-west-1",
    "startUrl": "https://dispatch-test-2.awsapps.com/start",
}
with open(f"{state_dir}/sso/cache/{hashed}.json", "w", encoding="utf-8") as handle:
    json.dump(token, handle)
EOF

echo "export DUCKDB_AWS_DISPATCH_FIXTURE=$STATE_DIR"
echo "export AWS_CONFIG_FILE=$STATE_DIR/aws_config"
echo "export AWS_SHARED_CREDENTIALS_FILE=$STATE_DIR/aws_credentials"
