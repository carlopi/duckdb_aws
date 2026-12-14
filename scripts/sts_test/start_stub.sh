#!/usr/bin/env bash
# Launches the offline STS stub for test/sql/env/aws_secret_sts_stub.test and prints the
# environment the test needs. Typical use:
#
#   eval "$(scripts/sts_test/start_stub.sh)"
#   build/release/test/unittest test/sql/env/aws_secret_sts_stub.test
#   kill "$DUCKDB_AWS_STS_STUB_PID"
#
# AssumeRole requests reach the local stub through AWS_ENDPOINT_URL_STS (which the
# credential_chain STS client resolves the way the CLI does); the stub logs every request
# and answers canned credentials, so sessions names, durations, external ids and the real
# expiration can be asserted without contacting AWS. The stub refuses DurationSeconds
# above <state>/max_duration.txt with the exact ValidationError document real STS sends.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STATE_DIR="${1:-$(mktemp -d /tmp/duckdb_aws_sts_stub.XXXXXX)}"
PYTHON="${PYTHON:-python3}"

mkdir -p "$STATE_DIR"

cat > "$STATE_DIR/aws_config" <<EOF
[profile stub-role]
role_arn = arn:aws:iam::111111111111:role/StubRole
source_profile = stub-base
role_session_name = profile-session-name
duration_seconds = 1800
region = eu-west-1

[profile stub-role-plain]
role_arn = arn:aws:iam::111111111111:role/StubRole
source_profile = stub-base
region = eu-west-1

[profile stub-role-nested]
role_arn = arn:aws:iam::111111111111:role/NestedRole
source_profile = stub-role-plain
role_session_name = nested-session
region = eu-west-1

[profile stub-sso-source]
sso_start_url = https://sts-stub-test.awsapps.com/start
sso_region = eu-west-1
sso_account_id = 123456789012
sso_role_name = StubSsoRole
region = eu-west-1

[profile stub-role-sso]
role_arn = arn:aws:iam::111111111111:role/SsoSourcedRole
source_profile = stub-sso-source
role_session_name = sso-sourced-session
region = eu-west-1

[profile stub-cycle-a]
role_arn = arn:aws:iam::111111111111:role/CycleA
source_profile = stub-cycle-b
region = eu-west-1

[profile stub-cycle-b]
role_arn = arn:aws:iam::111111111111:role/CycleB
source_profile = stub-cycle-a
region = eu-west-1

[profile stub-cred-env]
role_arn = arn:aws:iam::111111111111:role/EnvSourcedRole
credential_source = Environment
role_session_name = env-sourced-session
region = eu-west-1

[profile stub-cred-unknown]
role_arn = arn:aws:iam::111111111111:role/UnknownSourcedRole
credential_source = Banana
region = eu-west-1

[profile stub-role-merged]
region = eu-west-1

[profile stub-cred-merged]
region = eu-west-1

[profile stub-external-id]
external_id = profile-ext-id
source_profile = stub-base
region = eu-west-1

[profile stub-bad-duration]
role_arn = arn:aws:iam::111111111111:role/BadDurationRole
source_profile = stub-base
duration_seconds = 100
region = eu-west-1
EOF

cat > "$STATE_DIR/aws_credentials" <<EOF
[stub-base]
aws_access_key_id = stub_base_key
aws_secret_access_key = stub_base_secret

[stub-base2]
aws_access_key_id = stub_base2_key
aws_secret_access_key = stub_base2_secret

[default]
aws_access_key_id = stub_default_key
aws_secret_access_key = stub_default_secret

[stub-role-merged]
role_arn = arn:aws:iam::111111111111:role/MergedRole
source_profile = stub-base
role_session_name = merged-session
duration_seconds = 2100

[stub-cred-merged]
role_arn = arn:aws:iam::111111111111:role/MergedEnvRole
credential_source = Environment
role_session_name = merged-env-session
EOF

# AssumeRole calls above this duration get the MaxSessionDuration ValidationError
echo 3600 > "$STATE_DIR/max_duration.txt"
: > "$STATE_DIR/requests.log"

"$PYTHON" -I "$SCRIPT_DIR/stub_sts_server.py" "$STATE_DIR" > "$STATE_DIR/server.out" 2> "$STATE_DIR/server.err" &
SERVER_PID=$!

PORT=""
for _ in $(seq 1 50); do
    PORT="$(sed -n 's/^LISTENING //p' "$STATE_DIR/server.out" 2>/dev/null | head -n1)"
    [ -n "$PORT" ] && break
    sleep 0.1
done
if [ -z "$PORT" ]; then
    kill "$SERVER_PID" 2>/dev/null || true
    echo "echo 'stub STS server failed to start; see $STATE_DIR/server.err' >&2; false"
    exit 1
fi

echo "export DUCKDB_AWS_STS_STUB_STATE=$STATE_DIR"
echo "export DUCKDB_AWS_STS_STUB_PID=$SERVER_PID"
echo "export AWS_ENDPOINT_URL_STS=http://127.0.0.1:$PORT"
echo "export AWS_CONFIG_FILE=$STATE_DIR/aws_config"
echo "export AWS_SHARED_CREDENTIALS_FILE=$STATE_DIR/aws_credentials"
echo "export AWS_ACCESS_KEY_ID=stub_env_key"
echo "export AWS_SECRET_ACCESS_KEY=stub_env_secret"
echo "export AWS_REGION=eu-west-1"
# A user-set app id replaces the extension's app/duckdb/<version> User-Agent token; clear it so
# the suite's User-Agent assertions see the default
echo "export AWS_SDK_UA_APP_ID="
