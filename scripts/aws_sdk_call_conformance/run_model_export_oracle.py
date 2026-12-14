#!/usr/bin/env python3
"""The SQL contract's model-export oracle: aws_sdk_model_files round-trips through botocore.

aws_sdk_model_files(service) emits botocore-shaped model files (service-2.json,
paginators-1.json, waiters-2.json, endpoint-rule-set-1.json). This runner proves three
things about them, for a protocol-diverse service set (default: 20 services):

  1. LOAD      botocore (the pip install) loads the exported files as a data path and
               creates a client from them; the AWS CLI loads them via AWS_DATA_PATH
               (--generate-cli-skeleton, compared against the original checkout's).
  2. REQUESTS  for every operation, the request botocore serializes from the EXPORTED
               model is byte-identical (minus signature/date/invocation-id headers) to
               the one it serializes from the ORIGINAL checkout, over the same generated
               inputs the conformance sweep uses.
  3. NAMES    the contract's cli_name columns (aws_sdk_operations, aws_sdk_shape) match
               botocore's xform_name(name, '-') exactly, over every operation and every
               distinct member name the shape walk reaches.

Verdicts per operation: PASS / FAIL / EXCLUDED (event-stream inputs, inputs the generator
cannot build, operations botocore itself cannot serialize from the original model).

Usage:
  python3 run_model_export_oracle.py --data /path/to/botocore/botocore/data \
      --duckdb build/release/duckdb --extension build/release/extension/aws/aws.duckdb_extension \
      [--services s3,sts,...] [--max-ops N] [--skip-awscli] [--report out.md]

Nothing leaves the machine: requests are captured at before-send, the CLI only generates
skeletons. The exported files come from the baked models, so --data must be the checkout
the bake came from (aws_sdk_models_version() prints it), or diffs are model-revision skew.
"""

import argparse
import collections
import json
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import common  # noqa: E402
from common import Unbuildable, generate_inputs, input_has_eventstream, load_model  # noqa: E402
from duckdb_runner import run_checked_cli  # noqa: E402

# Protocol-diverse default set: json, rest-json, query, rest-xml, ec2 and
# query-compatible/CBOR-era services, plus the ones other duckdb-aws components lean on.
DEFAULT_SERVICES = (
    "s3,ec2,sts,iam,sqs,sns,dynamodb,lambda,athena,glue,kms,secretsmanager,"
    "cloudformation,cloudwatch,logs,route53,redshift,redshift-serverless,s3tables,kinesis"
)

#: Headers that legitimately differ between two botocore serializations of the same
#: request (signing time, invocation id, UA); everything else must match exactly.
VOLATILE_HEADERS = {"authorization", "x-amz-date", "amz-sdk-invocation-id", "amz-sdk-request", "user-agent"}

#: data-directory name -> AWS CLI command name, where they differ.
CLI_COMMAND_OF = {"s3": "s3api"}

MARKER = "###EXPORT### "


def sql_quote(text):
    return "'" + text.replace("'", "''") + "'"


def export_model_files(duckdb_cli, extension_path, services, out_dir):
    """Write aws_sdk_model_files(service) for every service under out_dir; returns
    {service: [file names]} and the reported contract version."""
    lines = [
        ".bail on",
        ".mode json",
        ".headers off",
        f"LOAD {sql_quote(os.path.abspath(extension_path))};",
        "SET autoinstall_known_extensions=false; SET autoload_known_extensions=false;",
        f".print {MARKER}version",
        "SELECT aws_sdk_contract_version() AS v;",
    ]
    for service in services:
        lines.append(f".print {MARKER}{service}")
        lines.append(f"SELECT file_name, content FROM aws_sdk_model_files({sql_quote(service)});")
    stdout = run_checked_cli(duckdb_cli, lines, MARKER, "model export batch")

    sections = collections.defaultdict(list)
    current = None
    for line in stdout.splitlines():
        if line.startswith(MARKER):
            current = line[len(MARKER):].strip()
        elif current is not None and line.strip():
            sections[current].append(line)

    exported = {}
    for service in services:
        rows = json.loads("\n".join(sections.get(service, [])) or "[]")
        if not rows:
            raise RuntimeError(f"aws_sdk_model_files('{service}') returned no rows")
        names = []
        for row in rows:
            rel = row["file_name"]
            if ".." in rel or rel.startswith("/"):
                raise RuntimeError(f"refusing suspicious exported path {rel!r}")
            path = os.path.join(out_dir, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as f:
                f.write(row["content"])
            names.append(os.path.basename(rel))
        exported[service] = names
    version_rows = json.loads("\n".join(sections.get("version", [])) or "[]")
    contract_version = version_rows[0]["v"] if version_rows else None
    return exported, contract_version


def run_sectioned_batch(duckdb_cli, extension_path, lines, label):
    stdout = run_checked_cli(duckdb_cli, [
        ".bail on",
        ".mode json",
        ".headers off",
        f"LOAD {sql_quote(os.path.abspath(extension_path))};",
        "SET autoinstall_known_extensions=false; SET autoload_known_extensions=false;",
    ] + lines, MARKER, label)
    sections = collections.defaultdict(list)
    current = None
    for line in stdout.splitlines():
        if line.startswith(MARKER):
            current = line[len(MARKER):].strip()
        elif current is not None and line.strip():
            sections[current].append(line)
    return sections


def fetch_cli_names(duckdb_cli, extension_path, services, max_ops):
    """(kind, model name, duckdb cli_name) triples from aws_sdk_operations and
    aws_sdk_shape, for the xform_name parity check."""
    limit = f" LIMIT {max_ops}" if max_ops else ""
    lines = []
    for service in services:
        lines.append(f".print {MARKER}ops:{service}")
        lines.append(f"SELECT operation AS n, cli_name AS c FROM aws_sdk_operations({sql_quote(service)}) "
                     f"ORDER BY operation{limit};")
    sections = run_sectioned_batch(duckdb_cli, extension_path, lines, "cli-name ops batch")

    triples = []
    operations_of = {}
    for key, rows_text in sections.items():
        _, _, service = key.partition(":")
        rows = json.loads("\n".join(rows_text) or "[]")
        operations_of[service] = [row["n"] for row in rows]
        for row in rows:
            triples.append((f"{service} operation", row["n"], row["c"]))

    # Member cli_names come from aws_sdk_shape's cli_name column (the v2 shape_json
    # document carries the OPERATION's cli_name only). aws_sdk_shape binds per
    # (service, operation), so this is one statement per operation, one section each.
    lines = []
    for service in services:
        for op_name in operations_of.get(service, []):
            lines.append(f".print {MARKER}shape:{service}:{op_name}")
            lines.append(f"SELECT member AS n, cli_name AS c FROM aws_sdk_shape({sql_quote(service)}, "
                         f"{sql_quote(op_name)}) WHERE member IS NOT NULL;")
    sections = run_sectioned_batch(duckdb_cli, extension_path, lines, "cli-name shapes batch")
    seen = collections.defaultdict(set)
    for key, rows_text in sections.items():
        _, service, _ = key.split(":", 2)
        for row in json.loads("\n".join(rows_text) or "[]"):
            if row["n"] not in seen[service]:
                seen[service].add(row["n"])
                triples.append((f"{service} member", row["n"], row["c"]))
    return triples


def make_oracle_session(data_path):
    import botocore_oracle

    session = botocore_oracle.make_session()
    # Per-session data path (what AWS_DATA_PATH would set process-wide): the loader
    # component is created from the 'data_path' config variable.
    session.set_config_variable("data_path", data_path)
    return session


def strip_volatile(headers):
    return {k.lower(): v for k, v in headers.items() if k.lower() not in VOLATILE_HEADERS}


def request_fingerprint(request):
    body = request["body"]
    if isinstance(body, str):
        body = body.encode()
    return {
        "method": request["method"],
        "url": request["url"],
        "headers": strip_volatile(request["headers"]),
        "body": body,
    }


def first_diff(expected, actual):
    if expected["method"] != actual["method"]:
        return f"method: original={expected['method']} exported={actual['method']}"
    if expected["url"] != actual["url"]:
        return f"url: original={expected['url']} exported={actual['url']}"
    for name in sorted(set(expected["headers"]) | set(actual["headers"])):
        if expected["headers"].get(name) != actual["headers"].get(name):
            return (f"header {name}: original={expected['headers'].get(name)!r} "
                    f"exported={actual['headers'].get(name)!r}")
    if expected["body"] != actual["body"]:
        return f"body: original={expected['body'][:200]!r} exported={actual['body'][:200]!r}"
    return None


def awscli_skeleton(aws_cli, data_path, command, operation_kebab):
    env = dict(os.environ)
    env["AWS_DATA_PATH"] = data_path
    # The skeleton generator must not touch ~/.aws or the network.
    env.setdefault("AWS_DEFAULT_REGION", "us-east-1")
    return subprocess.run(
        [aws_cli, command, operation_kebab, "--generate-cli-skeleton", "input"],
        env=env, capture_output=True, text=True, check=False,
    )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--data", required=True, help="the botocore/botocore/data checkout the bake came from")
    parser.add_argument("--duckdb", default="build/release/duckdb")
    parser.add_argument("--extension", default="build/release/extension/aws/aws.duckdb_extension")
    parser.add_argument("--services", default=DEFAULT_SERVICES, help="comma-separated service set")
    parser.add_argument("--max-ops", type=int, help="cap operations per service (smoke runs)")
    parser.add_argument("--aws-cli", default=shutil.which("aws"), help="the AWS CLI binary (skip check when absent)")
    parser.add_argument("--skip-awscli", action="store_true")
    parser.add_argument("--keep-exported", help="keep the exported data directory here (default: a temp dir)")
    parser.add_argument("--report", help="write the markdown report here")
    args = parser.parse_args()

    data_path = os.path.abspath(args.data)
    services = [s.strip() for s in args.services.split(",") if s.strip()]

    work_dir = args.keep_exported or tempfile.mkdtemp(prefix="aws_sdk_model_export_")
    os.makedirs(work_dir, exist_ok=True)

    print(f"exporting {len(services)} services to {work_dir} ...", flush=True)
    exported, contract_version = export_model_files(args.duckdb, args.extension, services, work_dir)
    for service in services:
        print(f"  {service}: {', '.join(exported[service])}")
    print(f"aws_sdk_contract_version() = {contract_version}")

    import botocore

    print(f"botocore {botocore.__version__} as the oracle")
    session_original = make_oracle_session(data_path)
    session_exported = make_oracle_session(work_dir)

    import botocore_oracle

    totals = collections.Counter()
    failures = []
    for service in services:
        service_dir = os.path.join(data_path, service)
        version = common.latest_api_version(service_dir)
        model = load_model(os.path.join(service_dir, version, "service-2.json"))
        operations = sorted(model.get("operations", {}))
        if args.max_ops:
            operations = operations[: args.max_ops]

        client_original = botocore_oracle.make_client(session_original, service)
        # The LOAD proof: this client resolves the service from the EXPORTED files alone
        # (the exported directory is the session's one extra search path; a missing or
        # unloadable file would raise here).
        client_exported = botocore_oracle.make_client(session_exported, service)

        counts = collections.Counter()
        for op_name in operations:
            operation = model["operations"][op_name]
            if input_has_eventstream(model, operation):
                counts["EXCLUDED"] += 1
                continue
            try:
                inputs = generate_inputs(model, operation)
            except Unbuildable:
                counts["EXCLUDED"] += 1
                continue
            try:
                expected = botocore_oracle.oracle_request(client_original, model, op_name, inputs)
            except botocore_oracle.OracleError:
                counts["EXCLUDED"] += 1
                continue
            try:
                actual = botocore_oracle.oracle_request(client_exported, model, op_name, inputs)
            except botocore_oracle.OracleError as ex:
                counts["FAIL"] += 1
                failures.append(f"{service} {op_name}: exported model could not serialize: {ex}")
                continue
            diff = first_diff(request_fingerprint(expected), request_fingerprint(actual))
            if diff:
                counts["FAIL"] += 1
                failures.append(f"{service} {op_name}: {diff}")
            else:
                counts["PASS"] += 1
        totals.update(counts)
        print(f"{service}: total {sum(counts.values())} pass {counts['PASS']} fail {counts['FAIL']} "
              f"excluded {counts['EXCLUDED']}", flush=True)

    # cli_name parity against botocore's xform_name.
    from botocore import xform_name

    print("checking cli_name parity against xform_name ...", flush=True)
    name_failures = []
    triples = fetch_cli_names(args.duckdb, args.extension, services, args.max_ops)
    for where, name, duckdb_name in triples:
        expected_name = xform_name(name, "-")
        if duckdb_name != expected_name:
            name_failures.append(f"{where}: {name!r} -> duckdb {duckdb_name!r}, xform_name {expected_name!r}")
    print(f"  {len(triples)} names compared, {len(name_failures)} mismatches")
    failures.extend(name_failures)

    # The AWS CLI loads the exported files via AWS_DATA_PATH: the skeleton it generates
    # from them must equal the one it generates from the original checkout.
    awscli_lines = []
    if not args.skip_awscli and args.aws_cli:
        version = subprocess.run([args.aws_cli, "--version"], capture_output=True, text=True, check=False)
        awscli_lines.append(f"aws cli: {(version.stdout or version.stderr).strip()}")
        for service in services:
            command = CLI_COMMAND_OF.get(service, service)
            op_name = next(iter(sorted(load_model(os.path.join(
                data_path, service, common.latest_api_version(os.path.join(data_path, service)),
                "service-2.json"))["operations"])))
            kebab = xform_name(op_name, "-")
            original = awscli_skeleton(args.aws_cli, data_path, command, kebab)
            exported_run = awscli_skeleton(args.aws_cli, work_dir, command, kebab)
            if original.returncode != exported_run.returncode:
                failures.append(f"awscli {command} {kebab}: original exit {original.returncode}, "
                                f"exported exit {exported_run.returncode}: "
                                f"{exported_run.stderr.strip()[:300]}")
                awscli_lines.append(f"  {command} {kebab}: FAIL (exit {original.returncode} vs "
                                    f"{exported_run.returncode})")
            elif original.returncode != 0:
                # Both runs failed the same way: the installed CLI cannot do this
                # operation from the ORIGINAL models either - not an export problem.
                awscli_lines.append(f"  {command} {kebab}: skipped (exit {original.returncode} on both)")
            elif original.stdout != exported_run.stdout:
                failures.append(f"awscli {command} {kebab}: skeleton differs between original and exported models")
                awscli_lines.append(f"  {command} {kebab}: FAIL (skeleton differs)")
            else:
                awscli_lines.append(f"  {command} {kebab}: ok")
        print("\n".join(awscli_lines), flush=True)
    elif not args.skip_awscli:
        print("aws CLI not found; skipping the AWS_DATA_PATH load check", flush=True)

    print("\n=== totals ===")
    print(dict(totals), f"+ {len(triples)} names, {len(name_failures)} name mismatches")
    for failure in failures[:20]:
        print("FAIL:", failure)

    if args.report:
        with open(args.report, "w") as f:
            f.write(f"# aws_sdk_model_files export oracle\n\n"
                    f"contract version {contract_version}; services: {', '.join(services)}\n\n"
                    f"requests: {dict(totals)}\n\nnames compared: {len(triples)}, "
                    f"mismatches: {len(name_failures)}\n\n")
            if awscli_lines:
                f.write("awscli skeletons:\n" + "\n".join(awscli_lines) + "\n\n")
            if failures:
                f.write("## failures\n\n" + "\n".join(f"- {f}" for f in failures) + "\n")

    if not args.keep_exported:
        shutil.rmtree(work_dir, ignore_errors=True)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
