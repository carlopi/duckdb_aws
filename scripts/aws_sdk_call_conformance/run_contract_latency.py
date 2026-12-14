#!/usr/bin/env python3
"""Per-call latency of the SQL contract functions (docs/aws_sdk_sql_contract.md).

The contract's promise: every function answers from cached, parsed-once structures - the
FIRST call on a service pays the index build (parse + file emission), every later call is
pure lookup/walk. This measures both for sts, s3 and ec2 (ec2 is the largest baked model):

  cold          the first aws_sdk_model_json(service) in a fresh process (index build)
  shape_json    steady-state aws_sdk_shape_json(service, op), averaged over N calls
  model_json    steady-state aws_sdk_model_json(service), averaged over N calls

plus the whole-catalog forms, once each: the no-argument aws_sdk_operations() sweep and
the full cli_name round trip through aws_sdk_shape_json.

The scalars are VOLATILE, so a count over range(N) really runs N calls. Design targets:
shape < 2 ms, model_json < 20 ms for ec2.

Usage:
  python3 run_contract_latency.py --duckdb build/release/duckdb \
      --extension build/release/extension/aws/aws.duckdb_extension [--calls 50]
"""

import argparse
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from duckdb_runner import run_checked_cli  # noqa: E402

MARKER = "###LATENCY### "

CASES = [
    ("sts", "assume-role"),
    ("s3", "put-object"),
    ("ec2", "run-instances"),
]


def sql_quote(text):
    return "'" + text.replace("'", "''") + "'"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--duckdb", default="build/release/duckdb")
    parser.add_argument("--extension", default="build/release/extension/aws/aws.duckdb_extension")
    parser.add_argument("--calls", type=int, default=50, help="steady-state calls per measurement")
    args = parser.parse_args()

    lines = [
        ".bail on",
        f"LOAD {sql_quote(os.path.abspath(args.extension))};",
        "SET autoinstall_known_extensions=false; SET autoload_known_extensions=false;",
        ".timer on",
    ]
    labels = []

    def measure(label, sql):
        labels.append(label)
        lines.append(f".print {MARKER}{label}")
        lines.append(sql)

    for service, op in CASES:
        # The first call on the service builds and caches the contract index.
        measure(f"{service} cold model_json x1",
                f"SELECT length(aws_sdk_model_json({sql_quote(service)})) AS n;")
        measure(f"{service} shape_json x{args.calls}",
                f"SELECT count(length(aws_sdk_shape_json({sql_quote(service)}, {sql_quote(op)}))) AS n "
                f"FROM range({args.calls});")
        measure(f"{service} model_json x{args.calls}",
                f"SELECT count(length(aws_sdk_model_json({sql_quote(service)}))) AS n "
                f"FROM range({args.calls});")

    # The whole-catalog forms: the no-argument sweep parses every baked model once, and the
    # round trip resolves every emitted cli_name back through aws_sdk_shape_json (the same
    # sweep test/sql/aws_sdk_contract_roundtrip.test pins to zero mismatches).
    measure("catalog sweep x1", "SELECT count(*) AS n FROM aws_sdk_operations();")
    measure("cli_name round trip x1",
            "SELECT count(*) AS n FROM (SELECT service, operation, cli_name FROM aws_sdk_operations()) "
            "WHERE aws_sdk_shape_json(service, cli_name) IS DISTINCT FROM aws_sdk_shape_json(service, operation);")

    stdout = run_checked_cli(args.duckdb, lines, MARKER, "contract latency batch")

    timings = {}
    current = None
    for line in stdout.splitlines():
        if line.startswith(MARKER):
            current = line[len(MARKER):].strip()
            continue
        match = re.search(r"Run Time \(s\): real ([0-9.]+)", line)
        if match and current and current not in timings:
            timings[current] = float(match.group(1))

    failed = False
    print(f"{'measurement':38} {'total s':>9} {'ms/call':>9}")
    for label in labels:
        if label not in timings:
            print(f"{label:38} (no timing captured)")
            failed = True
            continue
        total = timings[label]
        calls = args.calls if f"x{args.calls}" in label else 1
        per_call_ms = total * 1000.0 / calls
        print(f"{label:38} {total:9.3f} {per_call_ms:9.3f}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
