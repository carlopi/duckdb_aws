# The SQL contract for CLI- and Python-shaped faces

A face over `aws_sdk_call` — a CLI that mimics `aws`, a Python shim that mimics botocore, a
completion engine, a request linter — needs the service models as *data*, not as a C++
parse. This contract is that data surface: SQL functions in `src/aws_sdk_models` that
answer entirely from the models the extension already carries (or a botocore-layout
models-source folder), offline, without the trait gate — a gated operation is still
describable — and without re-parsing a service per call.

| function | returns |
|---|---|
| `aws_sdk_services()` | one row per callable service: api version, protocol, operation count, source (`baked` \| `folder`) |
| `aws_sdk_operations(service)` | one row per operation: method, uri, shapes, paginator, waiters, streaming/event-stream flags, deprecated |
| `aws_sdk_operations()` | the whole catalog of the configured source: the same rows for every service, with a leading `service` column |
| `aws_sdk_shape(service, operation)` | typed rows for the full input and output trees |
| `aws_sdk_shape_json(service, operation)` | the trees as one nested JSON document (model member order) |
| `aws_sdk_model_files(service)` | `(file_name, content)`: botocore-shaped model files |
| `aws_sdk_model_json(service)` | just the `service-2.json` content |
| `aws_sdk_overlay(service, operation)` | the customization-overlay rules that apply |
| `aws_sdk_contract_version()` | an integer, bumped on any breaking change here |

Everything takes the service in CLI vocabulary (botocore's service aliases apply:
`runtime.sagemaker` → `sagemaker-runtime`) and the operation as either the model's
PascalCase name or its CLI kebab-case form. The table functions accept
`models_source := '<botocore data dir>'`; without it the `aws_sdk_models_source` setting,
then the baked models apply — the same resolution as `aws_sdk_call`, including its hard
rule that a folder source is the **only** model source: a service the folder does not
contain is unknown even when a baked model of it exists.

## Versioning: what is stable, what may move

`aws_sdk_contract_version()` is bumped by any BREAKING change: a column removed, renamed,
retyped or reordered; a change to the path/key syntax below; a semantic change of an
existing value. Additive changes (new columns at the end, new functions) do not bump it.

**Version 2** (current): `aws_sdk_shape_json` moved from the v1 flat row-array document to
the nested document described below — members as ordered OBJECTS in model member order —
and `aws_sdk_call` grew `options.unsigned` (anonymous requests, awscli
`--no-sign-request`; refused in combination with `options.secret`).
Version 1 was the initial surface.

Orthogonal to that, the *model content* moves whenever the baked botocore revision moves
(`aws_sdk_models_version()` carries the provenance). The stable keys across such bumps are
the service name, the operation name, and the member path — `test/sql/aws_sdk_contract.test`
pins whole result sets verbatim so two releases can be diffed row by row.

## `aws_sdk_services()`

One row per service `aws_sdk_call` can call, sorted by service name: `service` (CLI
vocabulary — the first word of an op string), `api_version`, `protocol`,
`operation_count` and `source`. The listing covers the configured source only: the baked
catalog with `source = 'baked'`, or — under `models_source :=` / `SET
aws_sdk_models_source` — the folder's service directories with `source = 'folder'`, never
a union, because the source is the whole model set (the same resolution rule every
model-taking function uses). Answers from a transient parse of the model files: it
never populates the process-wide parsed-model cache (unlike a call or the operations
sweep), so discovery stays cheap in memory.

## `aws_sdk_operations(service)`

Sorted by operation name. Without arguments it sweeps the whole catalog instead —
the same rows for every service, a leading `service` column, sorted by (service,
operation); the discovery entry point for "what can be called at all", and what the
round-trip test (`test/sql/aws_sdk_contract_roundtrip.test`) iterates. The no-argument
form sweeps the configured models source — the baked set, or every service directory of a
folder source. Columns:

| column | meaning |
|---|---|
| `operation` | the model's PascalCase name (the stable key) |
| `cli_name` | botocore's `xform_name(name, '-')`, exactly (see "CLI names" below) |
| `http_method`, `request_uri` | the operation's HTTP binding (after overlay model patches, like `aws_sdk_call` uses it) |
| `protocol` | the service's resolved protocol |
| `input_shape`, `output_shape` | shape names, NULL when unmodelled |
| `paginator` | `modelled` (paginators-1.json), `convention` (the token-convention fallback `aws_sdk_call` paginates with), or `none` |
| `waiters` | waiter names defined on this operation (waiters-2.json), sorted |
| `streaming_input/_output` | a direct member of that side is a streaming blob |
| `event_stream_input/_output` | a direct member of that side is an event stream |
| `deprecated` | the model's own `deprecated` flag |

## `aws_sdk_shape(service, operation)` — the trees

Input tree first, then output. Each tree starts with a ROOT row (`path = ''`, `member`
NULL, `shape` = the root shape name), then one row per reachable node, depth first in the
parse's member order (alphabetical within a structure).

Path syntax — the stable key of a node:

- structure members join with `.`: `Credentials.AccessKeyId`
- a list's element is `<path>[]`: `Tags[]`, and its members `Tags[].Key`
- a map's key/value are `<path>{key}` / `<path>{value}`: `Item{value}.L[]`
- recursion stops where a member's target shape is already an ancestor on the path:
  the row is emitted with `recursive = true` and not descended. A non-cyclic chain
  deeper than 64 levels is refused with an error naming the shape — no real model
  comes near that (the deepest baked tree is 22 levels); only a hostile
  `models_source` folder can.

Columns: `direction` (`input`/`output`), `path`, `member` (model member name; NULL for the
root and the `[]`/`{key}`/`{value}` pseudo-nodes), `cli_name`, `shape` (target shape name),
`type` (the model file's own type text), `required`, `enum_values`, `pattern`, `min`,
`max`, `location`, `streaming`, `recursive`, `doc_pointer`.

`min`/`max` are VARCHAR carrying the literal number text: the models hold both fractional
bounds (`0.001`) and int64-sized ones (`9223372036854775807`), so no single numeric SQL
type is lossless.

`location` is the member's model location (`uri`, `querystring`, `header`, `headers`,
`statusCode`), else `payload` for the shape's payload member, else `body`. NULL on root
and pseudo-nodes.

`doc_pointer` is a JSON-pointer-style path into the ORIGINAL botocore `service-2.json`
(`#/shapes/<Shape>/members/<Member>/documentation`, `#/shapes/<List>/member/documentation`,
`#/shapes/<Map>/key|value/documentation`). Documentation itself is stripped from the baked
models; the pointer lets a consumer with a botocore checkout resolve it.

The trees describe the model as `aws_sdk_call` LOADS it — after the customization
overlay's model patches. `aws_sdk_model_files` below emits the pristine botocore form.

## `aws_sdk_shape_json(service, operation)` — the nested document

One JSON document a parser WALKS (what a CLI front end consumes):

```json
{"service": "sts", "operation": "GetFederationToken", "cli_name": "get-federation-token",
 "contract_version": 2, "protocol": "query", "http_method": "POST", "request_uri": "/",
 "input":  {"shape": "GetFederationTokenRequest", "type": "structure",
            "members": {"Name": {"required": true, "shape": "userNameType", "type": "string"},
                        "Tags": {"shape": "tagListType", "type": "list",
                                 "member": {"shape": "Tag", "type": "structure", "members": {"...": {}}}}}},
 "output": {"...": {}},
 "paginator": {"input_token": "...", "output_token": "...", "limit_key": "...", "result_keys": ["..."]}}
```

- A structure's `members` is an ordered OBJECT in **model member order** — the order
  botocore's model file declares, which awscli's argument tables and printed output
  follow. (The parsed cache stores members alphabetically; the model-file order is
  recorded separately at parse time, for baked and folder sources alike.) The decision
  is made once: the
  ENGINE serves model order here, and a face that needs awscli byte parity of
  `aws_sdk_call(... output_format := 'variant')`/`to_json` output — whose structure
  members come out in the cache's alphabetical order — re-orders it client-side using
  this document. No engine option re-orders the variant itself.
- A list carries its element node under `member`; a map under `key`/`value`; member
  entries carry `required`/`location`/`payload`/`streaming` ahead of the node's
  `shape`/`type`/`enum` keys; flags are absent instead of false, like every optional key.
- Recursive shapes stop with `recursive: true` where the target shape is an ancestor on
  the path (dynamodb's `AttributeValue`); depth caps at 8 with `truncated: true`. A
  dangling shape reference emits a node carrying only `shape`, with no `type`.
- `paginator` appears only when the operation has a modelled, SUPPORTED paginators-1
  entry. The convention fallback (which `aws_sdk_call` still auto-paginates with, and
  `aws_sdk_operations` reports as `'convention'`) is not emitted here.
- Gate-free like every contract function: a trait-gated operation (PATCH,
  idempotencyToken, …) is still describable; the gate belongs to `aws_sdk_call`.

## CLI names

`cli_name` is an exact mirror of botocore's `xform_name(name, '-')`, including the
trailing-acronym rule (`TapeARNs` → `tape-arns`) and botocore's pre-seeded special-case
table (`ListHITsForQualificationType` → `list-hits-for-qualification-type`,
`GetOTelEnrichment` → `get-otel-enrichment`, the WhatsApp/PartiQL/OAuth2/iSCSI names).
That table lives in `AwsXformName` (src/aws_sdk_models/aws_sdk_models.cpp) and is swept
against the real `xform_name` over every operation and member name of 20 services by the
export oracle (below) — a botocore bump that grows the table fails the oracle instead of
drifting silently.

The round trip is part of the contract: every `cli_name` these functions emit is accepted
back by every operation-taking function (`aws_sdk_shape`, `aws_sdk_shape_json`,
`aws_sdk_overlay`, `aws_sdk_call`) and resolves to the same operation.
`test/sql/aws_sdk_contract_roundtrip.test` proves it over every operation of every baked
service. The legacy kebab spelling — the only form accepted before `cli_name` existed,
which splits trailing acronym+s names differently (`list-hi-ts-for-qualification-type`)
and knows no special cases — stays accepted as a lookup-only alias; nothing emits it, and
"did you mean" candidates are `cli_name`s.

## `aws_sdk_model_files(service)` / `aws_sdk_model_json(service)`

`(file_name, content)` rows for `service-2.json`, `paginators-1.json`, `waiters-2.json`
and `endpoint-rule-set-1.json`, as the service ships them. `file_name` is the relative
path under an AWS_DATA_PATH root (`sts/2011-06-15/service-2.json`), so writing the rows to
disk yields a data directory botocore and the AWS CLI load as-is.

Content is botocore-shaped and structural only: minified, documentation keys stripped
(`documentation`, `documentationUrl`, `examples`, `smoke` — same rules as the bake,
name-map keys protected), and the bake's internal `memberOrder` key removed. One deliberate
exception: `clientContextParams` subtrees are kept verbatim, because botocore's
`ServiceModel.client_context_parameters` subscripts each entry's `documentation`
unconditionally — a stripped model cannot build a client.

Proof, run by `make conformance-model-export`
(`scripts/aws_sdk_call_conformance/run_model_export_oracle.py`), over 20 protocol-diverse
services (s3, ec2, sts, iam, sqs, sns, dynamodb, lambda, athena, glue, kms,
secretsmanager, cloudformation, cloudwatch, logs, route53, redshift, redshift-serverless,
s3tables, kinesis):

- **loads**: botocore 1.44.19 creates every client from the exported directory alone; the
  AWS CLI (2.38.0 where this was measured; earlier drafts named 2.37.9) loads every service via
  `AWS_DATA_PATH` and generates byte-identical `--generate-cli-skeleton` output from the
  exported and the original models.
- **serializes identically**: for every operation (2535 across the set), the request
  botocore builds from the exported model is byte-identical — URL, headers, body — to the
  one it builds from the original checkout, over the same generated inputs the conformance
  sweep uses (signature/date/invocation-id headers excluded; 54 operations excluded for
  event-stream inputs or inputs botocore itself cannot build).
- **names**: 11293 operation + member names, zero `cli_name` mismatches.

## `aws_sdk_overlay(service, operation)`

The customization-overlay rules (botocore handlers.py parity — `aws_sdk_customizations()`
lists them all) filtered to one operation: service aliases pointing at this service, the
service's model patches, the `*`-service and service-specific request/response/error rules
whose scope matches, and the region-redirect retry behavior. Columns `phase`, `kind`,
`handler`, `scope` (`*` or the operation), `implemented` (false = this build gates the
rule's operations instead of interpreting it), and `detail` — the rule's parameters as
compact JSON (NULL when it has none). Read-only; the rules come from the baked overlay
(provenance in `aws_sdk_models_version()`). CLI-specific rule kinds (argument renames,
output shaping) are future additions — they will appear as new phases/kinds, which is an
additive, non-breaking change.

## Latency

The first call on a service builds its contract index once — one parse of the raw model
files — and caches it for the process; every later call answers from that index
(table-function results per bind, memoized rows/documents for the shape functions).
Measured by `scripts/aws_sdk_call_conformance/run_contract_latency.py` on the development
machine (release build, aarch64):

| measurement | per call |
|---|---|
| `aws_sdk_shape_json('sts', 'assume-role')`, steady state | 0.08 ms |
| `aws_sdk_shape_json('s3', 'put-object')`, steady state | 0.04 ms |
| `aws_sdk_shape_json('ec2', 'run-instances')`, steady state | 0.30 ms |
| `aws_sdk_model_json('sts')`, steady state | 0.04 ms |
| `aws_sdk_model_json('s3')`, steady state | 0.18 ms |
| `aws_sdk_model_json('ec2')`, steady state | 0.94 ms |
| first call on sts / s3 / ec2 (index build) | 5 / 45 / 157 ms |
| `aws_sdk_operations()` catalog sweep (456 services, 20756 operations), first call | 1.3 s |
| `aws_sdk_services()` (456 services, transient parse — no model-cache residency), every call | 1.0 s |
| full `cli_name` round trip (every operation through `aws_sdk_shape_json`, twice, incl. every index build) | 10.7 s |

The design targets — shape < 2 ms, `model_json` < 20 ms for ec2 — hold with an order
of magnitude to spare in steady state; the one-time index build is the documented cost of
the first touch of a service.
