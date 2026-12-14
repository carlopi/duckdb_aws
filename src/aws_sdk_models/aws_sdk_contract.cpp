//! The SQL contract for CLI- and Python-shaped faces over aws_sdk_call: model introspection
//! functions that answer from the baked structures (or a models-source folder) without any
//! network and without the trait gate - a gated operation is still describable.
//!
//!   aws_sdk_services()                 one row per callable service (api version,
//!                                      protocol, operation count, baked or folder)
//!   aws_sdk_operations(service)        one row per operation (method, uri, shapes,
//!                                      paginator, waiters, streaming/event-stream flags,
//!                                      deprecated)
//!   aws_sdk_shape(service, operation)  typed rows for the full input and output trees
//!   aws_sdk_shape_json(service, operation)  the same trees as one JSON document
//!   aws_sdk_model_files(service)       (file_name, content): botocore-shaped model files
//!   aws_sdk_model_json(service)        just the service-2.json content
//!   aws_sdk_overlay(service, operation)  the customization-overlay rules that apply
//!   aws_sdk_contract_version()         an integer, bumped on any breaking change here
//!
//! The surface is documented in docs/aws_sdk_sql_contract.md; the key-stability tests are
//! test/sql/aws_sdk_contract.test.

#include "aws_json.hpp"
#include "aws_sdk_call_functions.hpp"
#include "aws_sdk_customizations.hpp"
#include "aws_sdk_models.hpp"
#include "aws_sdk_models_seams.hpp"
#include "aws_sdk_wire.hpp"

#include "duckdb/common/exception.hpp"
#include "duckdb/common/file_system.hpp"
#include "duckdb/common/numeric_utils.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/storage/object_cache.hpp"

#include <algorithm>

namespace duckdb {

namespace {

using aws_json::JsonValue;
using aws_json::JsonView;

string FromAws(const std::string &s) {
	return {s.data(), s.size()};
}

std::string ToAws(const string &s) {
	return {s.data(), s.size()};
}

//===--------------------------------------------------------------------===//
// The contract version
//===--------------------------------------------------------------------===//

//! Bump on any BREAKING change of the functions in this file: a column removed, renamed,
//! retyped or reordered; a path/key syntax change; a semantic change of an existing value.
//! Additive changes (new columns at the end, new functions) do not bump it.
//! Version 2: aws_sdk_shape_json moved from the flat row-array form to the nested
//! document a parser walks (members as ordered objects in MODEL order - the order the
//! CLI's argument tables and its re-ordering of variant output need), and aws_sdk_call
//! grew options.unsigned (anonymous requests; awscli --no-sign-request).
constexpr int32_t AWS_SDK_CONTRACT_VERSION = 2;

//===--------------------------------------------------------------------===//
// Shared resolution: service -> model (alias + models-source setting, no trait gate)
//===--------------------------------------------------------------------===//

//! The models_source := keyword argument of a contract table function ("" when absent).
string ContractStringKwarg(TableFunctionBindInput &input, const char *key) {
	for (auto &np : input.named_parameters) {
		if (StringUtil::CIEquals(np.first.GetIdentifierName(), key) && !np.second.IsNull()) {
			return StringValue::Get(np.second);
		}
	}
	return string();
}

//! The per-call-then-setting resolution every contract function shares, normalized the way
//! the model loader normalizes it: "baked" for the built-in models, else the folder's
//! absolute path. The folder is then the ONLY model source, exactly like aws_sdk_call.
string NormalizedContractModelsSource(ClientContext &context, const string &per_call_source) {
	auto source = ResolveAwsModelsSource(context, per_call_source);
	if (source.empty()) {
		return "baked";
	}
	auto &fs = FileSystem::GetFileSystem(context);
	return NormalizeAwsModelsSource(fs, source, per_call_source.empty() ? "aws_sdk_models_source" : "models_source");
}

//===--------------------------------------------------------------------===//
// The contract index: per-service facts the parsed AwsServiceModel does not keep
// (pattern/min/max/type text, waiter names, the emitted model files), parsed ONCE per
// service and cached - every call after the first answers from these structures.
//===--------------------------------------------------------------------===//

struct AwsContractShapeDetail {
	//! The model file's own type text ("structure", "string", "bigdecimal", ...)
	string type_text;
	string pattern;
	//! min/max as the literal number text (the models carry both fractional values and
	//! int64-sized values, so no one numeric SQL type holds them losslessly)
	string min_text;
	string max_text;
};

struct ShapeRow;

struct AwsContractIndex {
	shared_ptr<const AwsServiceModel> model;
	case_insensitive_map_t<AwsContractShapeDetail> shape_details;
	//! operation (model name) -> sorted waiter names (waiters-2.json)
	case_insensitive_map_t<vector<string>> operation_waiters;
	//! (relative file name under an AWS_DATA_PATH root, content), the aws_sdk_model_files
	//! rows: botocore-shaped - documentation stripped, the bake's memberOrder key removed
	vector<std::pair<string, string>> files;
	//! Per-operation memos (the steady-state latency promise: a repeated call is a lookup,
	//! never a re-walk). Guarded by `memo_lock`; bounded by the model's own size.
	mutable mutex memo_lock;
	mutable case_insensitive_map_t<shared_ptr<const vector<ShapeRow>>> shape_rows_memo;
	mutable case_insensitive_map_t<shared_ptr<const string>> shape_json_memo;
};

//! Keys pack_aws_models.py strips (documentation only; no part in wire serialization).
bool IsDocumentationKey(const std::string &key) {
	return key == "documentation" || key == "documentationUrl" || key == "examples" || key == "smoke";
}

//! Dicts whose KEYS are user-defined names: stripping must not apply to them (a member
//! really named "examples" exists; same table as the generator's NAME_MAP_KEYS).
bool IsNameMapKey(const std::string &key) {
	return key == "shapes" || key == "members" || key == "operations" || key == "parameters" || key == "pagination" ||
	       key == "waiters" || key == "headers";
}

//! A deep copy with the generator's strip rules: documentation keys dropped (except where
//! the keys are names), and - inside a shape definition - the bake-injected memberOrder.
JsonValue CopyModelJsonFiltered(const JsonView &node, const std::string &parent_key, bool drop_member_order) {
	if (parent_key == "clientContextParams") {
		// Kept verbatim, like the generator: botocore's client_context_parameters
		// subscripts each entry's 'documentation' unconditionally at client build.
		return node.Materialize();
	}
	if (node.IsObject()) {
		auto result = AwsJsonEmptyObject();
		bool name_map = IsNameMapKey(parent_key);
		for (auto &entry : node.GetAllObjectsOrdered()) {
			if (!name_map && IsDocumentationKey(entry.first)) {
				continue;
			}
			if (drop_member_order && entry.first == "memberOrder") {
				continue;
			}
			result.WithObject(entry.first, CopyModelJsonFiltered(entry.second, name_map ? std::string() : entry.first,
			                                                     name_map && parent_key == "shapes"));
		}
		return result;
	}
	if (node.IsListType()) {
		auto source = node.AsArray();
		aws_json::Array<JsonValue> copy(source.GetLength());
		for (size_t i = 0; i < source.GetLength(); i++) {
			copy[i] = CopyModelJsonFiltered(source[i], std::string(), false);
		}
		JsonValue result;
		result.AsArray(copy);
		return result;
	}
	return node.Materialize();
}

JsonValue ParseContractJson(const string &text, const char *what, const string &service) {
	JsonValue value(ToAws(text));
	if (!value.WasParseSuccessful()) {
		throw InvalidInputException("failed to parse %s of AWS service '%s': %s", what, service,
		                            FromAws(value.GetErrorMessage()));
	}
	return value;
}

//! The literal text of a scalar JSON node ("" for none); numbers print via the wrapper,
//! which keeps out-of-int-range integers as their literal text.
string ScalarText(const JsonView &node) {
	return FromAws(node.WriteCompact(/*treat_as_object=*/false));
}

//! operation (model name) -> sorted waiter names, from a waiters-2.json ("" -> empty map).
case_insensitive_map_t<vector<string>> ParseOperationWaiters(const string &waiters_json, const string &service_name) {
	case_insensitive_map_t<vector<string>> result;
	if (waiters_json.empty()) {
		return result;
	}
	auto waiters_doc = ParseContractJson(waiters_json, "waiters-2.json", service_name);
	auto waiters = waiters_doc.View().GetObject("waiters");
	if (waiters.IsObject()) {
		for (auto &entry : waiters.GetAllObjectsOrdered()) {
			if (entry.second.IsObject() && entry.second.KeyExists("operation")) {
				auto operation = FromAws(entry.second.GetString("operation"));
				result[operation].push_back(FromAws(entry.first));
			}
		}
		for (auto &entry : result) {
			std::sort(entry.second.begin(), entry.second.end());
		}
	}
	return result;
}

//! Baked indexes only: immutable for the process lifetime, so one process-wide cache is
//! correct. Folder-source indexes live in a PER-DATABASE cache instead - the folder's
//! content is whatever THAT database's filesystem serves - the same split as the model
//! cache itself (AwsExternalModelCache in aws_sdk_models.cpp).
mutex contract_cache_lock;
unordered_map<string, shared_ptr<const AwsContractIndex>> contract_cache;

struct AwsContractIndexCache : public ObjectCacheEntry {
	mutex lock;
	unordered_map<string, shared_ptr<const AwsContractIndex>> indexes;

	static string ObjectType() {
		return "aws_sdk_contract_indexes";
	}
	string GetObjectType() override {
		return ObjectType();
	}
	optional_idx GetEstimatedCacheMemory() const override {
		return optional_idx(); // never evicted: an index, once handed out, stays valid
	}
};

shared_ptr<const AwsContractIndex> LoadContractIndex(ClientContext &context, const string &service_in,
                                                     const string &models_source_in) {
	auto models_source = ResolveAwsModelsSource(context, models_source_in);
	auto service = AwsServiceNameAlias(service_in);
	auto model = LoadAwsServiceModel(context, service, models_source);

	// The loader records the normalized folder on the model ("" for a baked one), so the
	// key never depends on the caller's spelling of the source. Same key scheme as the
	// model cache: the baked prefix starts with a byte no filesystem path can carry.
	bool baked = model->source_path.empty();
	auto cache_key =
	    (baked ? string("\x01") + "baked" : model->source_path) + ":" + StringUtil::Lower(model->service_name);
	shared_ptr<AwsContractIndexCache> external_cache;
	if (baked) {
		lock_guard<mutex> guard(contract_cache_lock);
		auto it = contract_cache.find(cache_key);
		if (it != contract_cache.end()) {
			return it->second;
		}
	} else {
		external_cache = ObjectCache::GetObjectCache(context).GetOrCreate<AwsContractIndexCache>(
		    AwsContractIndexCache::ObjectType());
		lock_guard<mutex> guard(external_cache->lock);
		auto it = external_cache->indexes.find(cache_key);
		if (it != external_cache->indexes.end()) {
			return it->second;
		}
	}

	auto index = make_shared_ptr<AwsContractIndex>();
	index->model = model;
	auto raw = ReadAwsRawModelFiles(context, *model);

	// One parse of the service file serves both the shape details and the emission.
	auto service_doc = ParseContractJson(raw.service_json, "service-2.json", model->service_name);
	auto shapes = service_doc.View().GetObject("shapes");
	if (shapes.IsObject()) {
		for (auto &entry : shapes.GetAllObjectsOrdered()) {
			AwsContractShapeDetail detail;
			auto def = entry.second;
			if (def.KeyExists("type")) {
				detail.type_text = FromAws(def.GetString("type"));
			}
			if (def.KeyExists("pattern")) {
				detail.pattern = FromAws(def.GetString("pattern"));
			}
			if (def.KeyExists("min")) {
				detail.min_text = ScalarText(def.GetObject("min"));
			}
			if (def.KeyExists("max")) {
				detail.max_text = ScalarText(def.GetObject("max"));
			}
			index->shape_details[FromAws(entry.first)] = std::move(detail);
		}
	}

	index->operation_waiters = ParseOperationWaiters(raw.waiters_json, model->service_name);

	// The emitted files, botocore-shaped: one filter pass per file. The baked source is
	// already documentation-stripped (the filter is then only the memberOrder removal); a
	// folder source gets the full strip, so both sources emit the same form.
	auto prefix = model->service_name + "/" + raw.api_version + "/";
	auto emit = [&](const char *file_name, const string &content) {
		if (content.empty()) {
			return;
		}
		auto doc = ParseContractJson(content, file_name, model->service_name);
		auto filtered = CopyModelJsonFiltered(doc.View(), std::string(), false);
		index->files.emplace_back(prefix + file_name, FromAws(filtered.View().WriteCompact()));
	};
	emit("service-2.json", raw.service_json);
	emit("paginators-1.json", raw.paginators_json);
	emit("waiters-2.json", raw.waiters_json);
	emit("endpoint-rule-set-1.json", raw.ruleset_json);

	if (baked) {
		lock_guard<mutex> guard(contract_cache_lock);
		auto inserted = contract_cache.emplace(std::move(cache_key), std::move(index));
		return inserted.first->second;
	}
	lock_guard<mutex> guard(external_cache->lock);
	auto inserted = external_cache->indexes.emplace(std::move(cache_key), std::move(index));
	return inserted.first->second;
}

//===--------------------------------------------------------------------===//
// Shared model-fact helpers
//===--------------------------------------------------------------------===//

bool HasGateToken(const vector<string> &tokens, const char *token) {
	return std::find(tokens.begin(), tokens.end(), token) != tokens.end();
}

bool ShapeIsEventStream(const AwsServiceModel &model, const string &shape_name) {
	auto it = model.shapes.find(shape_name);
	return it != model.shapes.end() && HasGateToken(it->second.gate_tokens, "shape:eventstream");
}

bool MemberIsStreaming(const AwsServiceModel &model, const AwsMember &member) {
	if (member.streaming) {
		return true;
	}
	auto it = model.shapes.find(member.shape);
	return it != model.shapes.end() && it->second.streaming;
}

//! Whether any direct member of `shape_name` is a streaming blob / an event stream.
void ScanTopLevelStreams(const AwsServiceModel &model, const string &shape_name, bool &streaming, bool &event_stream) {
	streaming = false;
	event_stream = false;
	if (shape_name.empty()) {
		return;
	}
	auto it = model.shapes.find(shape_name);
	if (it == model.shapes.end()) {
		return;
	}
	for (auto &member : it->second.members) {
		if (MemberIsStreaming(model, member)) {
			streaming = true;
		}
		if (ShapeIsEventStream(model, member.shape)) {
			event_stream = true;
		}
	}
}

//===--------------------------------------------------------------------===//
// aws_sdk_operations(service [, models_source :=])
//===--------------------------------------------------------------------===//

struct OperationsRow {
	//! Only the no-argument catalog sweep fills and emits this
	string service;
	string operation;
	string cli_name;
	string http_method;
	string request_uri;
	string protocol;
	string input_shape;
	string output_shape;
	string paginator; // 'modelled' | 'convention' | 'none'
	vector<string> waiters;
	bool streaming_input = false;
	bool streaming_output = false;
	bool event_stream_input = false;
	bool event_stream_output = false;
	bool deprecated = false;
};

struct OperationsBindData : public TableFunctionData {
	vector<OperationsRow> rows;
	//! The no-argument catalog sweep prepends a `service` column
	bool with_service = false;
};

struct ContractCursorState : public GlobalTableFunctionState {
	idx_t cursor = 0;
};

vector<OperationsRow> BuildOperationsRows(const AwsContractIndex &index) {
	auto &model = *index.model;
	vector<OperationsRow> rows;
	for (auto &entry : model.operations) {
		auto &op = entry.second;
		OperationsRow row;
		row.operation = op.name;
		row.cli_name = AwsXformName(op.name);
		row.http_method = op.http_method;
		row.request_uri = op.request_uri;
		row.protocol = model.protocol;
		row.input_shape = op.input_shape;
		row.output_shape = op.output_shape;
		if (model.FindPaginator(op.name)) {
			row.paginator = "modelled";
		} else if (AwsConventionPaginator(model, op).supported) {
			row.paginator = "convention";
		} else {
			row.paginator = "none";
		}
		auto waiters = index.operation_waiters.find(op.name);
		if (waiters != index.operation_waiters.end()) {
			row.waiters = waiters->second;
		}
		ScanTopLevelStreams(model, op.input_shape, row.streaming_input, row.event_stream_input);
		ScanTopLevelStreams(model, op.output_shape, row.streaming_output, row.event_stream_output);
		row.deprecated = HasGateToken(op.gate_tokens, "op:deprecated");
		rows.push_back(std::move(row));
	}
	// The operations map iterates in hash order; the contract sorts by operation name so
	// two releases diff cleanly.
	std::sort(rows.begin(), rows.end(),
	          [](const OperationsRow &a, const OperationsRow &b) { return a.operation < b.operation; });
	return rows;
}

unique_ptr<FunctionData> OperationsBind(ClientContext &context, TableFunctionBindInput &input,
                                        vector<LogicalType> &return_types, vector<Identifier> &names) {
	auto emit = [&](const char *name, const LogicalType &type) {
		names.emplace_back(name);
		return_types.push_back(type);
	};
	auto result = make_uniq<OperationsBindData>();
	result->with_service = input.inputs.empty();
	if (result->with_service) {
		emit("service", LogicalType::VARCHAR);
	}
	emit("operation", LogicalType::VARCHAR);
	emit("cli_name", LogicalType::VARCHAR);
	emit("http_method", LogicalType::VARCHAR);
	emit("request_uri", LogicalType::VARCHAR);
	emit("protocol", LogicalType::VARCHAR);
	emit("input_shape", LogicalType::VARCHAR);
	emit("output_shape", LogicalType::VARCHAR);
	emit("paginator", LogicalType::VARCHAR);
	emit("waiters", LogicalType::LIST(LogicalType::VARCHAR));
	emit("streaming_input", LogicalType::BOOLEAN);
	emit("streaming_output", LogicalType::BOOLEAN);
	emit("event_stream_input", LogicalType::BOOLEAN);
	emit("event_stream_output", LogicalType::BOOLEAN);
	emit("deprecated", LogicalType::BOOLEAN);

	if (result->with_service) {
		// The catalog sweep: every operation of every service of the configured models
		// source. Baked, it answers from the parsed models plus the (small) waiters blobs
		// alone - no contract index is built or cached for services the single-service
		// functions never touch. A folder source is the whole model set (exactly like
		// aws_sdk_call), so the sweep walks its service directories instead.
		auto models_source = NormalizedContractModelsSource(context, string());
		if (models_source == "baked") {
			for (idx_t i = 0; i < BAKED_AWS_MODEL_COUNT; i++) {
				auto &baked = *BAKED_AWS_MODELS[i];
				AwsContractIndex sweep;
				sweep.model = LoadAwsServiceModel(context, baked.service, string());
				if (baked.waiters.chunks) {
					sweep.operation_waiters = ParseOperationWaiters(InflateBakedAwsBlob(baked.waiters), baked.service);
				}
				auto rows = BuildOperationsRows(sweep);
				for (auto &row : rows) {
					row.service = sweep.model->service_name;
					result->rows.push_back(std::move(row));
				}
			}
		} else {
			auto &fs = FileSystem::GetFileSystem(context);
			fs.ListFiles(models_source, [&](const string &service_name, bool is_dir) {
				if (!is_dir) {
					return;
				}
				auto service_dir = fs.JoinPath(models_source, service_name);
				auto latest = LatestApiVersionDir(fs, service_dir);
				if (latest.empty() || !fs.FileExists(fs.JoinPath(fs.JoinPath(service_dir, latest), "service-2.json"))) {
					return;
				}
				auto index = LoadContractIndex(context, service_name, models_source);
				auto rows = BuildOperationsRows(*index);
				for (auto &row : rows) {
					row.service = index->model->service_name;
					result->rows.push_back(std::move(row));
				}
			});
		}
		// Per-service rows are already sorted by operation; BAKED_AWS_MODELS is generated in
		// service order, but sort anyway so the contract never depends on the generator (or
		// on a folder's directory order).
		std::sort(result->rows.begin(), result->rows.end(), [](const OperationsRow &a, const OperationsRow &b) {
			return a.service == b.service ? a.operation < b.operation : a.service < b.service;
		});
		return std::move(result);
	}
	if (input.inputs[0].IsNull()) {
		throw InvalidInputException("aws_sdk_operations: service must not be NULL");
	}
	auto index =
	    LoadContractIndex(context, StringValue::Get(input.inputs[0]), ContractStringKwarg(input, "models_source"));
	result->rows = BuildOperationsRows(*index);
	return std::move(result);
}

unique_ptr<GlobalTableFunctionState> ContractCursorInit(ClientContext &, TableFunctionInitInput &) {
	return make_uniq<ContractCursorState>();
}

Value StringOrNull(const string &text) {
	return text.empty() ? Value(LogicalType::VARCHAR) : Value(text);
}

Value StringList(const vector<string> &values) {
	vector<Value> result;
	for (auto &value : values) {
		result.emplace_back(value);
	}
	return Value::LIST(LogicalType::VARCHAR, std::move(result));
}

void OperationsExec(ClientContext &, TableFunctionInput &data, DataChunk &output) {
	auto &bind_data = data.bind_data->Cast<OperationsBindData>();
	auto &state = data.global_state->Cast<ContractCursorState>();
	idx_t to_emit = MinValue<idx_t>(bind_data.rows.size() - state.cursor, STANDARD_VECTOR_SIZE);
	for (idx_t i = 0; i < to_emit; i++) {
		auto &row = bind_data.rows[state.cursor + i];
		idx_t col = 0;
		if (bind_data.with_service) {
			output.SetValue(col++, i, Value(row.service));
		}
		output.SetValue(col++, i, Value(row.operation));
		output.SetValue(col++, i, Value(row.cli_name));
		output.SetValue(col++, i, Value(row.http_method));
		output.SetValue(col++, i, Value(row.request_uri));
		output.SetValue(col++, i, Value(row.protocol));
		output.SetValue(col++, i, StringOrNull(row.input_shape));
		output.SetValue(col++, i, StringOrNull(row.output_shape));
		output.SetValue(col++, i, Value(row.paginator));
		output.SetValue(col++, i, StringList(row.waiters));
		output.SetValue(col++, i, Value::BOOLEAN(row.streaming_input));
		output.SetValue(col++, i, Value::BOOLEAN(row.streaming_output));
		output.SetValue(col++, i, Value::BOOLEAN(row.event_stream_input));
		output.SetValue(col++, i, Value::BOOLEAN(row.event_stream_output));
		output.SetValue(col++, i, Value::BOOLEAN(row.deprecated));
	}
	output.SetCardinality(to_emit);
	state.cursor += to_emit;
}

//===--------------------------------------------------------------------===//
// aws_sdk_shape(service, operation [, models_source :=]) and aws_sdk_shape_json
//===--------------------------------------------------------------------===//

struct ShapeRow {
	string direction; // 'input' | 'output'
	string path;      // '' for the root; '.'-joined members; '[]' list element, '{key}'/'{value}' map
	string member;    // the model member name; '' for the root and synthetic nodes
	string shape;
	bool required = false;
	string location; // root: ''; members: the model location, else 'payload' or 'body'
	bool streaming = false;
	bool recursive = false; // the target shape is an ancestor on this path: not descended
	string doc_pointer;
};

//! Direct cycles stop with `recursive` rows, but a non-cyclic chain (each level a new shape)
//! can nest arbitrarily deep in a hostile models_source folder and fan out exponentially.
//! The deepest baked tree is 22 levels (quicksight dashboard definitions); refuse far beyond.
constexpr idx_t SHAPE_WALK_MAX_DEPTH = 64;

struct ShapeWalker {
	const AwsServiceModel &model;
	const AwsContractIndex &index;
	vector<ShapeRow> rows;
	vector<string> ancestors;

	const AwsContractShapeDetail *Detail(const string &shape_name) const {
		auto it = index.shape_details.find(shape_name);
		return it == index.shape_details.end() ? nullptr : &it->second;
	}

	bool IsAncestor(const string &shape_name) const {
		for (auto &ancestor : ancestors) {
			if (StringUtil::CIEquals(ancestor, shape_name)) {
				return true;
			}
		}
		return false;
	}

	void Descend(const string &direction, const string &shape_name, const string &path) {
		auto it = model.shapes.find(shape_name);
		if (it == model.shapes.end()) {
			return; // dangling reference: the row was emitted, there is nothing below it
		}
		auto &shape = it->second;
		if (ancestors.size() >= SHAPE_WALK_MAX_DEPTH) {
			throw InvalidInputException(
			    "aws_sdk_shape: shape '%s' nests deeper than %llu levels - the model is not walkable", shape_name,
			    static_cast<unsigned long long>(SHAPE_WALK_MAX_DEPTH));
		}
		ancestors.push_back(shape_name);
		switch (shape.type) {
		case AwsShapeType::STRUCTURE: {
			for (auto &member : shape.members) {
				auto member_path = path.empty() ? member.name : path + "." + member.name;
				ShapeRow row;
				row.direction = direction;
				row.path = member_path;
				row.member = member.name;
				row.shape = member.shape;
				row.required = member.required;
				if (!member.location.empty()) {
					row.location = member.location;
				} else if (!shape.payload.empty() && member.name == shape.payload) {
					row.location = "payload";
				} else {
					row.location = "body";
				}
				row.streaming = MemberIsStreaming(model, member);
				row.recursive = IsAncestor(member.shape);
				row.doc_pointer = "#/shapes/" + shape_name + "/members/" + member.name + "/documentation";
				rows.push_back(std::move(row));
				if (!rows.back().recursive) {
					Descend(direction, member.shape, member_path);
				}
			}
			break;
		}
		case AwsShapeType::LIST: {
			ShapeRow row;
			row.direction = direction;
			row.path = path + "[]";
			row.shape = shape.list_member_shape;
			row.recursive = IsAncestor(shape.list_member_shape);
			row.doc_pointer = "#/shapes/" + shape_name + "/member/documentation";
			rows.push_back(std::move(row));
			if (!rows.back().recursive) {
				Descend(direction, shape.list_member_shape, path + "[]");
			}
			break;
		}
		case AwsShapeType::MAP: {
			ShapeRow key_row;
			key_row.direction = direction;
			key_row.path = path + "{key}";
			key_row.shape = shape.map_key_shape;
			key_row.doc_pointer = "#/shapes/" + shape_name + "/key/documentation";
			rows.push_back(std::move(key_row));
			ShapeRow value_row;
			value_row.direction = direction;
			value_row.path = path + "{value}";
			value_row.shape = shape.map_value_shape;
			value_row.recursive = IsAncestor(shape.map_value_shape);
			value_row.doc_pointer = "#/shapes/" + shape_name + "/value/documentation";
			rows.push_back(std::move(value_row));
			if (!rows.back().recursive) {
				Descend(direction, shape.map_value_shape, path + "{value}");
			}
			break;
		}
		default:
			break; // scalars have nothing below them
		}
		ancestors.pop_back();
	}

	void WalkDirection(const string &direction, const string &root_shape) {
		if (root_shape.empty()) {
			return;
		}
		ShapeRow root;
		root.direction = direction;
		root.shape = root_shape;
		root.doc_pointer = "#/shapes/" + root_shape + "/documentation";
		rows.push_back(std::move(root));
		Descend(direction, root_shape, string());
	}
};

shared_ptr<const vector<ShapeRow>> BuildShapeRows(const AwsContractIndex &index, const AwsOperation &operation) {
	{
		lock_guard<mutex> guard(index.memo_lock);
		auto it = index.shape_rows_memo.find(operation.name);
		if (it != index.shape_rows_memo.end()) {
			return it->second;
		}
	}
	ShapeWalker walker {*index.model, index, {}, {}};
	walker.WalkDirection("input", operation.input_shape);
	walker.WalkDirection("output", operation.output_shape);
	auto rows = make_shared_ptr<const vector<ShapeRow>>(std::move(walker.rows));
	lock_guard<mutex> guard(index.memo_lock);
	auto inserted = index.shape_rows_memo.emplace(operation.name, std::move(rows));
	return inserted.first->second;
}

struct ShapeBindData : public TableFunctionData {
	shared_ptr<const AwsContractIndex> index;
	shared_ptr<const vector<ShapeRow>> rows;
};

unique_ptr<FunctionData> ShapeBind(ClientContext &context, TableFunctionBindInput &input,
                                   vector<LogicalType> &return_types, vector<Identifier> &names) {
	auto emit = [&](const char *name, const LogicalType &type) {
		names.emplace_back(name);
		return_types.push_back(type);
	};
	emit("direction", LogicalType::VARCHAR);
	emit("path", LogicalType::VARCHAR);
	emit("member", LogicalType::VARCHAR);
	emit("cli_name", LogicalType::VARCHAR);
	emit("shape", LogicalType::VARCHAR);
	emit("type", LogicalType::VARCHAR);
	emit("required", LogicalType::BOOLEAN);
	emit("enum_values", LogicalType::LIST(LogicalType::VARCHAR));
	emit("pattern", LogicalType::VARCHAR);
	emit("min", LogicalType::VARCHAR);
	emit("max", LogicalType::VARCHAR);
	emit("location", LogicalType::VARCHAR);
	emit("streaming", LogicalType::BOOLEAN);
	emit("recursive", LogicalType::BOOLEAN);
	emit("doc_pointer", LogicalType::VARCHAR);

	if (input.inputs[0].IsNull() || input.inputs[1].IsNull()) {
		throw InvalidInputException("aws_sdk_shape: service and operation must not be NULL");
	}
	auto index =
	    LoadContractIndex(context, StringValue::Get(input.inputs[0]), ContractStringKwarg(input, "models_source"));
	auto &operation = index->model->RequireOperation(StringValue::Get(input.inputs[1]));
	auto result = make_uniq<ShapeBindData>();
	result->rows = BuildShapeRows(*index, operation);
	result->index = std::move(index);
	return std::move(result);
}

void ShapeExec(ClientContext &, TableFunctionInput &data, DataChunk &output) {
	auto &bind_data = data.bind_data->Cast<ShapeBindData>();
	auto &state = data.global_state->Cast<ContractCursorState>();
	auto &model = *bind_data.index->model;
	auto &rows = *bind_data.rows;
	idx_t to_emit = MinValue<idx_t>(rows.size() - state.cursor, STANDARD_VECTOR_SIZE);
	for (idx_t i = 0; i < to_emit; i++) {
		auto &row = rows[state.cursor + i];
		auto detail = bind_data.index->shape_details.find(row.shape);
		auto shape_it = model.shapes.find(row.shape);
		idx_t col = 0;
		output.SetValue(col++, i, Value(row.direction));
		output.SetValue(col++, i, Value(row.path));
		output.SetValue(col++, i, StringOrNull(row.member));
		output.SetValue(col++, i, row.member.empty() ? Value(LogicalType::VARCHAR) : Value(AwsXformName(row.member)));
		output.SetValue(col++, i, Value(row.shape));
		output.SetValue(col++, i,
		                detail == bind_data.index->shape_details.end() ? Value(LogicalType::VARCHAR)
		                                                               : StringOrNull(detail->second.type_text));
		output.SetValue(col++, i, Value::BOOLEAN(row.required));
		if (shape_it != model.shapes.end() && !shape_it->second.enum_values.empty()) {
			output.SetValue(col++, i, StringList(shape_it->second.enum_values));
		} else {
			output.SetValue(col++, i, Value(LogicalType::LIST(LogicalType::VARCHAR)));
		}
		if (detail == bind_data.index->shape_details.end()) {
			output.SetValue(col++, i, Value(LogicalType::VARCHAR));
			output.SetValue(col++, i, Value(LogicalType::VARCHAR));
			output.SetValue(col++, i, Value(LogicalType::VARCHAR));
		} else {
			output.SetValue(col++, i, StringOrNull(detail->second.pattern));
			output.SetValue(col++, i, StringOrNull(detail->second.min_text));
			output.SetValue(col++, i, StringOrNull(detail->second.max_text));
		}
		output.SetValue(col++, i, StringOrNull(row.location));
		output.SetValue(col++, i, Value::BOOLEAN(row.streaming));
		output.SetValue(col++, i, Value::BOOLEAN(row.recursive));
		output.SetValue(col++, i, Value(row.doc_pointer));
	}
	output.SetCardinality(to_emit);
	state.cursor += to_emit;
}

//===--------------------------------------------------------------------===//
// aws_sdk_shape_json: the nested document form (contract v2)
//
// One JSON document a parser WALKS: {service, operation, cli_name, contract_version,
// protocol, http_method, request_uri, input: {<shape node>}, output: {...},
// paginator: {...}}. A shape node carries shape/type/enum and, by type, `members` (an
// ordered OBJECT - model-file member order, which is what a CLI's argument table and
// its re-ordering of variant output to awscli's printed order need; the engine serves
// this order here and a face needing awscli output parity re-orders client-side),
// `member` (list element) or `key`/`value` (map). Member entries carry
// required/location/payload/streaming before the node keys. Recursive shapes stop with
// `recursive: true` where the target is an ancestor on the path; depth caps with
// `truncated: true`.
//===--------------------------------------------------------------------===//

const char *ShapeJsonTypeName(AwsShapeType type) {
	switch (type) {
	case AwsShapeType::STRUCTURE:
		return "structure";
	case AwsShapeType::LIST:
		return "list";
	case AwsShapeType::MAP:
		return "map";
	case AwsShapeType::STRING:
		return "string";
	case AwsShapeType::CHARACTER:
		return "character";
	case AwsShapeType::INTEGER:
		return "integer";
	case AwsShapeType::LONG:
		return "long";
	case AwsShapeType::SHORT:
		return "short";
	case AwsShapeType::BYTE:
		return "byte";
	case AwsShapeType::FLOAT:
		return "float";
	case AwsShapeType::DOUBLE:
		return "double";
	case AwsShapeType::BIG_DECIMAL:
		return "bigdecimal";
	case AwsShapeType::BOOLEAN:
		return "boolean";
	case AwsShapeType::BLOB:
		return "blob";
	case AwsShapeType::TIMESTAMP:
		return "timestamp";
	case AwsShapeType::DOCUMENT:
		return "document";
	}
	return "?";
}

//! A shape may be genuinely recursive (s3 SelectObjectContent): cap by depth and stop on
//! direct cycles along a path - same stance as aws_sdk_shape's `recursive` rows.
constexpr idx_t SHAPE_JSON_MAX_DEPTH = 8;

void AppendShapeJson(const AwsServiceModel &model, const string &shape_name, JsonValue &out, idx_t depth,
                     vector<string> &stack) {
	out.WithString("shape", ToAws(shape_name));
	auto it = model.shapes.find(shape_name);
	if (it == model.shapes.end()) {
		return; // dangling reference: the name was emitted, there is nothing below it
	}
	auto &shape = it->second;
	out.WithString("type", ShapeJsonTypeName(shape.type));
	if (!shape.enum_values.empty()) {
		aws_json::Array<JsonValue> enums(shape.enum_values.size());
		for (size_t i = 0; i < shape.enum_values.size(); i++) {
			JsonValue enum_value;
			enum_value.AsString(ToAws(shape.enum_values[i]));
			enums[i] = std::move(enum_value);
		}
		JsonValue enum_array;
		enum_array.AsArray(enums);
		out.WithObject("enum", enum_array);
	}
	// Ancestor check first: a cycle that closes beyond the depth cap is `recursive`, not
	// `truncated` - the same label aws_sdk_shape gives that node.
	for (auto &ancestor : stack) {
		if (StringUtil::CIEquals(ancestor, shape_name)) {
			out.WithBool("recursive", true);
			return;
		}
	}
	if (depth > SHAPE_JSON_MAX_DEPTH) {
		out.WithBool("truncated", true);
		return;
	}
	stack.push_back(shape_name);
	switch (shape.type) {
	case AwsShapeType::STRUCTURE: {
		auto members = AwsJsonEmptyObject();
		// The cache stores members alphabetically; xml_order - recorded at parse time for
		// baked and folder sources alike - holds the MODEL-file order, which the CLI's
		// argument tables and JSON bodies follow.
		auto emit_member = [&](const AwsMember &member) {
			auto entry = AwsJsonEmptyObject();
			if (member.required) {
				entry.WithBool("required", true);
			}
			if (!member.location.empty()) {
				entry.WithString("location", ToAws(member.location));
			}
			if (shape.payload == member.name) {
				entry.WithBool("payload", true);
			}
			if (member.streaming) {
				entry.WithBool("streaming", true);
			}
			AppendShapeJson(model, member.shape, entry, depth + 1, stack);
			members.WithObject(ToAws(member.name), entry);
		};
		if (shape.xml_order.size() == shape.members.size()) {
			for (auto member_idx : shape.xml_order) {
				emit_member(shape.members[member_idx]);
			}
		} else {
			for (auto &member : shape.members) {
				emit_member(member);
			}
		}
		out.WithObject("members", members);
		break;
	}
	case AwsShapeType::LIST: {
		auto element = AwsJsonEmptyObject();
		AppendShapeJson(model, shape.list_member_shape, element, depth + 1, stack);
		out.WithObject("member", element);
		break;
	}
	case AwsShapeType::MAP: {
		auto key = AwsJsonEmptyObject();
		AppendShapeJson(model, shape.map_key_shape, key, depth + 1, stack);
		out.WithObject("key", key);
		auto value = AwsJsonEmptyObject();
		AppendShapeJson(model, shape.map_value_shape, value, depth + 1, stack);
		out.WithObject("value", value);
		break;
	}
	default:
		break; // scalars have nothing below them
	}
	stack.pop_back();
}

string BuildShapeJsonDocument(const AwsServiceModel &model, const AwsOperation &operation) {
	auto doc = AwsJsonEmptyObject();
	doc.WithString("service", ToAws(model.service_name));
	doc.WithString("operation", ToAws(operation.name));
	doc.WithString("cli_name", ToAws(AwsXformName(operation.name)));
	doc.WithInt64("contract_version", AWS_SDK_CONTRACT_VERSION);
	doc.WithString("protocol", ToAws(model.protocol));
	doc.WithString("http_method", ToAws(operation.http_method));
	doc.WithString("request_uri", ToAws(operation.request_uri));
	vector<string> stack;
	if (!operation.input_shape.empty()) {
		auto in = AwsJsonEmptyObject();
		AppendShapeJson(model, operation.input_shape, in, 0, stack);
		doc.WithObject("input", in);
	}
	if (!operation.output_shape.empty()) {
		auto out = AwsJsonEmptyObject();
		AppendShapeJson(model, operation.output_shape, out, 0, stack);
		doc.WithObject("output", out);
	}
	auto paginator = model.FindPaginator(operation.name);
	if (paginator && paginator->supported) {
		auto p = AwsJsonEmptyObject();
		p.WithString("input_token", ToAws(paginator->input_token));
		p.WithString("output_token", ToAws(paginator->output_token));
		p.WithString("limit_key", ToAws(paginator->limit_key));
		aws_json::Array<JsonValue> keys(paginator->result_keys.size());
		for (size_t i = 0; i < paginator->result_keys.size(); i++) {
			JsonValue key;
			key.AsString(ToAws(paginator->result_keys[i]));
			keys[i] = std::move(key);
		}
		p.WithArray("result_keys", keys);
		doc.WithObject("paginator", p);
	}
	return FromAws(doc.View().WriteCompact());
}

void ShapeJsonExec(DataChunk &args, ExpressionState &state, Vector &result) {
	auto &context = state.GetContext();
	auto count = args.size();
	for (idx_t i = 0; i < count; i++) {
		auto service = args.data[0].GetValue(i);
		auto operation = args.data[1].GetValue(i);
		auto models_source = args.ColumnCount() > 2 ? args.data[2].GetValue(i) : Value();
		if (service.IsNull() || operation.IsNull()) {
			result.SetValue(i, Value(LogicalType::VARCHAR));
			continue;
		}
		auto index = LoadContractIndex(context, StringValue::Get(service),
		                               models_source.IsNull() ? string() : StringValue::Get(models_source));
		auto &op = index->model->RequireOperation(StringValue::Get(operation));
		shared_ptr<const string> json;
		{
			lock_guard<mutex> guard(index->memo_lock);
			auto it = index->shape_json_memo.find(op.name);
			if (it != index->shape_json_memo.end()) {
				json = it->second;
			}
		}
		if (!json) {
			json = make_shared_ptr<const string>(BuildShapeJsonDocument(*index->model, op));
			lock_guard<mutex> guard(index->memo_lock);
			json = index->shape_json_memo.emplace(op.name, std::move(json)).first->second;
		}
		result.SetValue(i, Value(*json));
	}
}

//===--------------------------------------------------------------------===//
// aws_sdk_model_files(service [, models_source :=]) and aws_sdk_model_json(service)
//===--------------------------------------------------------------------===//

struct ModelFilesBindData : public TableFunctionData {
	shared_ptr<const AwsContractIndex> index;
};

unique_ptr<FunctionData> ModelFilesBind(ClientContext &context, TableFunctionBindInput &input,
                                        vector<LogicalType> &return_types, vector<Identifier> &names) {
	names.emplace_back("file_name");
	return_types.push_back(LogicalType::VARCHAR);
	names.emplace_back("content");
	return_types.push_back(LogicalType::VARCHAR);
	if (input.inputs[0].IsNull()) {
		throw InvalidInputException("aws_sdk_model_files: service must not be NULL");
	}
	auto result = make_uniq<ModelFilesBindData>();
	result->index =
	    LoadContractIndex(context, StringValue::Get(input.inputs[0]), ContractStringKwarg(input, "models_source"));
	return std::move(result);
}

void ModelFilesExec(ClientContext &, TableFunctionInput &data, DataChunk &output) {
	auto &bind_data = data.bind_data->Cast<ModelFilesBindData>();
	auto &state = data.global_state->Cast<ContractCursorState>();
	auto &files = bind_data.index->files;
	idx_t to_emit = MinValue<idx_t>(files.size() - state.cursor, STANDARD_VECTOR_SIZE);
	for (idx_t i = 0; i < to_emit; i++) {
		output.SetValue(0, i, Value(files[state.cursor + i].first));
		output.SetValue(1, i, Value(files[state.cursor + i].second));
	}
	output.SetCardinality(to_emit);
	state.cursor += to_emit;
}

void ModelJsonExec(DataChunk &args, ExpressionState &state, Vector &result) {
	auto &context = state.GetContext();
	auto count = args.size();
	for (idx_t i = 0; i < count; i++) {
		auto service = args.data[0].GetValue(i);
		auto models_source = args.ColumnCount() > 1 ? args.data[1].GetValue(i) : Value();
		if (service.IsNull()) {
			result.SetValue(i, Value(LogicalType::VARCHAR));
			continue;
		}
		auto index = LoadContractIndex(context, StringValue::Get(service),
		                               models_source.IsNull() ? string() : StringValue::Get(models_source));
		string content;
		for (auto &file : index->files) {
			if (StringUtil::EndsWith(file.first, "/service-2.json")) {
				content = file.second;
				break;
			}
		}
		result.SetValue(i, Value(content));
	}
}

//===--------------------------------------------------------------------===//
// aws_sdk_overlay(service, operation [, models_source :=])
//===--------------------------------------------------------------------===//

struct OverlayRow {
	string phase;
	string kind;
	string handler;
	string scope; // '*' or the matched operation name
	bool implemented = true;
	string detail; // the rule's parameters as compact JSON ('' when it has none)
};

void AddRuleDetail(JsonValue &detail, const AwsCustomizationRule &rule) {
	auto with = [&](const char *key, const string &value) {
		if (!value.empty()) {
			detail.WithString(key, ToAws(value));
		}
	};
	with("member", rule.member);
	with("value", rule.value);
	with("name", rule.name);
	with("header", rule.header);
	with("check", rule.check);
	with("content_type", rule.content_type);
	with("member_prefix", rule.member_prefix);
	with("shape", rule.shape);
	with("location_name", rule.location_name);
	with("empty_maps_to", rule.empty_maps_to);
	auto with_list = [&](const char *key, const vector<string> &values) {
		if (values.empty()) {
			return;
		}
		aws_json::Array<JsonValue> array(values.size());
		for (size_t i = 0; i < values.size(); i++) {
			JsonValue value;
			value.AsString(ToAws(values[i]));
			array[i] = std::move(value);
		}
		detail.WithArray(key, array);
	};
	with_list("member_shapes", rule.member_shapes);
	with_list("top_level", rule.top_level);
	if (!rule.lists.empty()) {
		auto lists = AwsJsonEmptyObject();
		for (auto &entry : rule.lists) {
			lists.WithString(ToAws(entry.first), ToAws(entry.second));
		}
		detail.WithObject("lists", lists);
	}
}

string DetailJson(const JsonValue &detail) {
	auto text = FromAws(detail.View().WriteCompact());
	return text == "{}" ? string() : text;
}

vector<OverlayRow> BuildOverlayRows(const AwsServiceModel &model, const AwsOperation &operation) {
	auto &overlay = AwsCustomizations();
	vector<OverlayRow> rows;

	for (auto &alias : overlay.service_aliases) {
		if (StringUtil::CIEquals(alias.second, model.service_name)) {
			auto detail = AwsJsonEmptyObject();
			detail.WithString("alias", ToAws(alias.first));
			rows.push_back({"resolve", "service_alias", "handle_service_name_alias", "*", true, DetailJson(detail)});
		}
	}
	auto patches = overlay.model_patches.find(model.service_name);
	if (patches != overlay.model_patches.end()) {
		for (auto &patch : patches->second) {
			auto detail = AwsJsonEmptyObject();
			if (!patch.label.empty()) {
				detail.WithString("label", ToAws(patch.label));
			}
			if (!patch.prefix.empty()) {
				detail.WithString("prefix", ToAws(patch.prefix));
			}
			if (!patch.when.empty()) {
				detail.WithString("when", ToAws(patch.when));
			}
			rows.push_back({"model", patch.kind, patch.handler, "*", true, DetailJson(detail)});
		}
	}
	for (auto service_key : {string("*"), model.service_name}) {
		auto section = overlay.services.find(service_key);
		if (section == overlay.services.end()) {
			continue;
		}
		for (auto *rules : {&section->second.request, &section->second.response, &section->second.error}) {
			for (auto &rule : *rules) {
				bool matches = rule.operations.empty();
				for (auto &op : rule.operations) {
					if (StringUtil::CIEquals(op, operation.name)) {
						matches = true;
						break;
					}
				}
				if (!matches) {
					continue;
				}
				auto detail = AwsJsonEmptyObject();
				AddRuleDetail(detail, rule);
				rows.push_back({rule.phase, rule.kind, rule.handler, rule.operations.empty() ? "*" : operation.name,
				                rule.implemented, DetailJson(detail)});
			}
		}
		if (section->second.has_region_redirect) {
			auto detail = AwsJsonEmptyObject();
			detail.WithInt64("redirect_status", section->second.redirect_status);
			detail.WithString("redirect_region_header", ToAws(section->second.redirect_region_header));
			rows.push_back(
			    {"retry", "region_redirect", section->second.redirect_handler, "*", true, DetailJson(detail)});
		}
	}
	return rows;
}

struct OverlayBindData : public TableFunctionData {
	vector<OverlayRow> rows;
};

unique_ptr<FunctionData> OverlayBind(ClientContext &context, TableFunctionBindInput &input,
                                     vector<LogicalType> &return_types, vector<Identifier> &names) {
	for (auto name : {"phase", "kind", "handler", "scope"}) {
		names.emplace_back(name);
		return_types.push_back(LogicalType::VARCHAR);
	}
	names.emplace_back("implemented");
	return_types.push_back(LogicalType::BOOLEAN);
	names.emplace_back("detail");
	return_types.push_back(LogicalType::VARCHAR);

	if (input.inputs[0].IsNull() || input.inputs[1].IsNull()) {
		throw InvalidInputException("aws_sdk_overlay: service and operation must not be NULL");
	}
	auto index =
	    LoadContractIndex(context, StringValue::Get(input.inputs[0]), ContractStringKwarg(input, "models_source"));
	auto &operation = index->model->RequireOperation(StringValue::Get(input.inputs[1]));
	auto result = make_uniq<OverlayBindData>();
	result->rows = BuildOverlayRows(*index->model, operation);
	return std::move(result);
}

void OverlayExec(ClientContext &, TableFunctionInput &data, DataChunk &output) {
	auto &bind_data = data.bind_data->Cast<OverlayBindData>();
	auto &state = data.global_state->Cast<ContractCursorState>();
	idx_t to_emit = MinValue<idx_t>(bind_data.rows.size() - state.cursor, STANDARD_VECTOR_SIZE);
	for (idx_t i = 0; i < to_emit; i++) {
		auto &row = bind_data.rows[state.cursor + i];
		output.SetValue(0, i, Value(row.phase));
		output.SetValue(1, i, Value(row.kind));
		output.SetValue(2, i, Value(row.handler));
		output.SetValue(3, i, Value(row.scope));
		output.SetValue(4, i, Value::BOOLEAN(row.implemented));
		output.SetValue(5, i, StringOrNull(row.detail));
	}
	output.SetCardinality(to_emit);
	state.cursor += to_emit;
}

//===--------------------------------------------------------------------===//
// aws_sdk_services([models_source :=]): what aws_sdk_call can call at all
//===--------------------------------------------------------------------===//

struct ServicesRow {
	string service;
	string api_version;
	string protocol;
	int64_t operation_count = 0;
	string source; // 'baked' | 'folder'
	//! False when the service document did not parse: the row still lists the service
	//! (protocol/operation_count NULL) - a discovery function degrades, it does not fail.
	bool facts_ok = true;
};

struct ServicesBindData : public TableFunctionData {
	vector<ServicesRow> rows;
};

//! metadata.protocol and the operation count of one service-2.json document, parsed
//! transiently: the services listing must stay cheap in memory, so it never populates the
//! process-wide parsed-model cache the way a call or the operations sweep does. A document
//! that does not parse (one truncated file in a user's checkout) must not fail the whole
//! listing - the lister's job is discovery, so the row degrades to NULL facts instead;
//! aws_sdk_call on that service still errors, naming the file.
void FillServiceFacts(const string &service_json, ServicesRow &row) {
	JsonValue doc(ToAws(service_json));
	if (!doc.WasParseSuccessful()) {
		row.facts_ok = false;
		return;
	}
	auto view = doc.View();
	if (view.ValueExists("metadata")) {
		auto metadata = view.GetObject("metadata");
		if (metadata.ValueExists("protocol")) {
			row.protocol = FromAws(metadata.GetString("protocol"));
		}
	}
	if (view.ValueExists("operations")) {
		row.operation_count = NumericCast<int64_t>(view.GetObject("operations").GetAllObjects().size());
	}
}

unique_ptr<FunctionData> ServicesBind(ClientContext &context, TableFunctionBindInput &input,
                                      vector<LogicalType> &return_types, vector<Identifier> &names) {
	auto emit = [&](const char *name, const LogicalType &type) {
		names.emplace_back(name);
		return_types.push_back(type);
	};
	emit("service", LogicalType::VARCHAR);
	emit("api_version", LogicalType::VARCHAR);
	emit("protocol", LogicalType::VARCHAR);
	emit("operation_count", LogicalType::BIGINT);
	emit("source", LogicalType::VARCHAR);

	auto result = make_uniq<ServicesBindData>();
	// The listing covers the CONFIGURED source only - the baked set, or a folder's service
	// directories - never a union, because the source is the whole model set (the same rule
	// as aws_sdk_call: a service the folder does not contain is unknown even when a baked
	// model of it exists).
	auto models_source = NormalizedContractModelsSource(context, ContractStringKwarg(input, "models_source"));
	if (models_source == "baked") {
		for (idx_t i = 0; i < BAKED_AWS_MODEL_COUNT; i++) {
			auto &baked = *BAKED_AWS_MODELS[i];
			ServicesRow row;
			row.service = baked.service;
			row.api_version = baked.api_version;
			row.source = "baked";
			FillServiceFacts(InflateBakedAwsBlob(baked.service_model), row);
			result->rows.push_back(std::move(row));
		}
	} else {
		auto &fs = FileSystem::GetFileSystem(context);
		fs.ListFiles(models_source, [&](const string &service_name, bool is_dir) {
			if (!is_dir) {
				return;
			}
			auto service_dir = fs.JoinPath(models_source, service_name);
			auto latest = LatestApiVersionDir(fs, service_dir);
			if (latest.empty()) {
				return;
			}
			auto model_path = fs.JoinPath(fs.JoinPath(service_dir, latest), "service-2.json");
			if (!fs.FileExists(model_path)) {
				return;
			}
			ServicesRow row;
			row.service = service_name;
			row.api_version = latest;
			row.source = "folder";
			FillServiceFacts(ReadWholeFile(fs, model_path), row);
			result->rows.push_back(std::move(row));
		});
	}
	// Sorted by service so two releases (and the two sources) diff cleanly.
	std::sort(result->rows.begin(), result->rows.end(),
	          [](const ServicesRow &a, const ServicesRow &b) { return a.service < b.service; });
	return std::move(result);
}

void ServicesExec(ClientContext &, TableFunctionInput &data, DataChunk &output) {
	auto &bind_data = data.bind_data->Cast<ServicesBindData>();
	auto &state = data.global_state->Cast<ContractCursorState>();
	idx_t to_emit = MinValue<idx_t>(bind_data.rows.size() - state.cursor, STANDARD_VECTOR_SIZE);
	for (idx_t i = 0; i < to_emit; i++) {
		auto &row = bind_data.rows[state.cursor + i];
		output.SetValue(0, i, Value(row.service));
		output.SetValue(1, i, Value(row.api_version));
		output.SetValue(2, i, row.facts_ok ? StringOrNull(row.protocol) : Value(LogicalType::VARCHAR));
		output.SetValue(3, i, row.facts_ok ? Value::BIGINT(row.operation_count) : Value(LogicalType::BIGINT));
		output.SetValue(4, i, Value(row.source));
	}
	output.SetCardinality(to_emit);
	state.cursor += to_emit;
}

//===--------------------------------------------------------------------===//
// aws_sdk_contract_version()
//===--------------------------------------------------------------------===//

void ContractVersionExec(DataChunk &args, ExpressionState &, Vector &result) {
	result.Reference(Value::INTEGER(AWS_SDK_CONTRACT_VERSION), count_t(args.size()));
}

} // namespace

//===--------------------------------------------------------------------===//
// Registration
//===--------------------------------------------------------------------===//

void RegisterAwsSdkContractFunctions(ExtensionLoader &loader) {
	const string category = "aws_sdk";

	FunctionSignature operations_signature;
	operations_signature.AddPositionalOnly("service", LogicalType::VARCHAR);
	operations_signature.AddKeywordOnly("models_source", LogicalType::VARCHAR, Value());
	TableFunctionSet operations_set("aws_sdk_operations");
	operations_set.AddFunction(TableFunction("aws_sdk_operations", std::move(operations_signature), OperationsExec,
	                                         OperationsBind, ContractCursorInit));
	// The no-argument catalog sweep: the same rows for EVERY service of the configured
	// models source, with a leading `service` column - the discovery entry point ("what can
	// be called at all").
	operations_set.AddFunction(
	    TableFunction("aws_sdk_operations", FunctionSignature(), OperationsExec, OperationsBind, ContractCursorInit));
	loader.RegisterFunction(
	    Documented(std::move(operations_set),
	               "Lists every operation of an AWS service model, one row per operation sorted by name: the HTTP "
	               "method and request URI, the service protocol, the input/output shape names, whether a paginator "
	               "exists ('modelled' from paginators-1.json, 'convention' for the token-convention fallback, else "
	               "'none'), the waiter names defined on the operation (waiters-2.json), streaming and event-stream "
	               "flags per direction, and whether the model marks the operation deprecated. Part of the SQL "
	               "contract (aws_sdk_contract_version(), docs/aws_sdk_sql_contract.md); answers from the baked "
	               "models, or from a botocore-layout folder via models_source := / SET aws_sdk_models_source "
	               "(then the only model source, like aws_sdk_call). Without arguments it sweeps the whole "
	               "catalog of the configured source - the same rows for every service, with a leading service "
	               "column.",
	               "FROM aws_sdk_operations('sts')", category));

	FunctionSignature shape_signature;
	shape_signature.AddPositionalOnly("service", LogicalType::VARCHAR);
	shape_signature.AddPositionalOnly("operation", LogicalType::VARCHAR);
	shape_signature.AddKeywordOnly("models_source", LogicalType::VARCHAR, Value());
	loader.RegisterFunction(
	    Documented(TableFunction("aws_sdk_shape", std::move(shape_signature), ShapeExec, ShapeBind, ContractCursorInit),
	               "The full input and output trees of one operation as typed rows: a stable member path "
	               "('Filters[].Name', 'Tags{value}'), the member and its CLI (kebab-case) name, the target shape and "
	               "its model type, required, enum values, pattern and min/max constraints, the member location (uri, "
	               "querystring, header(s), statusCode, payload or body), streaming, and a documentation pointer into "
	               "the original botocore service-2.json (documentation itself is stripped from the baked models). "
	               "Recursive shapes stop where a member's target is an ancestor (recursive = true). The operation "
	               "accepts the model's PascalCase or the CLI kebab-case name. Part of the SQL contract "
	               "(aws_sdk_contract_version(), docs/aws_sdk_sql_contract.md).",
	               "FROM aws_sdk_shape('sts', 'assume-role') WHERE direction = 'input'", category));

	FunctionSignature files_signature;
	files_signature.AddPositionalOnly("service", LogicalType::VARCHAR);
	files_signature.AddKeywordOnly("models_source", LogicalType::VARCHAR, Value());
	loader.RegisterFunction(
	    Documented(TableFunction("aws_sdk_model_files", std::move(files_signature), ModelFilesExec, ModelFilesBind,
	                             ContractCursorInit),
	               "The botocore-shaped model files of a service as (file_name, content) rows: service-2.json, "
	               "paginators-1.json, waiters-2.json and endpoint-rule-set-1.json, as present. file_name is the "
	               "relative path under an AWS_DATA_PATH root ('<service>/<api-version>/service-2.json'), so writing "
	               "the rows to disk yields a data directory botocore and the AWS CLI load as-is. Content is "
	               "structural only: documentation stripped, minified, and the bake's internal memberOrder key "
	               "removed. Part of the SQL contract (aws_sdk_contract_version(), docs/aws_sdk_sql_contract.md).",
	               "FROM aws_sdk_model_files('sts')", category));

	FunctionSignature overlay_signature;
	overlay_signature.AddPositionalOnly("service", LogicalType::VARCHAR);
	overlay_signature.AddPositionalOnly("operation", LogicalType::VARCHAR);
	overlay_signature.AddKeywordOnly("models_source", LogicalType::VARCHAR, Value());
	loader.RegisterFunction(Documented(
	    TableFunction("aws_sdk_overlay", std::move(overlay_signature), OverlayExec, OverlayBind, ContractCursorInit),
	    "The customization-overlay rules that apply to one operation - the botocore handlers.py parity "
	    "rules baked next to the models (aws_sdk_customizations() lists them all), filtered to the "
	    "service and operation and including each rule's parameters as a JSON detail column. scope is "
	    "'*' for a service-wide rule, the operation name for an operation-scoped one; implemented is "
	    "false for a rule kind this build gates instead of interpreting. Read-only: the rules come from "
	    "the baked overlay (provenance in aws_sdk_models_version()). Part of the SQL contract "
	    "(aws_sdk_contract_version(), docs/aws_sdk_sql_contract.md).",
	    "FROM aws_sdk_overlay('s3', 'put-object')", category));

	ScalarFunctionSet shape_json_set("aws_sdk_shape_json");
	ScalarFunction shape_json_two("aws_sdk_shape_json", {LogicalType::VARCHAR, LogicalType::VARCHAR},
	                              LogicalType::VARCHAR, ShapeJsonExec);
	ScalarFunction shape_json_three("aws_sdk_shape_json",
	                                {LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR},
	                                LogicalType::VARCHAR, ShapeJsonExec);
	for (auto *fn : {&shape_json_two, &shape_json_three}) {
		fn->SetFallible();
		// VOLATILE so a probe behind a filter is never constant-folded ahead of it (the
		// same reasoning as aws_sdk_parse_response).
		fn->SetStability(FunctionStability::VOLATILE);
		shape_json_set.AddFunction(*fn);
	}
	loader.RegisterFunction(
	    Documented(std::move(shape_json_set),
	               "The operation's input and output trees as one nested JSON document a parser walks: {service, "
	               "operation, cli_name, contract_version, protocol, http_method, request_uri, input: {shape, type, "
	               "members: {...}}, output: {...}, paginator: {input_token, output_token, limit_key, result_keys}}. "
	               "A structure's members is an ordered OBJECT in MODEL member order - the order a CLI argument "
	               "table and awscli-parity output rendering follow; a list carries its element under 'member', a "
	               "map under 'key'/'value'; member entries carry required/location/payload/streaming, enums sit "
	               "under 'enum'; recursion stops with 'recursive', depth with 'truncated' (absent instead of "
	               "false/NULL throughout). The paginator object appears only for a modelled, supported paginator. "
	               "Takes (service, operation[, models_source]); the operation is the model's PascalCase name or its "
	               "cli_name. Gate-free: a trait-gated operation is still describable. Part of the SQL contract "
	               "(aws_sdk_contract_version(), docs/aws_sdk_sql_contract.md).",
	               "SELECT aws_sdk_shape_json('sts', 'get-caller-identity')", category));

	ScalarFunctionSet model_json_set("aws_sdk_model_json");
	ScalarFunction model_json_one("aws_sdk_model_json", {LogicalType::VARCHAR}, LogicalType::VARCHAR, ModelJsonExec);
	ScalarFunction model_json_two("aws_sdk_model_json", {LogicalType::VARCHAR, LogicalType::VARCHAR},
	                              LogicalType::VARCHAR, ModelJsonExec);
	for (auto *fn : {&model_json_one, &model_json_two}) {
		fn->SetFallible();
		fn->SetStability(FunctionStability::VOLATILE);
		model_json_set.AddFunction(*fn);
	}
	loader.RegisterFunction(
	    Documented(std::move(model_json_set),
	               "The service's service-2.json content as aws_sdk_model_files() emits it: botocore-shaped and "
	               "structural only (minified, documentation keys stripped, clientContextParams kept verbatim). "
	               "Takes (service[, models_source]). Part of the SQL contract (aws_sdk_contract_version(), "
	               "docs/aws_sdk_sql_contract.md).",
	               "SELECT aws_sdk_model_json('sts')", category));

	FunctionSignature services_signature;
	services_signature.AddKeywordOnly("models_source", LogicalType::VARCHAR, Value());
	loader.RegisterFunction(
	    Documented(TableFunction("aws_sdk_services", std::move(services_signature), ServicesExec, ServicesBind,
	                             ContractCursorInit),
	               "Lists the AWS services aws_sdk_call can call, one row per service sorted by name: the service name "
	               "(CLI vocabulary - the first word of an aws_sdk_call op string), its api version, wire protocol and "
	               "operation count, and the source of its model ('baked' for the models built into this binary, "
	               "'folder' for a botocore-layout folder given as models_source := or SET aws_sdk_models_source). "
	               "The listing covers the configured source only - a folder source is the whole model set, so its "
	               "rows replace the baked catalog, exactly like aws_sdk_call's resolution. Part of the SQL "
	               "contract (aws_sdk_contract_version(), docs/aws_sdk_sql_contract.md).",
	               "FROM aws_sdk_services()", category));

	ScalarFunction contract_version("aws_sdk_contract_version", {}, LogicalType::INTEGER, ContractVersionExec);
	loader.RegisterFunction(
	    Documented(std::move(contract_version),
	               "The version of the SQL contract these functions implement (aws_sdk_operations, aws_sdk_shape, "
	               "aws_sdk_shape_json, aws_sdk_model_files, aws_sdk_model_json, aws_sdk_overlay). Bumped by any "
	               "breaking change - a column removed or renamed, a meaning change; additions do not bump it. "
	               "Version 2: aws_sdk_shape_json became the nested model-order document, and aws_sdk_call grew "
	               "options.unsigned. The contract is documented in docs/aws_sdk_sql_contract.md.",
	               "SELECT aws_sdk_contract_version()", category));
}

} // namespace duckdb
