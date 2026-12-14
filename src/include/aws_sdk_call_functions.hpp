#pragma once

namespace duckdb {
class ExtensionLoader;

//! The two aws_sdk_call entry points - the table function aws_sdk_call(op, inputs :=,
//! output_format :=, options :=) and the scalar aws_sdk_call(op, inputs :=, options :=) returning
//! one VARIANT per row - plus the companions they are documented with: aws_sdk_resolve_endpoint,
//! aws_sdk_parse_response (test support for the response path), aws_sdk_implemented_traits,
//! aws_sdk_customizations and aws_sdk_models_version.
class AwsSdkCallFunctions {
public:
	static void Register(ExtensionLoader &loader);
};

//! The SQL contract for CLI- and Python-shaped faces over aws_sdk_call (defined in
//! aws_sdk_contract.cpp): aws_sdk_services, aws_sdk_operations, aws_sdk_shape,
//! aws_sdk_shape_json, aws_sdk_model_files, aws_sdk_model_json, aws_sdk_overlay and
//! aws_sdk_contract_version. Documented in docs/aws_sdk_sql_contract.md.
void RegisterAwsSdkContractFunctions(ExtensionLoader &loader);

//! Registers aws_sdk_call_api_tests() and aws_sdk_call_api_probe(), the unit tests of the
//! AwsSdkCall C++ API (defined in aws_sdk_reference.cpp).
void RegisterAwsSdkCallApiTests(ExtensionLoader &loader);

//! Registers aws_xml_tests(), the unit tests of the minimal XML reader/writer behind the
//! interpreter's 'query' and 'rest-xml' protocols (defined in aws_xml_tests.cpp).
void RegisterAwsXmlTests(ExtensionLoader &loader);

//! Registers aws_sdk_customizations_tests(), the unit tests of the customization-overlay
//! parser, the unknown-rule-kind gate and the botocore-parity helpers (defined in
//! aws_sdk_customizations.cpp).
void RegisterAwsSdkCustomizationTests(ExtensionLoader &loader);

} // namespace duckdb
