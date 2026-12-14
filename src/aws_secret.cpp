#include "aws_http_client.hpp"
#include "duckdb/main/database.hpp"
#include "aws_secret.hpp"
#include "aws_client.hpp"
#include "rds/rds_utils.hpp"
#include "utils/utils.hpp"

#include "duckdb/common/case_insensitive_map.hpp"
#include "duckdb/common/exception.hpp"
#include "duckdb/common/file_system.hpp"
#include "duckdb/common/types/blob.hpp"
#include "duckdb/common/types/timestamp.hpp"
#include "duckdb/logging/logger.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/main/extension/extension_loader.hpp"
#include "duckdb/main/os_util.hpp"
#include "duckdb/main/settings.hpp"

#include <aws/core/Aws.h>
#include <aws/core/auth/AWSCredentialsProviderChain.h>
#include <aws/core/auth/GeneralHTTPCredentialsProvider.h>
#include <aws/core/auth/LoginCredentialsProvider.h>
#include <aws/core/auth/SSOCredentialsProvider.h>
#include <aws/core/auth/STSCredentialsProvider.h>
#include <aws/core/client/ClientConfiguration.h>
#include <aws/core/config/AWSConfigFileProfileConfigLoader.h>
#include <aws/core/config/AWSProfileConfigLoaderBase.h>
#include <aws/core/config/EndpointResolver.h>
#include <aws/core/utils/DateTime.h>
#include <aws/core/utils/HashingUtils.h>
#include <aws/core/utils/json/JsonSerializer.h>
#include <aws/identity-management/auth/STSAssumeRoleCredentialsProvider.h>
#include <aws/rds/RDSClient.h>
#include <aws/sts/STSClient.h>
#include <aws/sts/model/AssumeRoleRequest.h>
#include <algorithm>
#include <fstream>
#include <mutex>

#include <sys/stat.h>

namespace duckdb {

#if defined(__EMSCRIPTEN__)
static constexpr bool AWS_DISABLE_IMDS = true;
#else
static constexpr bool AWS_DISABLE_IMDS = false;
#endif

//! We use a global here to store the path that is selected on the ICAPI::InitializeCurl call
static string SELECTED_CURL_CERT_PATH;

// we statically compile in libcurl, which means the cert file location of the build machine is the
// place curl will look. But not every distro has this file in the same location, so we search a
// number of common locations and use the first one we find.
static string certFileLocations[] = {
    // Arch, Debian-based, Gentoo
    "/etc/ssl/certs/ca-certificates.crt",
    // Red Hat 7 based
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    // Red hat 6 based
    "/etc/pki/tls/certs/ca-bundle.crt",
    // OpenSUSE
    "/etc/ssl/ca-bundle.pem",
    // Alpine
    "/etc/ssl/cert.pem"};

// enumerate create secret VALIDATION options without making a formal enum
static struct {
	const set<string> options = {"exists", "none"};
	const string default_ = "exists";
} CreateAwsSecretValidation;

//! Partial duplicate of duckdb's GetDefaultUserAgent(): its format does not fit the SDK's appId field
static string DuckDBAwsUserAgentAppId() {
	return "duckdb/" + string(DuckDB::LibraryVersion());
}

//! See aws_client.hpp for rationale.
Aws::Client::ClientConfiguration BuildClientConfigWithCa() {
	EnsureAwsSdkInitialized();
	// With no region in the environment or a profile, the default constructor asks the EC2 metadata
	// service for one. A browser cannot reach 169.254.169.254, and the request is a synchronous XHR
	// without a timeout, so every client construction would block for minutes. Callers set the region.
	Aws::Client::ClientConfigurationInitValues init;
	init.shouldDisableIMDS = AWS_DISABLE_IMDS;
	Aws::Client::ClientConfiguration cfg(init);
	if (!SELECTED_CURL_CERT_PATH.empty()) {
		cfg.caFile = SELECTED_CURL_CERT_PATH;
	}
	// An app id the user set (AWS_SDK_UA_APP_ID or the sdk_ua_app_id profile key) wins
	if (cfg.appId.empty()) {
		cfg.appId = DuckDBAwsUserAgentAppId();
	}
	// custom_user_agent is caller metadata DuckDB appends to its own User-Agent; the SDK offers
	// no append hook (a non-empty cfg.userAgent replaces the computed string wholesale), so the
	// override is the SDK's own computed value - which carries the app/duckdb token above -
	// plus the custom text. Fixed at database startup, like the DuckDB HTTP transports read it.
	auto db = TryResolveBoundAwsInstance();
	if (db) {
		auto &custom_user_agent = DBConfig::GetConfig(*db).options.custom_user_agent;
		if (!custom_user_agent.empty()) {
			cfg.userAgent = Aws::Client::ComputeUserAgentString(&cfg) + " " + custom_user_agent.c_str();
		}
	}
	return cfg;
}

//! A hostname label (RFC 1123, plus the underscore some resolvers accept). Values that end up
//! inside an endpoint hostname (the region, the r2 account id) must be labels: anything else
//! (a dot, slash, colon, '@', whitespace) could splice a different host into the URL the
//! secret's credentials are sent to.
static bool IsHostnameLabel(const string &text) {
	if (text.empty() || text.size() > 63) {
		return false;
	}
	for (auto c : text) {
		if (!StringUtil::CharacterIsAlphaNumeric(c) && c != '-' && c != '_') {
			return false;
		}
	}
	return text.front() != '-' && text.back() != '-';
}

//! Parse and set the remaining options
static void ParseCoreS3Config(CreateSecretInput &input, KeyValueSecret &secret) {
	vector<string> options = {"key_id", "secret", "region", "endpoint", "session_token", "url_style", "use_ssl",
	                          "requester_pays",
	                          // The registered named parameter; httpfs reads the key under either name
	                          "url_compatibility_mode", "http_proxy", "http_proxy_username", "http_proxy_password"};
	for (const auto &val : options) {
		auto set_region_param = input.options.find(val);
		if (set_region_param != input.options.end()) {
			secret.secret_map[Identifier(val)] = set_region_param->second;
		}
	}
}

//! Reads the server-side encryption options. They mirror KMS_KEY_ID and SSE_C_KEY of the httpfs `config`
//! provider, so a credential_chain secret can write encrypted objects and keep encrypting them across refreshes.
static void ParseServerSideEncryptionConfig(CreateSecretInput &input, KeyValueSecret &secret) {
	auto kms_key_id = input.options.find("kms_key_id");
	if (kms_key_id != input.options.end()) {
		secret.secret_map["kms_key_id"] = kms_key_id->second.ToString();
	}
	auto sse_c_key = input.options.find("sse_c_key");
	if (sse_c_key == input.options.end()) {
		return;
	}
	auto key = sse_c_key->second.ToString();
	// Same check as httpfs: canonical base64 of exactly 32 bytes. The error never echoes the key.
	string decoded_key;
	try {
		decoded_key = Blob::FromBase64(key);
	} catch (std::exception &) {
		throw InvalidInputException("SSE_C_KEY must be a valid base64-encoded 256-bit key");
	}
	if (decoded_key.size() != 32 || Blob::ToBase64(decoded_key) != key) {
		throw InvalidInputException("SSE_C_KEY must be a valid base64-encoded 256-bit key");
	}
	secret.secret_map["sse_c_key"] = key;
	secret.redact_keys.insert("sse_c_key");
	// With REFRESH 'auto', refresh_info holds a copy of every CREATE SECRET option, including the key.
	secret.redact_keys.insert("refresh_info");
}

//! This constructs the base S3 Type secret
static unique_ptr<KeyValueSecret> ConstructBaseS3Secret(vector<string> &prefix_paths_p, const Identifier &type,
                                                        const Identifier &provider, const Identifier &name) {
	auto return_value = make_uniq<KeyValueSecret>(prefix_paths_p, type, provider, name);
	return_value->redact_keys = {"secret", "session_token"};
	return return_value;
}

static bool TryLoadProfileFromFile(const Aws::String &file_path, const bool use_profile_prefix,
                                   const std::string &profile_name, Aws::Config::Profile &out_profile) {
	Aws::Config::AWSConfigFileProfileConfigLoader loader(file_path, use_profile_prefix);
	if (!loader.Load()) {
		return false;
	}
	const auto &profiles = loader.GetProfiles();
	auto entry = profiles.find(profile_name);
	if (entry == profiles.end()) {
		return false;
	}
	out_profile = entry->second;
	return true;
}

//! The key names a profile's section defines in one config file. The SDK's Profile exposes
//! single-key lookup (GetValue) but no enumeration of its key/value map, so the both-files
//! merge in GetAwsProfile rediscovers the names from the file and reads each value back
//! through the loaded Profile, keeping the SDK's own parsing of the values.
static void CollectProfileKeyNames(const Aws::String &file_path, const bool use_profile_prefix,
                                   const std::string &profile_name, set<string> &out_keys) {
	std::ifstream file(file_path.c_str());
	if (!file) {
		return;
	}
	string plain_header = "[" + profile_name + "]";
	string prefixed_header = "[profile " + profile_name + "]";
	bool in_section = false;
	string line;
	while (std::getline(file, line)) {
		string trimmed = line;
		StringUtil::LTrim(trimmed);
		StringUtil::RTrim(trimmed);
		if (trimmed.empty() || trimmed[0] == '#' || trimmed[0] == ';') {
			continue;
		}
		if (trimmed[0] == '[') {
			in_section = trimmed == plain_header || (use_profile_prefix && trimmed == prefixed_header);
			continue;
		}
		// An indented line is a continuation / sub-property of the preceding key, not a key
		if (!in_section || line[0] == ' ' || line[0] == '\t') {
			continue;
		}
		auto separator = trimmed.find('=');
		if (separator == string::npos) {
			continue;
		}
		string key = trimmed.substr(0, separator);
		StringUtil::RTrim(key);
		if (!key.empty()) {
			out_keys.insert(key);
		}
	}
}

Aws::Config::Profile GetAwsProfile(const std::string &profile_name, const bool require_profile) {
	EnsureAwsSdkInitialized(); // the SDK config loader needs its runtime
	// A profile can live in the config file (AWS_CONFIG_FILE, default ~/.aws/config), the shared
	// credentials file (AWS_SHARED_CREDENTIALS_FILE, default ~/.aws/credentials), or both — the
	// credentials-file-only layout is what the CLI/boto3 write by default. The SDK's own providers
	// consult both, so validation must too; on conflict the config file wins, except for the access
	// keys themselves, where a non-empty credentials-file entry is authoritative (it is the file the
	// SDK's ProfileConfigFileAWSCredentialsProvider actually reads keys from).
	auto config_file_path = Aws::Auth::GetConfigProfileFilename();
	auto credentials_file_path = Aws::Auth::ProfileConfigFileAWSCredentialsProvider::GetCredentialsProfileFilename();

	Aws::Config::Profile config_profile;
	Aws::Config::Profile credentials_profile;
	bool in_config = TryLoadProfileFromFile(config_file_path, true, profile_name, config_profile);
	bool in_credentials = TryLoadProfileFromFile(credentials_file_path, false, profile_name, credentials_profile);

	if (in_config && in_credentials) {
		auto merged = config_profile;
		if (!credentials_profile.GetCredentials().IsEmpty()) {
			merged.SetCredentials(credentials_profile.GetCredentials());
		}
		if (merged.GetRegion().empty()) {
			merged.SetRegion(credentials_profile.GetRegion());
		}
		if (merged.GetRoleArn().empty()) {
			merged.SetRoleArn(credentials_profile.GetRoleArn());
		}
		if (merged.GetExternalId().empty()) {
			merged.SetExternalId(credentials_profile.GetExternalId());
		}
		if (merged.GetSourceProfile().empty()) {
			merged.SetSourceProfile(credentials_profile.GetSourceProfile());
		}
		if (merged.GetCredentialProcess().empty()) {
			merged.SetCredentialProcess(credentials_profile.GetCredentialProcess());
		}
		// The SSO members, so an sso profile whose keys live in the credentials file dispatches
		if (merged.GetSsoStartUrl().empty()) {
			merged.SetSsoStartUrl(credentials_profile.GetSsoStartUrl());
		}
		if (merged.GetSsoRegion().empty()) {
			merged.SetSsoRegion(credentials_profile.GetSsoRegion());
		}
		if (merged.GetSsoAccountId().empty()) {
			merged.SetSsoAccountId(credentials_profile.GetSsoAccountId());
		}
		if (merged.GetSsoRoleName().empty()) {
			merged.SetSsoRoleName(credentials_profile.GetSsoRoleName());
		}
		if (!merged.IsSsoSessionSet() && credentials_profile.IsSsoSessionSet()) {
			merged.SetSsoSession(credentials_profile.GetSsoSession());
		}
		// Every remaining key either file defines (role_session_name, duration_seconds,
		// credential_source, login_session, ...) is read through GetValue, so the merged
		// key/value map must carry them all; the typed copies above only cover the members
		// the SDK parses out. Config wins per key, except the access keys, which follow the
		// credentials-file-wins rule of SetCredentials above.
		set<string> key_names;
		CollectProfileKeyNames(config_file_path, true, profile_name, key_names);
		CollectProfileKeyNames(credentials_file_path, false, profile_name, key_names);
		Aws::Map<Aws::String, Aws::String> merged_pairs;
		for (const auto &key : key_names) {
			static const set<string> CREDENTIALS_FILE_WINS = {"aws_access_key_id", "aws_secret_access_key",
			                                                  "aws_session_token"};
			bool credentials_file_key =
			    CREDENTIALS_FILE_WINS.count(key) && !credentials_profile.GetCredentials().IsEmpty();
			auto value = credentials_file_key ? credentials_profile.GetValue(key) : config_profile.GetValue(key);
			if (value.empty()) {
				value = credentials_file_key ? config_profile.GetValue(key) : credentials_profile.GetValue(key);
			}
			if (!value.empty()) {
				merged_pairs[key] = value;
			}
		}
		merged.SetAllKeyValPairs(std::move(merged_pairs));
		return merged;
	}
	if (in_config) {
		return config_profile;
	}
	if (in_credentials) {
		return credentials_profile;
	}
	if (require_profile) {
		throw InvalidConfigurationException(
		    "Secret Validation Failure: no profile '%s' found in config file %s or credentials file %s", profile_name,
		    config_file_path, credentials_file_path);
	}
	return Aws::Config::Profile(); // empty profile
}

//! Whether the profile's own contents call for the SSO credentials provider
static bool ProfileUsesSso(const Aws::Config::Profile &profile) {
	return profile.IsSsoSessionSet() || !profile.GetSsoStartUrl().empty();
}

//! Whether the profile's own contents call for the `aws login` credentials provider
static bool ProfileUsesLogin(const Aws::Config::Profile &profile) {
	return !profile.GetValue("login_session").empty();
}

//! Whether the profile itself defines a non-role credential source: static keys (GetAwsProfile
//! merges both files, so keys from either are visible), SSO, a credential_process, or an
//! `aws login` session. This is what a role profile that names itself as source_profile
//! resolves its base credentials to.
static bool ProfileHasOwnCredentials(const Aws::Config::Profile &profile) {
	return ProfileUsesSso(profile) || !profile.GetCredentialProcess().empty() || !profile.GetCredentials().IsEmpty() ||
	       ProfileUsesLogin(profile);
}

//! The path of the cached SSO token for a profile: <profile dir>/sso/cache/<sha1 hex>.json, keyed on
//! the sso_session name when the profile has one and on the legacy sso_start_url otherwise, exactly
//! as the SDK's SSOCredentialsProvider / SSOBearerTokenProvider compute it.
static string SsoTokenCachePath(const Aws::Config::Profile &profile) {
	Aws::String cache_key = profile.IsSsoSessionSet() ? profile.GetSsoSession().GetName() : profile.GetSsoStartUrl();
	Aws::String hashed_key = Aws::Utils::HashingUtils::HexEncode(Aws::Utils::HashingUtils::CalculateSHA1(cache_key));
	auto profile_directory = Aws::Auth::ProfileConfigFileAWSCredentialsProvider::GetProfileDirectory();
	return string(profile_directory) + "/sso/cache/" + string(hashed_key) + ".json";
}

//! Why an SSO profile yielded no credentials, with the command that fixes it. The token cache is
//! inspected the way the SDK's providers read it, so "missing" and "expired" are reported exactly;
//! any other failure (e.g. the portal rejecting a valid token) gets the generic wording.
static string DescribeSsoLoginHelp(const string &profile_name) {
	auto profile = GetAwsProfile(profile_name, false);
	string login_command = "aws sso login --profile " + profile_name;
	if (!ProfileUsesSso(profile)) {
		return "";
	}
	auto token_path = SsoTokenCachePath(profile);
	std::ifstream token_file(token_path.c_str());
	if (!token_file) {
		return StringUtil::Format("\nThe profile '%s' uses AWS IAM Identity Center (SSO) and no SSO token is "
		                          "cached for it. Run `%s` and retry.",
		                          profile_name, login_command);
	}
	Aws::Utils::Json::JsonValue token_doc(token_file);
	if (token_doc.WasParseSuccessful()) {
		Aws::Utils::Json::JsonView token_view(token_doc);
		Aws::Utils::DateTime expires_at(token_view.GetString("expiresAt"), Aws::Utils::DateFormat::ISO_8601);
		if (token_view.GetString("accessToken").empty() || !expires_at.WasParseSuccessful() ||
		    expires_at < Aws::Utils::DateTime::Now()) {
			return StringUtil::Format("\nThe profile '%s' uses AWS IAM Identity Center (SSO) and the cached SSO "
			                          "token has expired. Run `%s` and retry.",
			                          profile_name, login_command);
		}
	}
	return StringUtil::Format("\nThe profile '%s' uses AWS IAM Identity Center (SSO), but the SSO service returned "
	                          "no credentials for it. Check the profile's sso_account_id and sso_role_name, or run "
	                          "`%s` and retry.",
	                          profile_name, login_command);
}

//! Whether the container runtime (ECS, EKS Pod Identity) advertises a container credentials endpoint
static bool ContainerCredentialsEndpointSet(DatabaseInstance &db) {
	using Aws::Auth::GeneralHTTPCredentialsProvider;
	auto &os_util = OSUtil::Get(db);
	auto relative_uri = os_util.GetEnv(GeneralHTTPCredentialsProvider::AWS_CONTAINER_CREDENTIALS_RELATIVE_URI);
	auto full_uri = os_util.GetEnv(GeneralHTTPCredentialsProvider::AWS_CONTAINER_CREDENTIALS_FULL_URI);
	return !relative_uri.empty() || !full_uri.empty();
}

//! AssumeRole bounds from the STS API; a role's MaxSessionDuration may cap the maximum lower.
static constexpr int64_t MIN_STS_DURATION_SECONDS = 900;
static constexpr int64_t MAX_STS_DURATION_SECONDS = 43200;

//! The profile's duration_seconds key (the one the CLI reads for AssumeRole), 0 when absent.
//! Validated against the AssumeRole API bounds like the DURATION_SECONDS parameter, so a bad
//! profile value fails before the call with the key named instead of as an STS error.
static int ParseProfileDurationSeconds(const Aws::Config::Profile &profile) {
	auto value = profile.GetValue("duration_seconds");
	if (value.empty()) {
		return 0;
	}
	int64_t duration_seconds = 0;
	try {
		duration_seconds = std::stoll(string(value));
	} catch (std::exception &) {
		duration_seconds = 0;
	}
	if (duration_seconds < MIN_STS_DURATION_SECONDS || duration_seconds > MAX_STS_DURATION_SECONDS) {
		throw InvalidConfigurationException(
		    "Profile '%s' sets duration_seconds = %s; it must be between %lld and %lld seconds (the AssumeRole "
		    "limits; the role's MaxSessionDuration may cap it lower)",
		    string(profile.GetName()), string(value), MIN_STS_DURATION_SECONDS, MAX_STS_DURATION_SECONDS);
	}
	return NumericCast<int>(duration_seconds);
}

//! AssumeRole credentials provider that keeps the real expiration and the STS error text.
//! The SDK's STSAssumeRoleCredentialsProvider hides both: the credentials it returns carry the
//! "never expires" sentinel (the real expiry stays in a private member), and an AssumeRole
//! failure is only written to the SDK log, so neither the secret's expiration bookkeeping nor
//! the Secret Validation Failure message could see them.
class DuckDBSTSAssumeRoleCredentialsProvider : public Aws::Auth::AWSCredentialsProvider {
public:
	DuckDBSTSAssumeRoleCredentialsProvider(string role_arn_p, string session_name_p, string external_id_p,
	                                       int duration_seconds_p, std::shared_ptr<Aws::STS::STSClient> sts_client_p,
	                                       std::shared_ptr<Aws::Auth::AWSCredentialsProvider> base_provider_p = nullptr,
	                                       string base_description_p = "")
	    : role_arn(std::move(role_arn_p)), session_name(std::move(session_name_p)),
	      external_id(std::move(external_id_p)), duration_seconds(duration_seconds_p),
	      sts_client(std::move(sts_client_p)), base_provider(std::move(base_provider_p)),
	      base_description(std::move(base_description_p)) {
		if (session_name.empty()) {
			// A session name is mandatory on the wire; generate a recognizable one like the SDK does
			session_name = "duckdb-" + std::to_string(Aws::Utils::DateTime::CurrentTimeMillis());
		}
	}

	//! Chain providers must not throw: a failed AssumeRole yields empty credentials and the
	//! error text is kept for GetLastError.
	Aws::Auth::AWSCredentials GetAWSCredentials() override {
		std::lock_guard<std::mutex> guard(credentials_mutex);
		if (cached_credentials.IsExpiredOrEmpty()) {
			LoadCredentialsFromSTS();
		}
		return cached_credentials;
	}

	string GetLastError() const {
		std::lock_guard<std::mutex> guard(credentials_mutex);
		return last_error;
	}

	const string &GetSessionName() const {
		return session_name;
	}

private:
	void LoadCredentialsFromSTS() {
		// When the base credentials come from a known source (a source_profile, a credential_source),
		// check them before the call: an unsigned AssumeRole would only produce a generic STS error,
		// while naming the base profile that yielded nothing makes the failure actionable.
		if (base_provider && base_provider->GetAWSCredentials().IsEmpty()) {
			cached_credentials = Aws::Auth::AWSCredentials();
			last_error = base_description + " yielded no credentials to assume the role with";
			return;
		}
		Aws::STS::Model::AssumeRoleRequest request;
		request.WithRoleArn(role_arn).WithRoleSessionName(session_name).WithDurationSeconds(duration_seconds);
		if (!external_id.empty()) {
			request.SetExternalId(external_id);
		}
		auto outcome = sts_client->AssumeRole(request);
		if (outcome.IsSuccess()) {
			const auto &sts_credentials = outcome.GetResult().GetCredentials();
			cached_credentials =
			    Aws::Auth::AWSCredentials(sts_credentials.GetAccessKeyId(), sts_credentials.GetSecretAccessKey(),
			                              sts_credentials.GetSessionToken(), sts_credentials.GetExpiration());
			last_error.clear();
			return;
		}
		cached_credentials = Aws::Auth::AWSCredentials();
		const auto &error = outcome.GetError();
		string exception_name = error.GetExceptionName();
		string message = error.GetMessage();
		if (exception_name.empty() && message.empty()) {
			last_error = "no response from the STS endpoint";
		} else if (exception_name.empty()) {
			last_error = message;
		} else {
			last_error = exception_name + ": " + message;
		}
	}

	string role_arn;
	string session_name;
	string external_id;
	int duration_seconds;
	std::shared_ptr<Aws::STS::STSClient> sts_client;
	//! The provider the AssumeRole call's own credentials come from, when the profile names one
	//! (source_profile / credential_source); the sts_client holds the same provider for signing.
	std::shared_ptr<Aws::Auth::AWSCredentialsProvider> base_provider;
	//! Where those base credentials come from, for the error message (e.g. "source profile 'dev'")
	string base_description;
	Aws::Auth::AWSCredentials cached_credentials;
	string last_error;
	mutable std::mutex credentials_mutex;
};

//! Generate a custom credential provider chain for authentication
class DuckDBCustomAWSCredentialsProviderChain : public Aws::Auth::AWSCredentialsProviderChain {
public:
	explicit DuckDBCustomAWSCredentialsProviderChain(DatabaseInstance &db, const string &credential_chain,
	                                                 const bool require_credentials, const string &profile = "",
	                                                 const string &assume_role_arn = "", const string &external_id = "",
	                                                 const string &web_identity_token_file = "",
	                                                 const string &session_name = "", const int duration_seconds = 0,
	                                                 const string &source_profile = "",
	                                                 const bool profile_is_explicit = false) {
		EnsureAwsSdkInitialized();
		auto chain_list = StringUtil::Split(credential_chain, ';');

		for (const auto &item : chain_list) {
			// could not find the profile in the name
			if (item == "sts") {
				// STS chain in Create Secret statement.
				if (assume_role_arn.empty()) {
					throw InvalidConfigurationException(
					    "Chain value 'STS' is only supported with an ASSUME_ROLE_ARN value. "
					    "If the selected profile uses STS, add \"CHAIN 'config'\"");
				}
				// Start from the named profile (when it exists) so its role_session_name /
				// duration_seconds / source_profile keys apply, then overlay the secret's options.
				Aws::Config::Profile aws_profile = GetAwsProfile(profile, false);
				aws_profile.SetName(profile);
				aws_profile.SetRoleArn(assume_role_arn);
				if (!external_id.empty()) {
					// Only override: an EXTERNAL_ID parameter wins, but the profile's own
					// external_id key keeps applying when the secret does not set one.
					aws_profile.SetExternalId(external_id);
				}
				if (!source_profile.empty()) {
					aws_profile.SetSourceProfile(source_profile);
				} else if (profile_is_explicit && aws_profile.GetSourceProfile().empty() &&
				           ProfileHasOwnCredentials(aws_profile)) {
					// `CHAIN 'sts', PROFILE 'x'` means: assume the role with x's credentials, like
					// `aws sts assume-role --profile x`. Without this, the base credentials silently
					// came from the SDK default chain and the PROFILE did nothing (#120).
					aws_profile.SetSourceProfile(profile);
				}
				AddSTSProvider(db, aws_profile, session_name, duration_seconds);
			} else if (item == "sso") {
				AddSsoProvider(profile);
			} else if (item == "login") {
				AddLoginProvider(profile);
			} else if (item == "env") {
				AddProvider(std::make_shared<Aws::Auth::EnvironmentAWSCredentialsProvider>());
			} else if (item == "instance") {
				if constexpr (AWS_DISABLE_IMDS) {
					// EC2 metadata is unavailable in browsers and the request would block the DuckDB worker.
					throw InvalidConfigurationException(
					    "Chain value 'instance' is not available under WebAssembly: the EC2 "
					    "instance metadata service cannot be reached from a browser");
				} else {
					/* Credentials provider implementation that loads credentials from the Amazon EC2 Instance Metadata
					 * Service. */
					AddProvider(std::make_shared<Aws::Auth::InstanceProfileCredentialsProvider>());
				}
			} else if (item == "container") {
				// Container credentials (ECS task role, EKS Pod Identity), built like the SDK's default chain.
				// https://docs.aws.amazon.com/sdkref/latest/guide/feature-container-credentials.html
				// Skipped in a longer chain when no endpoint is set (#230); on its own it fails below (#175).
				if (!ContainerCredentialsEndpointSet(db) && chain_list.size() > 1) {
					continue;
				}
				using Aws::Auth::GeneralHTTPCredentialsProvider;
				auto &os_util = OSUtil::Get(db);
				auto container_provider = std::make_shared<GeneralHTTPCredentialsProvider>(
				    os_util.GetEnv(GeneralHTTPCredentialsProvider::AWS_CONTAINER_CREDENTIALS_RELATIVE_URI),
				    os_util.GetEnv(GeneralHTTPCredentialsProvider::AWS_CONTAINER_CREDENTIALS_FULL_URI),
				    os_util.GetEnv(GeneralHTTPCredentialsProvider::AWS_CONTAINER_AUTHORIZATION_TOKEN),
				    os_util.GetEnv(GeneralHTTPCredentialsProvider::AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE));
				if (!container_provider->IsValid()) {
					throw InvalidConfigurationException(
					    "Chain value 'container' requires container credentials to be available: "
					    "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI or AWS_CONTAINER_CREDENTIALS_FULL_URI must be set in "
					    "the environment (ECS and EKS Pod Identity set these automatically)");
				}
				AddProvider(std::move(container_provider));
			} else if (item == "web_identity") {
				Aws::Client::ClientConfiguration::CredentialProviderConfiguration config;
				if (!assume_role_arn.empty()) {
					config.stsCredentialsProviderConfig.roleArn = assume_role_arn;
				}
				if (!web_identity_token_file.empty()) {
					config.stsCredentialsProviderConfig.tokenFilePath = web_identity_token_file;
				}
				if (!session_name.empty()) {
					config.stsCredentialsProviderConfig.sessionName = session_name;
				}
				AddProvider(std::make_shared<Aws::Auth::STSAssumeRoleWebIdentityCredentialsProvider>(config));
			} else if (item == "process") {
				if (profile.empty()) {
					AddProvider(std::make_shared<Aws::Auth::ProcessCredentialsProvider>());
				} else {
					AddProvider(std::make_shared<Aws::Auth::ProcessCredentialsProvider>(profile.c_str()));
				}
			} else if (item == "config") {
				if (profile.empty()) {
					AddProvider(std::make_shared<Aws::Auth::ProfileConfigFileAWSCredentialsProvider>());
				} else {
					AddConfigProvider(db, require_credentials, profile, assume_role_arn, external_id, session_name,
					                  duration_seconds, source_profile);
				}
			} else {
				throw InvalidInputException("Unknown provider found while parsing AWS credential chain string: '%s'",
				                            item);
			}
		}
	}

	void AddConfigProvider(DatabaseInstance &db, const bool require_credentials, const string &profile_name,
	                       const string &assume_role_arn, const string &external_id, const string &session_name = "",
	                       const int duration_seconds = 0, const string &source_profile = "") {
		auto profile = GetAwsProfile(profile_name, require_credentials);
		if (!profile.GetRoleArn().empty() && !assume_role_arn.empty()) {
			throw InvalidInputException(
			    "Ambiguous role arn. Role_arn '%s' defined in profile '%s'. Role_arn '%s' defined in secret statement",
			    profile.GetRoleArn(), profile_name, assume_role_arn);
		}
		if (!profile.GetExternalId().empty() && !external_id.empty()) {
			throw InvalidInputException(
			    "Ambiguous external id. external_id '%s' defined in profile '%s'. external_id '%s' "
			    "defined in secret statement",
			    profile.GetExternalId(), profile_name, external_id);
		}
		if (!profile.GetSourceProfile().empty() && !source_profile.empty() &&
		    profile.GetSourceProfile() != source_profile) {
			throw InvalidInputException("Ambiguous source profile. source_profile '%s' defined in profile '%s'. "
			                            "source_profile '%s' defined in secret statement",
			                            profile.GetSourceProfile(), profile_name, source_profile);
		}
		if (profile.GetRoleArn().empty() && !assume_role_arn.empty()) {
			profile.SetRoleArn(assume_role_arn);
		}
		if (profile.GetExternalId().empty() && !external_id.empty()) {
			profile.SetExternalId(external_id);
		}
		if (profile.GetSourceProfile().empty() && !source_profile.empty()) {
			profile.SetSourceProfile(source_profile);
		}
		if (!profile.GetRoleArn().empty()) {
			DUCKDB_LOG_DEBUG(db, "aws.CredentialChain: profile '%s' resolves via sts (role_arn set)", profile_name);
			AddSTSProvider(db, profile, session_name, duration_seconds);
		} else {
			AddProfileDispatchProvider(db, profile, profile_name);
		}
	}

	//! The `config` chain item for a profile without a role: pick the provider the profile's own
	//! contents call for, the way the AWS CLI resolves a profile. The SDK's
	//! ProfileConfigFileAWSCredentialsProvider reads static keys only, so an SSO or
	//! credential_process profile resolved through it silently yields no credentials.
	void AddProfileDispatchProvider(DatabaseInstance &db, const Aws::Config::Profile &profile,
	                                const string &profile_name) {
		AddProvider(BuildNonRoleProfileProvider(db, profile, profile_name));
	}

	//! The provider for a profile's own (non-role) credential source
	std::shared_ptr<Aws::Auth::AWSCredentialsProvider>
	BuildNonRoleProfileProvider(DatabaseInstance &db, const Aws::Config::Profile &profile, const string &profile_name) {
		// SSO resolves before static keys, matching the AWS CLI's resolution order.
		if (ProfileUsesSso(profile)) {
			DUCKDB_LOG_DEBUG(db, "aws.CredentialChain: profile '%s' resolves via sso (%s set)", profile_name,
			                 profile.IsSsoSessionSet() ? "sso_session" : "sso_start_url");
			return BuildSsoProvider(profile_name);
		}
		// Static keys in the shared credentials file outrank credential_process; keys that live only
		// in the config file rank below it. Same order as the AWS CLI.
		Aws::Config::Profile credentials_file_profile;
		bool credentials_file_keys =
		    TryLoadProfileFromFile(Aws::Auth::ProfileConfigFileAWSCredentialsProvider::GetCredentialsProfileFilename(),
		                           false, profile_name, credentials_file_profile) &&
		    !credentials_file_profile.GetCredentials().IsEmpty();
		if (credentials_file_keys) {
			DUCKDB_LOG_DEBUG(db, "aws.CredentialChain: profile '%s' resolves via static keys (credentials file)",
			                 profile_name);
			return std::make_shared<Aws::Auth::ProfileConfigFileAWSCredentialsProvider>(profile_name.c_str());
		}
		if (!profile.GetCredentialProcess().empty()) {
			DUCKDB_LOG_DEBUG(db, "aws.CredentialChain: profile '%s' resolves via credential_process", profile_name);
			return std::make_shared<Aws::Auth::ProcessCredentialsProvider>(profile_name.c_str());
		}
		if (!profile.GetCredentials().IsEmpty()) {
			// Keys defined only in the config file: the SDK's profile provider reads the credentials
			// file alone and would miss them.
			DUCKDB_LOG_DEBUG(db, "aws.CredentialChain: profile '%s' resolves via static keys (config file)",
			                 profile_name);
			return std::make_shared<Aws::Auth::SimpleAWSCredentialsProvider>(profile.GetCredentials());
		}
		if (ProfileUsesLogin(profile)) {
			DUCKDB_LOG_DEBUG(db, "aws.CredentialChain: profile '%s' resolves via login (login_session set)",
			                 profile_name);
			return BuildLoginProvider(profile_name);
		}
		DUCKDB_LOG_DEBUG(db, "aws.CredentialChain: profile '%s' defines no credential source", profile_name);
		return std::make_shared<Aws::Auth::ProfileConfigFileAWSCredentialsProvider>(profile_name.c_str());
	}

	void AddSsoProvider(const string &profile_name) {
		AddProvider(BuildSsoProvider(profile_name));
	}

	void AddLoginProvider(const string &profile_name) {
		AddProvider(BuildLoginProvider(profile_name));
	}

	//! The provider for a profile written by `aws login` (its login_session key names the session;
	//! the SDK's CRT-backed LoginCredentialsProvider exchanges the cached login token)
	std::shared_ptr<Aws::Auth::AWSCredentialsProvider> BuildLoginProvider(const string &profile_name) {
		if (AWS_DISABLE_IMDS) {
			// The CRT transport behind this provider opens raw sockets, which cannot work in a browser
			throw InvalidConfigurationException("Chain value 'login' is not available under WebAssembly");
		}
		auto effective_profile = profile_name.empty() ? string(Aws::Auth::GetConfigProfileName()) : profile_name;
		auto profile = GetAwsProfile(effective_profile, false);
		auto login_session = profile.GetValue("login_session");
		if (login_session.empty()) {
			throw InvalidConfigurationException(
			    "Chain value 'login' requires a login_session in profile '%s'; run `aws login%s` to create one",
			    effective_profile, effective_profile == "default" ? string() : " --profile " + effective_profile);
		}
		// Start from the detected client configuration so the region and the
		// AWS_LOGIN_CACHE_DIRECTORY override apply, then pin the session from the named profile
		// (the configuration's own lookup only reads the ambient profile).
		auto config = BuildClientConfigWithCa().ResolveCredentialProviderConfig();
		config.profile = effective_profile;
		config.loginCredentialProviderConfig.loginSession = login_session;
		if (!profile.GetRegion().empty()) {
			config.region = profile.GetRegion();
		}
		login_profile_hint = effective_profile;
		return std::make_shared<Aws::Auth::LoginCredentialsProvider>(config);
	}

	std::shared_ptr<Aws::Auth::AWSCredentialsProvider> BuildSsoProvider(const string &profile_name) {
		// The SSO portal HTTPS call needs the detected CA path and app id too
		auto sso_config = Aws::MakeShared<Aws::Client::ClientConfiguration>("DuckDBAwsSSO", BuildClientConfigWithCa());
		if (profile_name.empty()) {
			sso_profile_hint = Aws::Auth::GetConfigProfileName().c_str();
			return std::make_shared<Aws::Auth::SSOCredentialsProvider>(Aws::String(), sso_config);
		}
		sso_profile_hint = profile_name;
		return std::make_shared<Aws::Auth::SSOCredentialsProvider>(profile_name.c_str(), sso_config);
	}

	//! Actionable context appended to the Secret Validation Failure message when this chain
	//! resolved no credentials, e.g. the `aws sso login` command that refreshes an SSO token
	//! or the error STS answered the AssumeRole call with.
	string GetFailureHelp() const {
		string help;
		for (const auto &sts_provider : sts_provider_hints) {
			auto sts_error = sts_provider->GetLastError();
			if (!sts_error.empty()) {
				help += "\nSTS AssumeRole failed: " + sts_error;
			}
		}
		if (!sso_profile_hint.empty()) {
			help += DescribeSsoLoginHelp(sso_profile_hint);
		}
		if (!login_profile_hint.empty()) {
			help += StringUtil::Format("\nThe profile '%s' uses an `aws login` session and it produced no "
			                           "credentials; the session may have expired. Run `aws login%s` and retry.",
			                           login_profile_hint,
			                           login_profile_hint == "default" ? string() : " --profile " + login_profile_hint);
		}
		return help;
	}

	void AddSTSProvider(DatabaseInstance &db, const Aws::Config::Profile &profile,
	                    const string &session_name_param = "", const int duration_seconds_param = 0) {
		vector<string> resolution_path;
		if (!profile.GetName().empty()) {
			// Seed with the role profile itself, so `source_profile = <itself>` (the CLI-accepted
			// form where one profile carries both the role and the keys) resolves to its own
			// credentials instead of recursing.
			resolution_path.push_back(profile.GetName());
		}
		auto provider = BuildSTSProvider(db, profile, session_name_param, duration_seconds_param, resolution_path);
		sts_provider_hints.push_back(provider);
		AddProvider(std::move(provider));
	}

	//! The AssumeRole provider for a role-carrying profile. `resolution_path` lists the role
	//! profiles already being resolved on this chain, so source_profile cycles are detected.
	std::shared_ptr<DuckDBSTSAssumeRoleCredentialsProvider>
	BuildSTSProvider(DatabaseInstance &db, const Aws::Config::Profile &profile, const string &session_name_param,
	                 const int duration_seconds_param, vector<string> &resolution_path) {
		string assume_role_arn = profile.GetRoleArn();
		string external_id = profile.GetExternalId();
		// The SESSION_NAME secret parameter wins; otherwise the profile's role_session_name,
		// the key the CLI reads; the provider generates a name when both are absent.
		string session_name = session_name_param;
		if (session_name.empty()) {
			session_name = profile.GetValue("role_session_name");
		}
		// DURATION_SECONDS wins over the profile's duration_seconds; the STS default is 900s.
		int duration_seconds = duration_seconds_param;
		if (duration_seconds == 0) {
			duration_seconds = ParseProfileDurationSeconds(profile);
		}
		if (duration_seconds == 0) {
			duration_seconds = Aws::Auth::DEFAULT_CREDS_LOAD_FREQ_SECONDS;
		}

		// The credentials the AssumeRole call itself is signed with: from the profile's
		// source_profile (resolved recursively, so sso -> role -> role chains work) or its
		// credential_source. Without either, the SDK default chain signs, as before.
		std::shared_ptr<Aws::Auth::AWSCredentialsProvider> base_provider;
		string base_description;
		string credential_source = profile.GetValue("credential_source");
		string source_profile_name = profile.GetSourceProfile();
		if (!credential_source.empty() && !source_profile_name.empty()) {
			throw InvalidConfigurationException(
			    "Profile '%s' sets both source_profile and credential_source; they are mutually exclusive",
			    profile.GetName());
		}
		if (!credential_source.empty()) {
			base_provider = BuildCredentialSourceProvider(db, profile.GetName(), credential_source);
			base_description = "credential_source '" + credential_source + "'";
			if (StringUtil::Lower(credential_source) == "environment") {
				base_description += " (AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY)";
			}
		} else if (!source_profile_name.empty()) {
			base_description = "source profile '" + source_profile_name + "'";
			base_provider =
			    BuildSourceProfileProvider(db, profile, source_profile_name, resolution_path, base_description);
		}

		Aws::Client::ClientConfiguration clientConfig = BuildClientConfigWithCa();
		if (!profile.GetName().empty()) {
			// Resolve the client's region the way the SDK resolves it for a named profile
			clientConfig.profileName = profile.GetName();
		}
		// The generated STSClient never consults configured endpoints itself (its smithy base
		// resolves built-ins with an empty service name), so AWS_ENDPOINT_URL_STS and a profile's
		// `services` endpoint_url would be silently ignored; resolve them here.
		auto endpoint = Aws::Config::EndpointResolver::EndpointSource("sts", profile.GetName());
		if (!endpoint.empty()) {
			clientConfig.endpointOverride = endpoint;
		}
		auto sts_client = base_provider ? std::make_shared<Aws::STS::STSClient>(base_provider, clientConfig)
		                                : std::make_shared<Aws::STS::STSClient>(clientConfig);
		return std::make_shared<DuckDBSTSAssumeRoleCredentialsProvider>(assume_role_arn, session_name, external_id,
		                                                                duration_seconds, std::move(sts_client),
		                                                                std::move(base_provider), base_description);
	}

	//! The provider for a role profile's source_profile, recursing through role-carrying sources.
	//! `base_description` names the source in the empty-credentials error; when the source profile
	//! visibly defines no credential source at all, the keys looked for are named there too.
	std::shared_ptr<Aws::Auth::AWSCredentialsProvider> BuildSourceProfileProvider(DatabaseInstance &db,
	                                                                              const Aws::Config::Profile &profile,
	                                                                              const string &source_profile_name,
	                                                                              vector<string> &resolution_path,
	                                                                              string &base_description) {
		auto source_profile = GetAwsProfile(source_profile_name, true);
		bool already_resolving =
		    std::find(resolution_path.begin(), resolution_path.end(), source_profile_name) != resolution_path.end();
		if (already_resolving || source_profile.GetRoleArn().empty()) {
			// A source naming a profile on the current resolution path is only meaningful for that
			// profile's own credentials (the CLI accepts the common self-referential form, where one
			// profile carries both the role and the keys); a cycle without any is unresolvable.
			if (already_resolving && !ProfileHasOwnCredentials(source_profile)) {
				resolution_path.push_back(source_profile_name);
				throw InvalidConfigurationException(
				    "source_profile chain contains a cycle: %s; none of the profiles on it defines "
				    "credentials of its own",
				    StringUtil::Join(resolution_path, " -> "));
			}
			if (!ProfileHasOwnCredentials(source_profile)) {
				base_description += " (which sets none of aws_access_key_id, sso_session/sso_start_url, "
				                    "credential_process or login_session)";
			}
			return BuildNonRoleProfileProvider(db, source_profile, source_profile_name);
		}
		// The source is itself a role profile: assume it first (sso -> role -> role chains)
		resolution_path.push_back(source_profile_name);
		DUCKDB_LOG_DEBUG(db, "aws.CredentialChain: profile '%s' assumes its role with source profile '%s'",
		                 profile.GetName(), source_profile_name);
		return BuildSTSProvider(db, source_profile, "", 0, resolution_path);
	}

	//! The provider a role profile's credential_source names: Environment, Ec2InstanceMetadata or
	//! EcsContainer, as the CLI defines them. Anything else, or a source that cannot work here,
	//! is refused loudly rather than silently falling back to the default chain.
	std::shared_ptr<Aws::Auth::AWSCredentialsProvider>
	BuildCredentialSourceProvider(DatabaseInstance &db, const string &profile_name, const string &credential_source) {
		auto source = StringUtil::Lower(credential_source);
		if (source == "environment") {
			return std::make_shared<Aws::Auth::EnvironmentAWSCredentialsProvider>();
		}
		if (source == "ec2instancemetadata") {
			if (AWS_DISABLE_IMDS) {
				throw InvalidConfigurationException(
				    "Profile '%s' sets credential_source = Ec2InstanceMetadata, which is not available under "
				    "WebAssembly: the EC2 instance metadata service cannot be reached from a browser",
				    profile_name);
			}
			return std::make_shared<Aws::Auth::InstanceProfileCredentialsProvider>();
		}
		if (source == "ecscontainer") {
			using Aws::Auth::GeneralHTTPCredentialsProvider;
			auto &os_util = OSUtil::Get(db);
			auto container_provider = std::make_shared<GeneralHTTPCredentialsProvider>(
			    os_util.GetEnv(GeneralHTTPCredentialsProvider::AWS_CONTAINER_CREDENTIALS_RELATIVE_URI),
			    os_util.GetEnv(GeneralHTTPCredentialsProvider::AWS_CONTAINER_CREDENTIALS_FULL_URI),
			    os_util.GetEnv(GeneralHTTPCredentialsProvider::AWS_CONTAINER_AUTHORIZATION_TOKEN),
			    os_util.GetEnv(GeneralHTTPCredentialsProvider::AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE));
			if (!container_provider->IsValid()) {
				throw InvalidConfigurationException(
				    "Profile '%s' sets credential_source = EcsContainer, but no container credentials are "
				    "available: AWS_CONTAINER_CREDENTIALS_RELATIVE_URI or AWS_CONTAINER_CREDENTIALS_FULL_URI "
				    "must be set in the environment (ECS and EKS Pod Identity set these automatically)",
				    profile_name);
			}
			return container_provider;
		}
		throw InvalidConfigurationException("Profile '%s' sets an unknown credential_source '%s': expected "
		                                    "Environment, Ec2InstanceMetadata or EcsContainer",
		                                    profile_name, credential_source);
	}

private:
	//! Set when the chain included an SSO provider: the profile it reads, so a failed resolution
	//! can name the `aws sso login --profile <name>` command that fixes it.
	string sso_profile_hint;
	//! Likewise for a profile written by `aws login`
	string login_profile_hint;
	//! Set when the chain included AssumeRole providers: a failed resolution can then surface
	//! the error STS answered with. One chain can carry several (e.g. CHAIN 'config;sts'), so
	//! every provider's error is kept.
	vector<std::shared_ptr<DuckDBSTSAssumeRoleCredentialsProvider>> sts_provider_hints;
};

static std::shared_ptr<Aws::Auth::AWSCredentialsProvider> BuildDefaultAwsCredentialsProvider(DatabaseInstance &db) {
	EnsureAwsSdkInitialized();
	if constexpr (AWS_DISABLE_IMDS) {
		return Aws::MakeShared<DuckDBCustomAWSCredentialsProviderChain>("DuckDBAwsDefault", db, "env;config", false);
	} else {
		// The configuration-carrying constructor is the one that includes the `aws login`
		// provider in the chain (the no-arg form omits it); the configuration also hands the
		// detected CA path and the ambient profile to every provider in it.
		auto config = BuildClientConfigWithCa();
		return Aws::MakeShared<Aws::Auth::DefaultAWSCredentialsProviderChain>("DuckDBAwsDefault",
		                                                                      config.ResolveCredentialProviderConfig());
	}
}

string TryGetStringParam(CreateSecretInput &input, const string &param_name) {
	auto param_lookup = input.options.find(param_name);
	if (param_lookup != input.options.end()) {
		return param_lookup->second.ToString();
	} else {
		return "";
	}
}

static string ConstructErrorMessage(string chain, string profile, string assume_role, string external_id,
                                    string web_identity_token_file, string session_name, string source_profile,
                                    int64_t duration_seconds) {
	string verb = "create";
	// these chains "generate" new aws keys. See their documentation in the header file
	// https://github.com/aws/aws-sdk-cpp/blob/main/src/aws-cpp-sdk-core/include/aws/core/auth/AWSCredentialsProvider.h
	// if a roll is assumed, secrets are also "generated"
	if (chain == "sts" || chain == "sso" || chain == "instance" || chain == "container" || chain == "process" ||
	    chain == "web_identity" || chain == "login" || !assume_role.empty()) {
		verb = "generate";
	}
	string prefix = StringUtil::Format("Secret Validation Failure: during `%s` using the following:\n", verb);
	prefix = profile.empty() ? prefix : prefix + StringUtil::Format("Profile: '%s'\n", profile);
	prefix = chain.empty() ? prefix : prefix + StringUtil::Format("Credential Chain: '%s'\n", chain);
	prefix = assume_role.empty() ? prefix : prefix + StringUtil::Format("Role-arn: '%s'\n", assume_role);
	prefix = external_id.empty() ? prefix : prefix + StringUtil::Format("External-id: '%s'\n", external_id);
	prefix = web_identity_token_file.empty()
	             ? prefix
	             : prefix + StringUtil::Format("Web Identity Token File: '%s'\n", web_identity_token_file);
	prefix = session_name.empty() ? prefix : prefix + StringUtil::Format("Session Name: '%s'\n", session_name);
	prefix = source_profile.empty() ? prefix : prefix + StringUtil::Format("Source Profile: '%s'\n", source_profile);
	prefix =
	    duration_seconds == 0 ? prefix : prefix + StringUtil::Format("Duration Seconds: '%lld'\n", duration_seconds);
	return prefix;
}

static unique_ptr<BaseSecret>
CreateRDSSecretWithProvider(std::shared_ptr<DuckDBCustomAWSCredentialsProviderChain> &provider,
                            CreateSecretInput &input, const string &region) {
	string user = TryGetStringParam(input, "rds_user");
	string host = TryGetStringParam(input, "rds_host");
	string port = TryGetStringParam(input, "rds_port");
	if (user.empty() || host.empty() || port.empty() || region.empty()) {
		throw InvalidInputException(
		    "Invalid RDS secret parameters, 'RDS_USER', 'RDS_HOST', 'RDS_PORT' and 'REGION' options must be specified");
	}

	vector<string> scope;
	auto result = ConstructBaseS3Secret(scope, input.type, input.provider, input.name);

	string template_secret_name = TryGetStringParam(input, "rds_template_secret_name");

	// When user creates a SECRET of type "rds", resulting secret is a "template"
	// that is used by duckdb-postgres to generate actual token. To effectively call
	// 'CreateAWSSecretFromCredentialChain' duckdb-postgres recreated the secret with
	// 'rds_template_secret_name' specified and reads its 'secret_token' field.
	// To allow it to do so, we put all the input fields into the resulting "template"
	// secret.
	// TODO: RDS token refresh mechanics should be improved
	bool generate_secret_token = !template_secret_name.empty();

	if (!generate_secret_token) {
		for (auto &en : input.options) {
			result->secret_map[Identifier(en.first)] = en.second;
		}
		return result;
	}

	// "rds_template_secret_name" was specified when creting the secret,
	// so we are generating and returning actual token in "session_token" field
	int32_t port_num = Rds::ParsePort(port);
	string token = Rds::GenerateAuthToken(provider, host, port_num, region, user);

	// We do not throwing here if the resulting token was generated incorrectly,
	// instead the consumer must do appropriate checks and report the error without
	// including the whole input `CREATE SECRET` query into the error message.
	result->secret_map["session_token"] = Value(token);
	return result;
}

//! This is the actual callback function
unique_ptr<BaseSecret> CreateAWSSecretFromCredentialChain(ClientContext &context, CreateSecretInput &input) {
	// the credential providers read files and make requests through the AWS SDK, outside of the file systems of DuckDB
	if (!Settings::Get<EnableExternalAccessSetting>(context)) {
		throw PermissionException(
		    "The credential_chain provider cannot be used when external access is disabled (enable_external_access)");
	}
	AwsInstanceBinding aws_binding(DatabaseInstance::GetDatabase(context));
	Aws::Auth::AWSCredentials credentials;

	string profile = TryGetStringParam(input, "profile");
	if (profile.empty()) {
		// The SDK providers taking an explicit profile name store it verbatim, so an empty
		// string would select the literal profile "". Resolve the name here the way the SDK's
		// no-arg constructors do: AWS_PROFILE, then AWS_DEFAULT_PROFILE, then "default" (#177).
		profile = Aws::Auth::GetConfigProfileName().c_str();
	}
	DUCKDB_LOG_DEBUG(context, "aws.CredentialChain: using profile '%s'", profile);
	string assume_role = TryGetStringParam(input, "assume_role_arn");
	string external_id = TryGetStringParam(input, "external_id");
	string chain = TryGetStringParam(input, "chain");
	string web_identity_token_file = TryGetStringParam(input, "web_identity_token_file");
	string session_name = TryGetStringParam(input, "session_name");
	string source_profile = TryGetStringParam(input, "source_profile");
	string validation = StringUtil::Lower(TryGetStringParam(input, "validation"));
	bool profile_is_explicit = input.options.find("profile") != input.options.end();

	int duration_seconds = 0;
	auto duration_entry = input.options.find("duration_seconds");
	if (duration_entry != input.options.end()) {
		auto duration_value = duration_entry->second.GetValue<int64_t>();
		if (duration_value < MIN_STS_DURATION_SECONDS || duration_value > MAX_STS_DURATION_SECONDS) {
			throw InvalidInputException("DURATION_SECONDS must be between %lld and %lld seconds (the AssumeRole "
			                            "limits; the role's MaxSessionDuration may cap it lower), got %lld",
			                            MIN_STS_DURATION_SECONDS, MAX_STS_DURATION_SECONDS, duration_value);
		}
		duration_seconds = NumericCast<int>(duration_value);
	}

	if (!assume_role.empty() && chain.empty()) {
		throw InvalidConfigurationException("Must pass CHAIN value when passing ASSUME_ROLE_ARN");
	}

	bool require_credentials = true; // aka default != "none"
	if (!validation.empty()) {
		if (CreateAwsSecretValidation.options.find(validation) == CreateAwsSecretValidation.options.end()) {
			throw InvalidInputException("Unknown AWS validation mode: `%s`", validation);
		}
		if (validation == "none") {
			require_credentials = false;
		}
	}

	// Log the container-credentials configuration when the chain includes 'container': the
	// AWS_CONTAINER_* values decide whether the provider is usable, and failures otherwise leave
	// no trace of what the environment contained. The auth token value itself is never logged.
	for (const auto &item : StringUtil::Split(chain, ';')) {
		if (item == "container") {
			using Aws::Auth::GeneralHTTPCredentialsProvider;
			auto &os_util = OSUtil::Get(*context.db);
			DUCKDB_LOG_DEBUG(context,
			                 "aws.CredentialChain: container credentials config: relative_uri='%s', full_uri='%s', "
			                 "auth_token_file='%s', auth_token %s",
			                 os_util.GetEnv(GeneralHTTPCredentialsProvider::AWS_CONTAINER_CREDENTIALS_RELATIVE_URI),
			                 os_util.GetEnv(GeneralHTTPCredentialsProvider::AWS_CONTAINER_CREDENTIALS_FULL_URI),
			                 os_util.GetEnv(GeneralHTTPCredentialsProvider::AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE),
			                 os_util.GetEnv(GeneralHTTPCredentialsProvider::AWS_CONTAINER_AUTHORIZATION_TOKEN).empty()
			                     ? "unset"
			                     : "set");
			if (!ContainerCredentialsEndpointSet(*context.db) && StringUtil::Split(chain, ';').size() > 1) {
				DUCKDB_LOG_DEBUG(context,
				                 "aws.CredentialChain: no container credentials endpoint set, skipping 'container' in "
				                 "chain '%s'",
				                 chain);
			}
			break;
		}
	}

	// Region MUST be set according to the SDK https://docs.aws.amazon.com/sdkref/latest/guide/feature-region.html
	string region = ResolveAwsRegion(context, TryGetStringParam(input, "region"), profile);
	if (!region.empty() && !IsHostnameLabel(region)) {
		throw InvalidInputException("'%s' is not a valid region: a region becomes part of request hostnames, so it "
		                            "may only contain letters, digits and hyphens",
		                            region);
	}

	if (input.type == "rds") {
		if (chain.empty()) {
			throw InvalidConfigurationException("Invalid RDS secret parameters, 'CHAIN' option must be specified");
		}
		auto provider = Aws::MakeShared<DuckDBCustomAWSCredentialsProviderChain>(
		    "rds", *context.db, chain, require_credentials, profile, assume_role, external_id, web_identity_token_file,
		    session_name);
		return CreateRDSSecretWithProvider(provider, input, region);
	}

	if (region.empty()) {
		DUCKDB_LOG_WARNING(
		    context,
		    "Set region explicitly using REGION 'us-east-1' in your CREATE SECRET statement, adding a region to your "
		    "profile in ~/.aws/config or configure the AWS_REGION or AWS_DEFAULT_REGION environment variables.")
	}

	std::shared_ptr<DuckDBCustomAWSCredentialsProviderChain> chain_provider;
	if (!chain.empty()) {
		chain_provider = Aws::MakeShared<DuckDBCustomAWSCredentialsProviderChain>(
		    "DuckDBCustomChain", *context.db, chain, require_credentials, profile, assume_role, external_id,
		    web_identity_token_file, session_name, duration_seconds, source_profile, profile_is_explicit);
		credentials = chain_provider->GetAWSCredentials();
	} else {
		if (input.options.find("profile") != input.options.end()) {
			EnsureAwsSdkInitialized();
			Aws::Auth::ProfileConfigFileAWSCredentialsProvider provider(profile.c_str());
			credentials = provider.GetAWSCredentials();
		} else {
			credentials = BuildDefaultAwsCredentialsProvider(*context.db)->GetAWSCredentials();
		}
	}

	if (credentials.IsEmpty() && chain.empty()) {
		// The profile may need a provider the plain profile/default lookup above does not run
		// (SSO, credential_process, an assumed role): resolve it through the "config" chain item,
		// which dispatches on the profile's contents.
		chain = "config";
		chain_provider = Aws::MakeShared<DuckDBCustomAWSCredentialsProviderChain>(
		    "DuckDBCustomChain", *context.db, chain, require_credentials, profile, assume_role, external_id, "",
		    session_name, duration_seconds, source_profile, profile_is_explicit);
		credentials = chain_provider->GetAWSCredentials();
	}

	if (credentials.IsEmpty() && require_credentials) {
		string message = ConstructErrorMessage(chain, profile, assume_role, external_id, web_identity_token_file,
		                                       session_name, source_profile, duration_seconds);
		if (chain_provider) {
			message += chain_provider->GetFailureHelp();
		}
		throw InvalidConfigurationException(message);
	}

	auto scope = input.scope;
	if (scope.empty()) {
		if (input.type == "s3") {
			scope.push_back("s3://");
			scope.push_back("s3n://");
			scope.push_back("s3a://");
		} else if (input.type == "r2") {
			scope.push_back("r2://");
		} else if (input.type == "gcs") {
			scope.push_back("gcs://");
			scope.push_back("gs://");
		} else if (input.type == "aws") {
			scope.push_back("");
		} else {
			throw InternalException("Unknown secret type found in aws extension: '%s'", input.type);
		}
	}

	auto result = ConstructBaseS3Secret(scope, input.type, input.provider, input.name);

	if (!region.empty()) {
		result->secret_map["region"] = region;
	}

	// REFRESH defaults to auto: a credential_chain secret can always re-run its chain, and most
	// chains (instance/container/process/sts/...) hand out temporary credentials that expire
	// within hours. An explicit REFRESH 'none' (or 'false') opts out.
	string refresh_param = TryGetStringParam(input, "refresh");
	string refresh = StringUtil::Lower(refresh_param);
	bool refresh_enabled;
	if (refresh.empty() || refresh == "auto" || refresh == "true" || refresh == "on" || refresh == "1") {
		refresh_enabled = true;
	} else if (refresh == "none" || refresh == "false" || refresh == "off" || refresh == "0") {
		refresh_enabled = false;
	} else {
		throw InvalidInputException("Unknown REFRESH value '%s' for a credential_chain secret: expected 'auto' "
		                            "('true'/'on'/'1') or 'none' ('false'/'off'/'0')",
		                            refresh_param);
	}

	if (refresh_enabled) {
		child_list_t<Value> struct_fields;
		for (const auto &named_param : input.options) {
			auto lower_name = StringUtil::Lower(named_param.first);
			struct_fields.emplace_back(lower_name, named_param.second);
		}
		result->secret_map["refresh_info"] = Value::STRUCT(struct_fields);
	}

	if (!credentials.IsExpiredOrEmpty()) {
		result->secret_map["key_id"] = Value(credentials.GetAWSAccessKeyId());
		result->secret_map["secret"] = Value(credentials.GetAWSSecretKey());
		result->secret_map["session_token"] = Value(credentials.GetSessionToken());

		// Store credential expiration as epoch milliseconds so consumers (e.g., duckdb-iceberg)
		// can refresh proactively at ~80% TTL instead of guessing with a fixed timer.
		int64_t now_epoch_ms = Timestamp::GetEpochMs(Timestamp::GetCurrentTimestamp());
		int64_t fallback_duration_seconds =
		    duration_seconds > 0 ? duration_seconds : Aws::Auth::DEFAULT_CREDS_LOAD_FREQ_SECONDS;
		int64_t fallback_epoch_ms = now_epoch_ms + (fallback_duration_seconds * 1000LL);
		// AWSCredentials defaults m_expiration to time_point::max ("never expires"), so a provider
		// that never sets an expiry reports a sentinel in year 294247, not a real one. The instance
		// chain always lands there: the SDK's IMDS loader drops the Expiration field even though
		// instance role credentials expire (~6h). DateTime() (the epoch) is equally not a real expiry,
		// and the CRT bridge converts "no expiry" (UINT64_MAX seconds) into yet another far-future
		// value. Rather than enumerate the sentinels, a real expiry is one in the sane future: past
		// now (an already-expired one is no basis for proactive refresh) and within ten years (no
		// credential source issues longer-lived temporary credentials).
		auto expiration = credentials.GetExpiration();
		auto expiration_ms = expiration.Millis();
		const int64_t ten_years_ms = 10LL * 365 * 24 * 60 * 60 * 1000;
		bool real_expiration = expiration_ms > now_epoch_ms && expiration_ms - now_epoch_ms < ten_years_ms;
		// AssumeRole credentials carry the expiration STS answered with (the AssumeRole provider
		// here preserves it), so the sts/config role paths take the real_expiration branch; the
		// fallback covers providers that never report one, using the requested duration when the
		// secret has one.
		if (real_expiration) {
			result->secret_map["expiration_epoch_ms"] = Value::BIGINT(expiration_ms);
		} else {
			result->secret_map["expiration_epoch_ms"] = Value::BIGINT(fallback_epoch_ms);
		}
	}

	// S3 requests are made by httpfs, not an SDK S3 client, so resolve configured
	// endpoints explicitly. Keep the complete URL for httpfs (scheme, port and base
	// path), and apply SQL options afterwards so explicit ENDPOINT values win.
	if (input.type == "s3") {
		auto endpoint = Aws::Config::EndpointResolver::EndpointSource("s3", profile.c_str());
		if (!endpoint.empty()) {
			result->secret_map["endpoint"] = Value(endpoint);
		}
	}

	ParseCoreS3Config(input, *result);
	ParseServerSideEncryptionConfig(input, *result);

	// Set endpoint defaults TODO: move to consumer side of secret
	auto endpoint_lu = result->secret_map.find("endpoint");
	if (endpoint_lu == result->secret_map.end() || endpoint_lu->second.ToString().empty()) {
		if (input.type == "s3") {
			result->secret_map["endpoint"] = "s3.amazonaws.com";
		} else if (input.type == "r2") {
			if (input.options.find("account_id") != input.options.end()) {
				auto account_id = input.options["account_id"].ToString();
				if (!IsHostnameLabel(account_id)) {
					throw InvalidInputException("ACCOUNT_ID '%s' is not a valid hostname label: it becomes part of "
					                            "the r2 endpoint hostname, so it may only contain letters, digits "
					                            "and hyphens",
					                            account_id);
				}
				result->secret_map["endpoint"] = account_id + ".r2.cloudflarestorage.com";
			}
		} else if (input.type == "gcs") {
			result->secret_map["endpoint"] = "storage.googleapis.com";
		} else if (input.type == "aws") {
			// this is a nop?
		} else {
			throw InternalException("Unknown secret type found in httpfs extension: '%s'", input.type);
		}
	}

	// Set endpoint defaults TODO: move to consumer side of secret
	auto url_style_lu = result->secret_map.find("url_style");
	if (url_style_lu == result->secret_map.end() || url_style_lu->second.ToString().empty()) {
		if (input.type == "gcs" || input.type == "r2") {
			result->secret_map["url_style"] = "path";
		}
	}

	return std::move(result);
}

//! The default scope of a secret of this type
static vector<string> DefaultScope(const Identifier &type) {
	if (type == "s3") {
		return {"s3://", "s3n://", "s3a://"};
	}
	if (type == "r2") {
		return {"r2://"};
	}
	if (type == "gcs") {
		return {"gcs://", "gs://"};
	}
	return {""};
}

unique_ptr<BaseSecret> CreateAWSSecretWithoutCredentials(const CreateSecretInput &input) {
	auto scope = input.scope.empty() ? DefaultScope(input.type) : input.scope;
	return ConstructBaseS3Secret(scope, input.type, input.provider, input.name);
}

static unique_ptr<BaseSecret> CreateAWSSecretFromNone(ClientContext &, CreateSecretInput &input) {
	return CreateAWSSecretWithoutCredentials(input);
}

std::shared_ptr<Aws::Auth::AWSCredentialsProvider>
BuildAwsCredentialsProvider(DatabaseInstance &db, const std::string &chain, bool require_credentials,
                            const std::string &profile, const std::string &assume_role_arn,
                            const std::string &external_id, const std::string &web_identity_token_file,
                            const std::string &session_name) {
	if (chain.empty()) {
		if (!profile.empty()) {
			EnsureAwsSdkInitialized();
			return Aws::MakeShared<Aws::Auth::ProfileConfigFileAWSCredentialsProvider>("DuckDBAwsProfile",
			                                                                           profile.c_str());
		}
		return BuildDefaultAwsCredentialsProvider(db);
	}
	return Aws::MakeShared<DuckDBCustomAWSCredentialsProviderChain>("DuckDBCustomChain", db, chain, require_credentials,
	                                                                profile, assume_role_arn, external_id,
	                                                                web_identity_token_file, session_name);
}

void CreateAwsSecretFunctions::InitializeCurlCertificates(DatabaseInstance &db) {
	// The CA path is process state, read whenever a client is configured. LOAD can run for several databases at the
	// same time (duckdb/duckdb#28518), so it is detected exactly once and never written again.
	static std::once_flag detected;
	std::call_once(detected, [] {
		for (string &caFile : certFileLocations) {
			struct stat buf;
			if (stat(caFile.c_str(), &buf) == 0) {
				SELECTED_CURL_CERT_PATH = caFile;
				return;
			}
		}
	});
	if (!SELECTED_CURL_CERT_PATH.empty()) {
		DUCKDB_LOG_DEBUG(db, "aws.CaCertificateDetection: CA path: %s", SELECTED_CURL_CERT_PATH);
	}
}

void CreateAwsSecretFunctions::Register(ExtensionLoader &loader) {
	// The s3/r2/gcs/aws secret types are registered by httpfs, and rds by the postgres extension.
	// Redshift has no secret type of its own: `ATTACH (TYPE redshift)` reads an 'aws' or 's3'
	// secret, since all it needs is an AWS identity. See redshift_storage.cpp.
	vector<string> types = {"s3", "r2", "gcs", "aws", "rds"};

	for (const auto &type : types) {
		// Register the credential_chain secret provider
		CreateSecretFunction cred_chain_function = {type, "credential_chain", CreateAWSSecretFromCredentialChain};

		// Params for adding / overriding settings to the automatically fetched ones
		cred_chain_function.named_parameters["key_id"] = LogicalType::VARCHAR;
		cred_chain_function.named_parameters["secret"] = LogicalType::VARCHAR;
		cred_chain_function.named_parameters["region"] = LogicalType::VARCHAR;
		cred_chain_function.named_parameters["session_token"] = LogicalType::VARCHAR;
		cred_chain_function.named_parameters["endpoint"] = LogicalType::VARCHAR;
		cred_chain_function.named_parameters["url_style"] = LogicalType::VARCHAR;
		cred_chain_function.named_parameters["use_ssl"] = LogicalType::BOOLEAN;
		cred_chain_function.named_parameters["url_compatibility_mode"] = LogicalType::BOOLEAN;
		// Same as REQUESTER_PAYS on the httpfs `config` provider: httpfs reads it from the secret when signing
		cred_chain_function.named_parameters["requester_pays"] = LogicalType::BOOLEAN;

		cred_chain_function.named_parameters["assume_role_arn"] = LogicalType::VARCHAR;
		cred_chain_function.named_parameters["external_id"] = LogicalType::VARCHAR;
		cred_chain_function.named_parameters["web_identity_token_file"] = LogicalType::VARCHAR;
		cred_chain_function.named_parameters["session_name"] = LogicalType::VARCHAR;
		// AssumeRole session length; falls back to the profile's duration_seconds, then the STS default (900)
		cred_chain_function.named_parameters["duration_seconds"] = LogicalType::BIGINT;
		// The profile whose credentials sign the AssumeRole call, like a profile's source_profile key
		cred_chain_function.named_parameters["source_profile"] = LogicalType::VARCHAR;

		cred_chain_function.named_parameters["http_proxy"] = LogicalType::VARCHAR;
		cred_chain_function.named_parameters["http_proxy_username"] = LogicalType::VARCHAR;
		cred_chain_function.named_parameters["http_proxy_password"] = LogicalType::VARCHAR;

		cred_chain_function.named_parameters["refresh"] = LogicalType::VARCHAR;

		// Server-side encryption, registered for the same types as on the httpfs `config` provider
		if (type != "rds") {
			cred_chain_function.named_parameters["kms_key_id"] = LogicalType::VARCHAR;
		}
		if (type == "s3") {
			cred_chain_function.named_parameters["sse_c_key"] = LogicalType::VARCHAR;
		}

		if (type == "r2") {
			cred_chain_function.named_parameters["account_id"] = LogicalType::VARCHAR;
		}

		if (type == "rds") {
			cred_chain_function.named_parameters["rds_user"] = LogicalType::VARCHAR;
			cred_chain_function.named_parameters["rds_host"] = LogicalType::VARCHAR;
			cred_chain_function.named_parameters["rds_port"] = LogicalType::VARCHAR;
			cred_chain_function.named_parameters["rds_template_secret_name"] = LogicalType::VARCHAR;
		}

		// Param for configuring the chain that is used
		cred_chain_function.named_parameters["chain"] = LogicalType::VARCHAR;

		// Params for configuring the credential loading
		cred_chain_function.named_parameters["profile"] = LogicalType::VARCHAR;
		cred_chain_function.named_parameters["validation"] = LogicalType::VARCHAR;

		loader.RegisterFunction(cred_chain_function);

		if (type != "rds") {
			// requests matched by a secret without credentials are sent unsigned, which overrides the default secret
			CreateSecretFunction none_function = {type, "none", CreateAWSSecretFromNone};
			loader.RegisterFunction(none_function);
		}
	}
}

} // namespace duckdb
