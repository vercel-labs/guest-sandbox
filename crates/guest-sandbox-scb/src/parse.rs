//! Strict parser and admission validator for SCB v0.1 resolved grants.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::error::{ErrorCode, ScbError};
use crate::types::{
    is_valid_concrete_host, is_valid_dns_domain, normalize_host, Capability, CredentialDef,
    Endpoint, EnvTemplate, FileTemplate, GrantMode, Placeholder, Placement, PlacementKind, Profile,
    ResolvedBinding, ResolvedGrant, ResolvedSecret, Rule, RuleAction, SecretValue,
    DEFAULT_PLACEHOLDER_PREFIX, HEADER_NAME_MAX_LEN, HEADER_VALUE_MAX_LEN, PLACEHOLDER_MAX_LEN,
    SPEC_VERSION,
};

const FORBIDDEN_HEADER_TARGETS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "proxy-connection",
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "te",
    "trailer",
    "upgrade",
    "keep-alive",
];

/// Parses and validates a batch of resolved grants atomically before installing
/// them into [`crate::GrantStore`].
///
/// Enforces:
/// - `spec_version == "0.1"` and strict schema (rejecting unknown keys except `x-*` / `x_*`),
/// - capability support (`scb_unsupported` on `scb.path_template`, `scb.aws_sigv4`, or unknown),
/// - unique `grant_id` values and non-colliding placeholders across distinct bindings,
/// - `scb_grant_conflict` when two `inject` grants overlap on `(host, port)`.
///
/// # Errors
/// Returns [`ScbError`] with [`ErrorCode::Unsupported`], [`ErrorCode::GrantConflict`],
/// or [`ErrorCode::InvalidGrant`].
pub fn parse_resolved_grants(raw_grants: &[Value]) -> Result<Vec<ResolvedGrant>, ScbError> {
    let mut parsed = Vec::with_capacity(raw_grants.len());
    let mut seen_grant_ids = BTreeSet::new();
    let mut seen_placeholders = BTreeSet::new();
    let mut inject_endpoints: Vec<Vec<Endpoint>> = Vec::new();

    for raw in raw_grants {
        let grant = parse_resolved_grant(raw)?;
        if !seen_grant_ids.insert(grant.grant_id.clone()) {
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                format!("duplicate grant_id '{}'", grant.grant_id),
            ));
        }

        for binding in grant.bindings.values() {
            if let Some(ph) = &binding.placeholder {
                if !seen_placeholders.insert(ph.as_str().to_owned()) {
                    return Err(ScbError::new(
                        ErrorCode::InvalidGrant,
                        "duplicate placeholder across bindings",
                    ));
                }
            }
        }

        if grant.mode == GrantMode::Inject {
            for existing in &inject_endpoints {
                for ep_a in existing {
                    for ep_b in &grant.profile.endpoints {
                        if ep_a.overlaps(ep_b) {
                            return Err(ScbError::new(
                                ErrorCode::GrantConflict,
                                format!(
                                    "overlapping inject grants for '{}:{}' and '{}:{}'",
                                    ep_a.host, ep_a.port, ep_b.host, ep_b.port
                                ),
                            ));
                        }
                    }
                }
            }
            inject_endpoints.push(grant.profile.endpoints.clone());
        }

        parsed.push(grant);
    }

    Ok(parsed)
}

/// Parses and validates a single SCB v0.1 Resolved Proxy Grant JSON value.
///
/// # Errors
/// Returns [`ScbError`] with [`ErrorCode::Unsupported`] or [`ErrorCode::InvalidGrant`].
#[allow(clippy::too_many_lines)]
pub fn parse_resolved_grant(raw: &Value) -> Result<ResolvedGrant, ScbError> {
    let obj = expect_object(raw, "grant")?;
    reject_unknown_keys(
        obj,
        "grant",
        &[
            "spec_version",
            "grant_id",
            "mode",
            "expires_at",
            "profile",
            "bindings",
            "required_capabilities",
        ],
    )?;

    let spec_version = require_non_empty_string(obj, "spec_version", "grant")?;
    if spec_version != SPEC_VERSION {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            format!("unsupported grant spec_version '{spec_version}'"),
        ));
    }

    let grant_id = require_non_empty_string(obj, "grant_id", "grant")?;
    if !is_valid_identifier(&grant_id) {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            format!("invalid grant_id '{grant_id}'"),
        ));
    }

    let mode = match obj.get("mode") {
        None => GrantMode::Placeholder,
        Some(Value::String(s)) => match s.as_str() {
            "placeholder" => GrantMode::Placeholder,
            "inject" => GrantMode::Inject,
            other => {
                return Err(ScbError::new(
                    ErrorCode::InvalidGrant,
                    format!("invalid grant mode '{other}'"),
                ));
            }
        },
        Some(_) => {
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                "grant.mode must be string",
            ));
        }
    };

    let expires_at = match obj.get("expires_at") {
        None => {
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                "grant missing required expires_at field (RFC 3339 string or null)",
            ));
        }
        Some(Value::Null) => None,
        Some(Value::String(ts)) => {
            if ts.is_empty() {
                return Err(ScbError::new(
                    ErrorCode::InvalidGrant,
                    "expires_at must not be an empty string",
                ));
            }
            let dt = OffsetDateTime::parse(ts, &Rfc3339).map_err(|_| {
                ScbError::new(
                    ErrorCode::InvalidGrant,
                    format!("expires_at '{ts}' is not valid RFC 3339"),
                )
            })?;
            Some(dt)
        }
        Some(_) => {
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                "expires_at must be an RFC 3339 string or null",
            ));
        }
    };

    let mut grant_declared_caps = Vec::new();
    if let Some(caps_val) = obj.get("required_capabilities") {
        grant_declared_caps = parse_capability_list(caps_val, "grant.required_capabilities")?;
    }

    let profile_val = obj
        .get("profile")
        .ok_or_else(|| ScbError::new(ErrorCode::InvalidGrant, "grant missing profile"))?;
    let profile = parse_profile(profile_val)?;

    let effective_capabilities = collect_capabilities(&grant_declared_caps, &profile, mode);
    let missing: Vec<String> = effective_capabilities
        .iter()
        .filter(|cap| !cap.is_supported())
        .map(|cap| cap.as_str().to_owned())
        .collect();
    if !missing.is_empty() {
        return Err(ScbError::unsupported(
            missing.clone(),
            format!("missing required capabilities: {}", missing.join(", ")),
        ));
    }

    let bindings_val = obj
        .get("bindings")
        .ok_or_else(|| ScbError::new(ErrorCode::InvalidGrant, "grant missing bindings"))?;
    let bindings = parse_bindings(bindings_val, &profile, mode)?;

    Ok(ResolvedGrant {
        spec_version,
        grant_id,
        mode,
        expires_at,
        profile,
        bindings,
        effective_capabilities,
    })
}

#[allow(clippy::too_many_lines)]
fn parse_profile(raw: &Value) -> Result<Profile, ScbError> {
    let obj = expect_object(raw, "profile")?;
    reject_unknown_keys(
        obj,
        "profile",
        &[
            "spec_version",
            "id",
            "display_name",
            "description",
            "placeholder_prefix",
            "required_capabilities",
            "credentials",
            "endpoints",
        ],
    )?;
    for meta_field in ["display_name", "description"] {
        if let Some(val) = obj.get(meta_field) {
            if !val.is_null() && !val.is_string() {
                return Err(ScbError::new(
                    ErrorCode::InvalidGrant,
                    format!("profile.{meta_field} must be string"),
                ));
            }
        }
    }

    let spec_version = require_non_empty_string(obj, "spec_version", "profile")?;
    if spec_version != SPEC_VERSION {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            format!("unsupported profile spec_version '{spec_version}'"),
        ));
    }

    let id = require_non_empty_string(obj, "id", "profile")?;
    if !is_valid_profile_id(&id) {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            format!("invalid profile id '{id}'"),
        ));
    }

    let placeholder_prefix = match obj.get("placeholder_prefix") {
        None | Some(Value::Null) => None,
        Some(Value::String(pfx)) => {
            if !is_valid_placeholder_prefix(pfx) {
                return Err(ScbError::new(
                    ErrorCode::InvalidGrant,
                    format!("invalid placeholder_prefix '{pfx}'"),
                ));
            }
            Some(pfx.clone())
        }
        Some(_) => {
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                "placeholder_prefix must be a string",
            ));
        }
    };

    let required_capabilities = match obj.get("required_capabilities") {
        None => Vec::new(),
        Some(val) => parse_capability_list(val, "profile.required_capabilities")?,
    };

    let creds_val = obj
        .get("credentials")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            ScbError::new(ErrorCode::InvalidGrant, "profile.credentials must be array")
        })?;
    if creds_val.is_empty() {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            "profile.credentials must not be empty",
        ));
    }

    let mut credentials = Vec::with_capacity(creds_val.len());
    let mut cred_ids = BTreeSet::new();
    for item in creds_val {
        let cred = parse_credential(item)?;
        if !cred_ids.insert(cred.id.clone()) {
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                format!("duplicate credential id '{}' in profile", cred.id),
            ));
        }
        credentials.push(cred);
    }

    let endpoints_val = obj
        .get("endpoints")
        .and_then(Value::as_array)
        .ok_or_else(|| ScbError::new(ErrorCode::InvalidGrant, "profile.endpoints must be array"))?;
    if endpoints_val.is_empty() {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            "profile.endpoints must not be empty",
        ));
    }

    let mut endpoints = Vec::with_capacity(endpoints_val.len());
    let cred_ids: BTreeSet<&str> = credentials.iter().map(|c| c.id.as_str()).collect();
    for item in endpoints_val {
        let ep = parse_endpoint(item)?;
        if let Some(ep_creds) = &ep.credentials {
            for cid in ep_creds {
                if !cred_ids.contains(cid.as_str()) {
                    return Err(ScbError::new(
                        ErrorCode::InvalidGrant,
                        format!("endpoint.credentials references unknown credential '{cid}'"),
                    ));
                }
            }
        }
        endpoints.push(ep);
    }

    Ok(Profile {
        spec_version,
        id,
        placeholder_prefix,
        required_capabilities,
        credentials,
        endpoints,
    })
}

#[allow(clippy::too_many_lines)]
fn parse_credential(raw: &Value) -> Result<CredentialDef, ScbError> {
    let obj = expect_object(raw, "credential")?;
    reject_unknown_keys(
        obj,
        "credential",
        &[
            "id",
            "required",
            "placeholder_prefix",
            "placements",
            "env",
            "files",
            "description",
            "display_name",
        ],
    )?;
    for meta_field in ["description", "display_name"] {
        if let Some(val) = obj.get(meta_field) {
            if !val.is_null() && !val.is_string() {
                return Err(ScbError::new(
                    ErrorCode::InvalidGrant,
                    format!("credential.{meta_field} must be string"),
                ));
            }
        }
    }

    let id = require_non_empty_string(obj, "id", "credential")?;
    if !is_valid_identifier(&id) {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            format!("invalid credential id '{id}'"),
        ));
    }

    let required = match obj.get("required") {
        None => true,
        Some(Value::Bool(b)) => *b,
        Some(_) => {
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                "credential.required must be boolean",
            ));
        }
    };

    let placeholder_prefix = match obj.get("placeholder_prefix") {
        None | Some(Value::Null) => None,
        Some(Value::String(pfx)) => {
            if !is_valid_placeholder_prefix(pfx) {
                return Err(ScbError::new(
                    ErrorCode::InvalidGrant,
                    format!("invalid placeholder_prefix '{pfx}'"),
                ));
            }
            Some(pfx.clone())
        }
        Some(_) => {
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                "placeholder_prefix must be a string",
            ));
        }
    };

    let placements_val = obj
        .get("placements")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            ScbError::new(
                ErrorCode::InvalidGrant,
                format!("credential '{id}' placements must be array"),
            )
        })?;
    if placements_val.is_empty() {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            format!("credential '{id}' placements must not be empty"),
        ));
    }
    let mut placements = Vec::with_capacity(placements_val.len());
    for item in placements_val {
        let p = parse_placement(item)?;
        if placements.contains(&p) {
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                format!("credential '{id}' declares duplicate placement"),
            ));
        }
        placements.push(p);
    }

    let mut env = Vec::new();
    if let Some(env_val) = obj.get("env") {
        let arr = env_val.as_array().ok_or_else(|| {
            ScbError::new(ErrorCode::InvalidGrant, "credential.env must be array")
        })?;
        for entry in arr {
            env.push(parse_env_template(entry)?);
        }
    }

    let mut files = Vec::new();
    if let Some(files_val) = obj.get("files") {
        let arr = files_val.as_array().ok_or_else(|| {
            ScbError::new(ErrorCode::InvalidGrant, "credential.files must be array")
        })?;
        for entry in arr {
            files.push(parse_file_template(entry)?);
        }
    }

    Ok(CredentialDef {
        id,
        required,
        placeholder_prefix,
        placements,
        env,
        files,
    })
}

fn parse_env_template(raw: &Value) -> Result<EnvTemplate, ScbError> {
    if let Some(s) = raw.as_str() {
        if !is_valid_env_name(s) {
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                format!("invalid env var name '{s}'"),
            ));
        }
        return Ok(EnvTemplate {
            name: s.to_owned(),
            template: None,
        });
    }
    let obj = expect_object(raw, "env")?;
    reject_unknown_keys(obj, "env", &["name", "template"])?;
    let name = require_non_empty_string(obj, "name", "env")?;
    if !is_valid_env_name(&name) {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            format!("invalid env var name '{name}'"),
        ));
    }
    let template = match obj.get("template") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            if contains_ctl(s) {
                return Err(ScbError::new(
                    ErrorCode::InvalidGrant,
                    "env.template contains control bytes",
                ));
            }
            Some(s.clone())
        }
        Some(_) => {
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                "env.template must be string",
            ));
        }
    };
    Ok(EnvTemplate { name, template })
}

fn parse_file_template(raw: &Value) -> Result<FileTemplate, ScbError> {
    let obj = expect_object(raw, "file")?;
    reject_unknown_keys(obj, "file", &["path", "content", "mode"])?;
    let path = require_non_empty_string(obj, "path", "file")?;
    validate_template_file_path(&path)?;
    let content = match obj.get("content") {
        Some(Value::String(s)) => s.clone(),
        _ => {
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                "file.content must be string",
            ));
        }
    };
    let mode = match obj.get("mode") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty()
                || !trimmed.bytes().all(|b| matches!(b, b'0'..=b'7'))
                || u32::from_str_radix(trimmed, 8).is_err_and(|_| true)
                || u32::from_str_radix(trimmed, 8).unwrap_or(u32::MAX) > 0o777
            {
                return Err(ScbError::new(
                    ErrorCode::InvalidGrant,
                    format!("invalid file.mode '{s}'"),
                ));
            }
            Some(trimmed.to_owned())
        }
        Some(Value::Number(num)) => {
            let Some(m) = num.as_u64() else {
                return Err(ScbError::new(
                    ErrorCode::InvalidGrant,
                    "file.mode integer must be non-negative",
                ));
            };
            if m > 0o777 {
                return Err(ScbError::new(
                    ErrorCode::InvalidGrant,
                    "file.mode integer must be in 0..=0o777",
                ));
            }
            Some(format!("{m:04o}"))
        }
        Some(_) => {
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                "file.mode must be octal string or integer",
            ));
        }
    };
    Ok(FileTemplate {
        path,
        content,
        mode,
    })
}

fn validate_template_file_path(path: &str) -> Result<(), ScbError> {
    if contains_ctl(path)
        || path.contains('\0')
        || path.contains('\\')
        || path.split('/').any(|seg| seg == "..")
    {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            "file.path must not contain NUL, control bytes, backslashes, or '..' segments",
        ));
    }
    Ok(())
}

fn empty_placement(kind: PlacementKind) -> Placement {
    Placement {
        kind,
        scheme: None,
        name: None,
        prefix: None,
        param: None,
        pattern: None,
        service: None,
        region: None,
    }
}

fn parse_placement(raw: &Value) -> Result<Placement, ScbError> {
    let obj = expect_object(raw, "placement")?;
    let kind_str = require_non_empty_string(obj, "kind", "placement")?;

    match kind_str.as_str() {
        "authorization" => parse_authorization_placement(obj),
        "authorization_basic_password" => {
            reject_unknown_keys(obj, "placement", &["kind"])?;
            Ok(empty_placement(PlacementKind::AuthorizationBasicPassword))
        }
        "authorization_basic_username" => {
            reject_unknown_keys(obj, "placement", &["kind"])?;
            Ok(empty_placement(PlacementKind::AuthorizationBasicUsername))
        }
        "header" => parse_header_placement(obj),
        "query" => parse_query_placement(obj),
        "path_template" => {
            reject_unknown_keys(obj, "placement", &["kind", "pattern"])?;
            let pattern = require_non_empty_string(obj, "pattern", "placement")?;
            let mut p = empty_placement(PlacementKind::PathTemplate);
            p.pattern = Some(pattern);
            Ok(p)
        }
        "aws_sigv4" => {
            reject_unknown_keys(obj, "placement", &["kind", "service", "region"])?;
            let service = require_non_empty_string(obj, "service", "placement")?;
            let region = require_non_empty_string(obj, "region", "placement")?;
            let mut p = empty_placement(PlacementKind::AwsSigV4);
            p.service = Some(service);
            p.region = Some(region);
            Ok(p)
        }
        other => Err(ScbError::new(
            ErrorCode::InvalidGrant,
            format!("unsupported placement kind '{other}'"),
        )),
    }
}

fn parse_authorization_placement(obj: &Map<String, Value>) -> Result<Placement, ScbError> {
    reject_unknown_keys(obj, "placement", &["kind", "scheme"])?;
    let scheme = require_non_empty_string(obj, "scheme", "placement")?;
    let scheme_lower = scheme.to_ascii_lowercase();
    if !is_valid_token(&scheme_lower)
        || scheme_lower == "basic"
        || scheme_lower == "aws4-hmac-sha256"
    {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            format!("invalid authorization scheme '{scheme}'"),
        ));
    }
    let mut p = empty_placement(PlacementKind::Authorization);
    p.scheme = Some(scheme_lower);
    Ok(p)
}

fn parse_header_placement(obj: &Map<String, Value>) -> Result<Placement, ScbError> {
    reject_unknown_keys(obj, "placement", &["kind", "name", "prefix"])?;
    let name = require_non_empty_string(obj, "name", "placement")?;
    if name.len() > HEADER_NAME_MAX_LEN || !is_valid_token(&name) {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            format!("invalid header name '{name}'"),
        ));
    }
    let lower = name.to_ascii_lowercase();
    if FORBIDDEN_HEADER_TARGETS.contains(&lower.as_str()) {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            format!("header placement cannot target reserved header '{name}'"),
        ));
    }
    let prefix = match obj.get("prefix") {
        None | Some(Value::Null) => None,
        Some(Value::String(pfx)) => {
            if pfx.len() > HEADER_VALUE_MAX_LEN
                || contains_ctl(pfx)
                || pfx.bytes().any(|b| b >= 0x80)
            {
                return Err(ScbError::new(
                    ErrorCode::InvalidGrant,
                    "header placement prefix exceeds limits or contains non-ASCII/control bytes",
                ));
            }
            Some(pfx.clone())
        }
        Some(_) => {
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                "placement.prefix must be string",
            ));
        }
    };
    let mut p = empty_placement(PlacementKind::Header);
    p.name = Some(lower);
    p.prefix = prefix;
    Ok(p)
}

fn parse_query_placement(obj: &Map<String, Value>) -> Result<Placement, ScbError> {
    reject_unknown_keys(obj, "placement", &["kind", "param"])?;
    let param = require_non_empty_string(obj, "param", "placement")?;
    if param.len() > 128
        || contains_ctl(&param)
        || param
            .bytes()
            .any(|b| matches!(b, b'&' | b'=' | b'?' | b'#' | b' '))
    {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            format!("invalid query param '{param}'"),
        ));
    }
    let mut p = empty_placement(PlacementKind::Query);
    p.param = Some(param);
    Ok(p)
}

fn parse_endpoint(raw: &Value) -> Result<Endpoint, ScbError> {
    let obj = expect_object(raw, "endpoint")?;
    reject_unknown_keys(obj, "endpoint", &["host", "port", "rules", "credentials"])?;

    let raw_host = require_non_empty_string(obj, "host", "endpoint")?;
    let host = validate_endpoint_host(&raw_host)?;

    let port = match obj.get("port") {
        None => 443,
        Some(Value::Number(num)) => {
            let Some(p) = num.as_u64() else {
                return Err(ScbError::new(
                    ErrorCode::InvalidGrant,
                    "endpoint.port must be positive integer",
                ));
            };
            if p == 0 || p > u64::from(u16::MAX) {
                return Err(ScbError::new(
                    ErrorCode::InvalidGrant,
                    "endpoint.port must be in 1..=65535",
                ));
            }
            u16::try_from(p).unwrap_or(443)
        }
        Some(_) => {
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                "endpoint.port must be integer",
            ));
        }
    };

    let credentials = match obj.get("credentials") {
        None | Some(Value::Null) => None,
        Some(Value::Array(arr)) => {
            let mut ids = Vec::with_capacity(arr.len());
            for item in arr {
                let s = item.as_str().ok_or_else(|| {
                    ScbError::new(
                        ErrorCode::InvalidGrant,
                        "endpoint.credentials entry must be string",
                    )
                })?;
                if !is_valid_identifier(s) {
                    return Err(ScbError::new(
                        ErrorCode::InvalidGrant,
                        format!("invalid credential id '{s}' in endpoint.credentials"),
                    ));
                }
                ids.push(s.to_owned());
            }
            Some(ids)
        }
        Some(_) => {
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                "endpoint.credentials must be array",
            ));
        }
    };

    let mut rules = Vec::new();
    if let Some(rules_val) = obj.get("rules") {
        let arr = rules_val.as_array().ok_or_else(|| {
            ScbError::new(ErrorCode::InvalidGrant, "endpoint.rules must be array")
        })?;
        for item in arr {
            rules.push(parse_rule(item)?);
        }
    }

    Ok(Endpoint {
        host,
        port,
        credentials,
        rules,
    })
}

fn parse_rule(raw: &Value) -> Result<Rule, ScbError> {
    let obj = expect_object(raw, "rule")?;
    reject_unknown_keys(obj, "rule", &["action", "methods", "paths"])?;

    let action = match obj.get("action") {
        None => RuleAction::Allow,
        Some(Value::String(s)) => match s.as_str() {
            "allow" => RuleAction::Allow,
            "deny" => RuleAction::Deny,
            other => {
                return Err(ScbError::new(
                    ErrorCode::InvalidGrant,
                    format!("invalid rule action '{other}'"),
                ));
            }
        },
        Some(_) => {
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                "rule.action must be string",
            ));
        }
    };

    let methods = match obj.get("methods") {
        None => None,
        Some(Value::Array(methods_val)) => {
            if methods_val.is_empty() {
                return Err(ScbError::new(
                    ErrorCode::InvalidGrant,
                    "rule.methods must not be empty",
                ));
            }
            let mut out = Vec::with_capacity(methods_val.len());
            for item in methods_val {
                let m = item.as_str().ok_or_else(|| {
                    ScbError::new(ErrorCode::InvalidGrant, "rule.methods entry must be string")
                })?;
                if m.is_empty() || !is_valid_token(m) {
                    return Err(ScbError::new(
                        ErrorCode::InvalidGrant,
                        format!("invalid HTTP method '{m}'"),
                    ));
                }
                out.push(m.to_ascii_uppercase());
            }
            Some(out)
        }
        Some(_) => {
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                "rule.methods must be array",
            ));
        }
    };

    let paths = match obj.get("paths") {
        None => vec!["/**".to_owned()],
        Some(Value::Array(paths_val)) => {
            if paths_val.is_empty() {
                return Err(ScbError::new(
                    ErrorCode::InvalidGrant,
                    "rule.paths must not be empty",
                ));
            }
            let mut out = Vec::with_capacity(paths_val.len());
            for item in paths_val {
                let p = item.as_str().ok_or_else(|| {
                    ScbError::new(ErrorCode::InvalidGrant, "rule.paths entry must be string")
                })?;
                if !p.starts_with('/')
                    || contains_ctl(p)
                    || p.contains('\\')
                    || p.contains('?')
                    || p.contains('#')
                    || p.contains('%')
                    || p.bytes().any(|b| b.is_ascii_whitespace() || b >= 0x80)
                {
                    return Err(ScbError::new(
                        ErrorCode::InvalidGrant,
                        format!("invalid rule path pattern '{p}'"),
                    ));
                }
                out.push(p.to_owned());
            }
            out
        }
        Some(_) => {
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                "rule.paths must be array",
            ));
        }
    };

    Ok(Rule {
        action,
        methods,
        paths,
    })
}

fn parse_bindings(
    raw: &Value,
    profile: &Profile,
    mode: GrantMode,
) -> Result<BTreeMap<String, ResolvedBinding>, ScbError> {
    let obj = expect_object(raw, "bindings")?;
    let cred_ids: BTreeSet<&str> = profile.credentials.iter().map(|c| c.id.as_str()).collect();

    for key in obj.keys() {
        if !cred_ids.contains(key.as_str()) {
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                format!("binding '{key}' does not match any profile credential"),
            ));
        }
    }

    let profile_prefix = profile
        .placeholder_prefix
        .as_deref()
        .unwrap_or(DEFAULT_PLACEHOLDER_PREFIX);

    let mut out = BTreeMap::new();
    for cred in &profile.credentials {
        let expected_prefix = cred.placeholder_prefix.as_deref().unwrap_or(profile_prefix);
        let Some(entry) = obj.get(&cred.id) else {
            if !cred.required {
                continue;
            }
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                format!("missing binding for credential '{}'", cred.id),
            ));
        };
        let b_obj = expect_object(entry, "binding")?;
        reject_unknown_keys(b_obj, "binding", &["placeholder", "secret"])?;

        if mode == GrantMode::Inject {
            if cred.placements.len() != 1
                || !matches!(
                    cred.placements[0].kind,
                    PlacementKind::Authorization | PlacementKind::Header | PlacementKind::Query
                )
            {
                return Err(ScbError::new(
                    ErrorCode::InvalidGrant,
                    format!(
                        "inject grant credential '{}' must declare exactly one authorization/header/query placement",
                        cred.id
                    ),
                ));
            }
            if b_obj.contains_key("placeholder") {
                return Err(ScbError::new(
                    ErrorCode::InvalidGrant,
                    "inject grant binding must omit placeholder",
                ));
            }
        }

        let placeholder = match mode {
            GrantMode::Placeholder => {
                let raw_ph = require_non_empty_string(b_obj, "placeholder", "binding")?;
                validate_placeholder(&raw_ph, expected_prefix)?;
                Some(Placeholder::from_validated(raw_ph))
            }
            GrantMode::Inject => None,
        };

        let secret_val = b_obj
            .get("secret")
            .ok_or_else(|| ScbError::new(ErrorCode::InvalidGrant, "binding missing secret"))?;
        let secret = parse_resolved_secret(secret_val)?;
        validate_secret_against_placements(cred, &secret)?;

        out.insert(
            cred.id.clone(),
            ResolvedBinding {
                placeholder,
                secret,
            },
        );
    }

    Ok(out)
}

fn validate_secret_against_placements(
    cred: &CredentialDef,
    secret: &ResolvedSecret,
) -> Result<(), ScbError> {
    let ResolvedSecret::Inline(val) = secret;
    let raw = val.expose();
    for p in &cred.placements {
        match p.kind {
            PlacementKind::AuthorizationBasicUsername if raw.contains(':') => {
                return Err(ScbError::new(
                    ErrorCode::InvalidGrant,
                    "secret bound to authorization_basic_username must not contain ':'",
                ));
            }
            PlacementKind::Header | PlacementKind::Authorization
                if raw.bytes().any(|b| b >= 0x80) =>
            {
                return Err(ScbError::new(
                    ErrorCode::InvalidGrant,
                    "secret bound to header placement must be ASCII",
                ));
            }
            _ => {}
        }
    }
    Ok(())
}

fn parse_resolved_secret(raw: &Value) -> Result<ResolvedSecret, ScbError> {
    let obj = expect_object(raw, "secret")?;
    let kind = require_non_empty_string(obj, "kind", "secret")?;
    if kind != "inline" {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            format!("resolved proxy grant cannot accept unresolved secret kind '{kind}'"),
        ));
    }
    reject_unknown_keys(obj, "secret", &["kind", "value"])?;
    let value = require_non_empty_string(obj, "value", "secret")?;
    if contains_ctl(&value) || value.len() > HEADER_VALUE_MAX_LEN {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            "secret value contains control bytes or exceeds max header value size",
        ));
    }
    Ok(ResolvedSecret::Inline(SecretValue::new(value)))
}

pub(crate) fn collect_capabilities(
    grant_declared: &[Capability],
    profile: &Profile,
    mode: GrantMode,
) -> Vec<Capability> {
    let mut set = BTreeSet::new();
    set.insert(Capability::Core);
    for cap in grant_declared {
        set.insert(cap.clone());
    }
    for cap in &profile.required_capabilities {
        set.insert(cap.clone());
    }
    if mode == GrantMode::Inject {
        set.insert(Capability::Inject);
    }
    if profile.endpoints.iter().any(|ep| !ep.rules.is_empty()) {
        set.insert(Capability::L7Rules);
    }
    for cred in &profile.credentials {
        for p in &cred.placements {
            match p.kind {
                PlacementKind::AuthorizationBasicUsername => {
                    set.insert(Capability::BasicUsername);
                }
                PlacementKind::Query => {
                    set.insert(Capability::Query);
                }
                PlacementKind::PathTemplate => {
                    set.insert(Capability::PathTemplate);
                }
                PlacementKind::AwsSigV4 => {
                    set.insert(Capability::AwsSigV4);
                }
                PlacementKind::Authorization
                | PlacementKind::AuthorizationBasicPassword
                | PlacementKind::Header => {}
            }
        }
    }
    set.into_iter().collect()
}

fn parse_capability_list(val: &Value, context: &str) -> Result<Vec<Capability>, ScbError> {
    let arr = val.as_array().ok_or_else(|| {
        ScbError::new(ErrorCode::InvalidGrant, format!("{context} must be array"))
    })?;
    let mut caps = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item.as_str().ok_or_else(|| {
            ScbError::new(
                ErrorCode::InvalidGrant,
                format!("{context} entry must be string"),
            )
        })?;
        if s.is_empty() {
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                format!("{context} entry must not be empty"),
            ));
        }
        caps.push(Capability::parse(s));
    }
    Ok(caps)
}

pub(crate) fn validate_placeholder(ph: &str, expected_prefix: &str) -> Result<(), ScbError> {
    if ph.len() > PLACEHOLDER_MAX_LEN || !ph.starts_with(expected_prefix) {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            "placeholder does not match required prefix or length bounds",
        ));
    }
    let suffix = &ph[expected_prefix.len()..];
    if suffix.len() < 22 || suffix.len() > 128 {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            "placeholder suffix must contain 22..=128 base64url characters",
        ));
    }
    if !suffix.bytes().all(is_placeholder_suffix_byte) {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            "placeholder suffix contains invalid characters",
        ));
    }
    Ok(())
}

fn validate_endpoint_host(raw: &str) -> Result<String, ScbError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('@')
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b < 0x20 || b == 0x7f || b >= 0x80)
    {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            format!("invalid endpoint host '{raw}'"),
        ));
    }
    let norm = normalize_host(trimmed);
    if norm.is_empty() {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            "endpoint host must not be empty",
        ));
    }
    // SCB §4.1: leading wildcard `*.domain` must have at least two concrete labels after `*.`.
    if let Some(rest) = norm.strip_prefix("*.") {
        if rest.is_empty()
            || rest.contains('*')
            || !rest.contains('.')
            || rest.parse::<std::net::IpAddr>().is_ok()
            || !is_valid_dns_domain(rest)
        {
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                format!("invalid wildcard endpoint host '{raw}'"),
            ));
        }
    } else if norm.contains('*') {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            format!("wildcard '*' is only allowed as a leading '*.domain' prefix: '{raw}'"),
        ));
    } else if norm.matches(':').count() == 1 {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            format!("endpoint host must not include port '{raw}'"),
        ));
    } else if !is_valid_concrete_host(&norm) {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            format!("invalid endpoint host '{raw}'"),
        ));
    }
    Ok(norm)
}

fn expect_object<'a>(val: &'a Value, context: &str) -> Result<&'a Map<String, Value>, ScbError> {
    val.as_object()
        .ok_or_else(|| ScbError::new(ErrorCode::InvalidGrant, format!("{context} must be object")))
}

fn reject_unknown_keys(
    obj: &Map<String, Value>,
    context: &str,
    allowed: &[&str],
) -> Result<(), ScbError> {
    for key in obj.keys() {
        if key.starts_with("x-") || key.starts_with("x_") {
            continue;
        }
        if !allowed.contains(&key.as_str()) {
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                format!("unexpected field '{key}' in {context}"),
            ));
        }
    }
    Ok(())
}

fn require_non_empty_string(
    obj: &Map<String, Value>,
    field: &str,
    context: &str,
) -> Result<String, ScbError> {
    let val = obj.get(field).and_then(Value::as_str).ok_or_else(|| {
        ScbError::new(
            ErrorCode::InvalidGrant,
            format!("{context}.{field} must be string"),
        )
    })?;
    if val.is_empty() {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            format!("{context}.{field} must not be empty"),
        ));
    }
    Ok(val.to_owned())
}

pub(crate) fn is_valid_identifier(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id.bytes().enumerate().all(|(i, b)| {
            if i == 0 {
                b.is_ascii_alphanumeric()
            } else {
                b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')
            }
        })
}

pub(crate) fn is_valid_profile_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id.bytes().enumerate().all(|(i, b)| {
            if i == 0 {
                b.is_ascii_alphanumeric()
            } else {
                b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')
            }
        })
}

pub(crate) fn is_valid_placeholder_prefix(prefix: &str) -> bool {
    !prefix.is_empty()
        && prefix.len() <= 32
        && prefix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

const fn is_placeholder_suffix_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

fn is_valid_env_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.bytes().enumerate().all(|(i, b)| {
            if i == 0 {
                b.is_ascii_alphabetic() || b == b'_'
            } else {
                b.is_ascii_alphanumeric() || b == b'_'
            }
        })
}

fn is_valid_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn contains_ctl(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn minimal_grant() -> Value {
        json!({
            "spec_version": "0.1",
            "grant_id": "gr-1",
            "expires_at": "2026-12-08T00:00:00Z",
            "mode": "placeholder",
            "profile": {
                "spec_version": "0.1",
                "id": "gh",
                "credentials": [
                    {
                        "id": "token",
                        "placements": [{ "kind": "authorization", "scheme": "bearer" }]
                    }
                ],
                "endpoints": [{ "host": "api.example.test", "port": 443 }]
            },
            "bindings": {
                "token": {
                    "placeholder": "scb_ph_v1_aaaaaaaaaaaaaaaaaaaaaa",
                    "secret": { "kind": "inline", "value": "secret-val" }
                }
            }
        })
    }

    #[test]
    fn accepts_valid_grant_and_x_extensions() {
        let mut g = minimal_grant();
        g["x-debug-id"] = json!("ok");
        g["profile"]["x_note"] = json!(123);
        let parsed = parse_resolved_grant(&g).unwrap();
        assert_eq!(parsed.grant_id, "gr-1");
        assert!(parsed.effective_capabilities.contains(&Capability::Core));
    }

    #[test]
    fn rejects_unknown_fields_and_unresolved_ref() {
        let mut g = minimal_grant();
        g["unknown_field"] = json!(true);
        assert_eq!(
            parse_resolved_grant(&g).unwrap_err().code,
            ErrorCode::InvalidGrant
        );

        let mut g2 = minimal_grant();
        g2["bindings"]["token"]["secret"] = json!({ "kind": "ref", "uri": "op://Vault/Item/pw" });
        assert_eq!(
            parse_resolved_grant(&g2).unwrap_err().code,
            ErrorCode::InvalidGrant
        );
    }

    #[test]
    fn rejects_empty_expires_at_and_unsupported_capabilities() {
        let mut g = minimal_grant();
        g["expires_at"] = json!("");
        assert_eq!(
            parse_resolved_grant(&g).unwrap_err().code,
            ErrorCode::InvalidGrant
        );

        let mut g2 = minimal_grant();
        g2["profile"]["credentials"][0]["placements"] =
            json!([{ "kind": "path_template", "pattern": "/bot{credential}/**" }]);
        let err = parse_resolved_grant(&g2).unwrap_err();
        assert_eq!(err.code, ErrorCode::Unsupported);
        assert_eq!(err.missing_capabilities, vec!["scb.path_template"]);
    }

    #[test]
    fn rejects_overlapping_inject_grants_with_conflict() {
        let g1 = json!({
            "spec_version": "0.1",
            "grant_id": "inj-1",
            "expires_at": null,
            "mode": "inject",
            "profile": {
                "spec_version": "0.1",
                "id": "p1",
                "credentials": [{ "id": "k", "placements": [{ "kind": "authorization", "scheme": "bearer" }] }],
                "endpoints": [{ "host": "api.example.test", "port": 443 }]
            },
            "bindings": { "k": { "secret": { "kind": "inline", "value": "s1" } } }
        });
        let g2 = json!({
            "spec_version": "0.1",
            "grant_id": "inj-2",
            "expires_at": null,
            "mode": "inject",
            "profile": {
                "spec_version": "0.1",
                "id": "p2",
                "credentials": [{ "id": "k", "placements": [{ "kind": "authorization", "scheme": "bearer" }] }],
                "endpoints": [{ "host": "*.example.test", "port": 443 }]
            },
            "bindings": { "k": { "secret": { "kind": "inline", "value": "s2" } } }
        });
        let err = parse_resolved_grants(&[g1, g2]).unwrap_err();
        assert_eq!(err.code, ErrorCode::GrantConflict);
    }

    #[test]
    fn enforces_scb_4_1_identifiers_prefixes_and_percent_free_path_globs() {
        // Profile IDs allow dots (up to 64 chars); grant/credential IDs reject dots and >64 chars.
        let mut g_profile_dot = minimal_grant();
        g_profile_dot["profile"]["id"] = json!("acme.github.v1");
        assert!(parse_resolved_grant(&g_profile_dot).is_ok());

        let mut g_profile_long = minimal_grant();
        g_profile_long["profile"]["id"] = json!("a".repeat(65));
        assert_eq!(
            parse_resolved_grant(&g_profile_long).unwrap_err().code,
            ErrorCode::InvalidGrant
        );

        let mut g_grant_dot = minimal_grant();
        g_grant_dot["grant_id"] = json!("gr.1");
        assert_eq!(
            parse_resolved_grant(&g_grant_dot).unwrap_err().code,
            ErrorCode::InvalidGrant
        );

        let mut g_grant_long = minimal_grant();
        g_grant_long["grant_id"] = json!("g".repeat(65));
        assert_eq!(
            parse_resolved_grant(&g_grant_long).unwrap_err().code,
            ErrorCode::InvalidGrant
        );

        let mut g_cred_dot = minimal_grant();
        g_cred_dot["profile"]["credentials"][0]["id"] = json!("tok.1");
        g_cred_dot["bindings"] = json!({
            "tok.1": g_cred_dot["bindings"]["token"].clone()
        });
        assert_eq!(
            parse_resolved_grant(&g_cred_dot).unwrap_err().code,
            ErrorCode::InvalidGrant
        );

        // Placeholder prefix: 1..=32 [A-Za-z0-9_-], no dots.
        let mut g_pfx_dot = minimal_grant();
        g_pfx_dot["profile"]["placeholder_prefix"] = json!("scb.ph_");
        assert_eq!(
            parse_resolved_grant(&g_pfx_dot).unwrap_err().code,
            ErrorCode::InvalidGrant
        );

        let mut g_pfx_long = minimal_grant();
        g_pfx_long["profile"]["placeholder_prefix"] = json!("p".repeat(33));
        assert_eq!(
            parse_resolved_grant(&g_pfx_long).unwrap_err().code,
            ErrorCode::InvalidGrant
        );

        // Rule path globs must reject percent-encoding.
        let mut g_pct = minimal_grant();
        g_pct["profile"]["endpoints"][0]["rules"] = json!([
            { "action": "allow", "paths": ["/v1/**"] },
            { "action": "deny", "paths": ["/v1/%61dmin"] }
        ]);
        assert_eq!(
            parse_resolved_grant(&g_pct).unwrap_err().code,
            ErrorCode::InvalidGrant
        );
    }
}
