//! Generic network policy types shared by sandbox providers.

use crate::{NetworkPolicyDemands, NetworkPolicyMode, SandboxError, SandboxResult};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
    fmt,
    net::{IpAddr, Ipv6Addr},
};

const MAX_REGEX_BYTES: usize = 2048;
const MAX_POLICY_DEPTH: usize = 16;
const MAX_POLICY_NODES: usize = 4096;
const MAX_POLICY_STRING_BYTES: usize = 16 * 1024;
const TOKEN_PUNCTUATION: &[u8] = b"!#$%&'*+-.^_`|~";
const REDACTED: &str = "[redacted]";

/// Outbound network policy for a sandbox.
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkPolicy {
    /// Requested network access mode.
    pub mode: NetworkPolicyMode,
    /// Per-host request rules.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<HostRule>,
    /// Subnet allow and deny lists.
    #[serde(default, skip_serializing_if = "SubnetPolicy::is_empty")]
    pub subnets: SubnetPolicy,
}

impl NetworkPolicy {
    /// A closed network policy for initial boot and authority retirement.
    #[must_use]
    pub fn deny_all() -> Self {
        Self {
            mode: NetworkPolicyMode::DenyAll,
            rules: Vec::new(),
            subnets: SubnetPolicy::default(),
        }
    }

    /// Parse a Vercel Sandbox SDK style policy object and validate the result.
    pub fn parse_sdk_value(value: &Value) -> SandboxResult<Self> {
        validate_sdk_value_bounds(value)?;
        policy(value).map_err(|error| match error {
            ParseError::Invalid(detail) => SandboxError::invalid_request(format!(
                "network policy is not a valid document: {detail}"
            )),
            ParseError::Unsupported(feature) => SandboxError::unsupported(feature),
        })
    }

    /// Return the provider features this policy requires.
    #[must_use]
    pub fn demands(&self) -> NetworkPolicyDemands {
        NetworkPolicyDemands {
            transforms: self.has_transforms(),
            request_matching: self.request_rules().any(|rule| rule.match_.is_some()),
            forwarding: self.request_rules().any(|rule| rule.forward_url.is_some()),
            subnets: !self.subnets.is_empty(),
        }
    }

    /// Return whether any request rule rewrites outbound headers.
    #[must_use]
    pub fn has_transforms(&self) -> bool {
        self.request_rules().any(|rule| !rule.transform.is_empty())
    }

    /// Return whether a transform has a nonempty value, a forward URL has a query or non-root path, or a header or query match exists.
    #[must_use]
    pub fn has_secrets(&self) -> bool {
        self.request_rules().any(|rule| {
            rule.transform.iter().any(|transform| {
                transform
                    .value
                    .as_deref()
                    .is_some_and(|value| !value.is_empty())
            }) || rule.forward_url.as_deref().is_some_and(|url| {
                url.contains('?')
                    || url.split_once("//").is_none_or(|(_, rest)| {
                        rest.find('/').is_some_and(|start| &rest[start..] != "/")
                    })
            }) || rule.match_.as_ref().is_some_and(|condition| {
                !condition.headers.is_empty() || !condition.query_string.is_empty()
            })
        })
    }

    /// Return whether any host rule needs decrypted requests.
    #[must_use]
    pub fn requires_inspection(&self) -> bool {
        self.request_rules().any(RequestRule::requires_inspection)
    }

    /// Return sorted, lowercased hosts whose rules need request-level inspection.
    #[must_use]
    pub fn intercepted_hosts(&self) -> Vec<String> {
        sorted_hosts(
            self.rules
                .iter()
                .filter(|host| host.rules.iter().any(RequestRule::requires_inspection))
                .map(|host| &host.host),
        )
    }

    /// Return sorted, lowercased hosts that appear in any rule.
    #[must_use]
    pub fn allowed_hosts(&self) -> Vec<String> {
        sorted_hosts(self.rules.iter().map(|host| &host.host))
    }

    /// Return a secret-redacted representation safe for persistence and API responses.
    #[must_use]
    pub fn redacted(&self) -> RedactedNetworkPolicy {
        if self.subnets.is_empty() {
            match self.mode {
                NetworkPolicyMode::AllowAll => {
                    return RedactedNetworkPolicy {
                        mode: RedactedNetworkPolicyMode::AllowAll,
                        ..RedactedNetworkPolicy::default()
                    };
                }
                NetworkPolicyMode::DenyAll => {
                    return RedactedNetworkPolicy {
                        mode: RedactedNetworkPolicyMode::DenyAll,
                        ..RedactedNetworkPolicy::default()
                    };
                }
                NetworkPolicyMode::AllowList => {}
            }
        }

        let allowed_domains = match self.mode {
            NetworkPolicyMode::AllowAll => vec!["*".to_string()],
            NetworkPolicyMode::DenyAll => Vec::new(),
            NetworkPolicyMode::AllowList => self.allowed_hosts(),
        };

        let mut injection_rules = Vec::new();
        let mut forward_rules = Vec::new();
        for host in &self.rules {
            let host_has_special_rules = host.rules.iter().any(|rule| {
                !rule.transform.is_empty() || rule.forward_url.is_some() || rule.match_.is_some()
            });
            for rule in &host.rules {
                let redacted_match = rule
                    .match_
                    .as_ref()
                    .and_then(RedactedMatchCondition::from_match);
                if !rule.transform.is_empty()
                    || (rule.forward_url.is_none()
                        && (redacted_match.is_some() || host_has_special_rules))
                {
                    let header_names = rule
                        .transform
                        .iter()
                        .map(|transform| transform.name.clone())
                        .collect();
                    injection_rules.push(RedactedInjectionRule {
                        domain: host.host.clone(),
                        header_names,
                        match_: redacted_match.clone(),
                    });
                }
                if let Some(forward_url) = rule.forward_url.as_deref() {
                    forward_rules.push(RedactedForwardRule {
                        domain: host.host.clone(),
                        forward_url: redact_forward_url(forward_url),
                        match_: redacted_match,
                    });
                }
            }
        }

        RedactedNetworkPolicy {
            mode: RedactedNetworkPolicyMode::Custom,
            allowed_domains,
            allowed_cidrs: self.subnets.allow.clone(),
            denied_cidrs: self.subnets.deny.clone(),
            injection_rules,
            forward_rules,
        }
    }

    /// Check the mode, host rules, methods, header names, CIDRs, and forward URLs.
    pub fn validate(&self) -> SandboxResult<()> {
        let mode_error = match self.mode {
            NetworkPolicyMode::AllowAll if !self.rules.is_empty() => {
                Some("allow-all policy cannot carry host rules")
            }
            NetworkPolicyMode::DenyAll if !self.rules.is_empty() => {
                Some("deny-all policy cannot carry host rules")
            }
            NetworkPolicyMode::AllowList
                if self.rules.is_empty() && self.subnets.allow.is_empty() =>
            {
                Some("allow-list policy requires at least one host or allowed subnet")
            }
            NetworkPolicyMode::AllowAll
            | NetworkPolicyMode::DenyAll
            | NetworkPolicyMode::AllowList => None,
        };
        if let Some(message) = mode_error {
            return Err(invalid(message));
        }
        self.rules.iter().try_for_each(HostRule::validate)?;
        reject_duplicate_hosts(&self.rules)?;
        self.subnets.validate()
    }

    fn request_rules(&self) -> impl Iterator<Item = &RequestRule> {
        self.rules.iter().flat_map(|host| host.rules.iter())
    }
}

impl fmt::Debug for NetworkPolicy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "NetworkPolicy{{mode={:?} rules={:?} subnets={:?}}}",
            self.mode, self.rules, self.subnets
        )
    }
}

/// Request rules for one host.
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostRule {
    /// Host pattern such as `api.example.com`, `*.example.com`, or `*`.
    pub host: String,
    /// Request rules for this host; empty means the host is allowed without inspection.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<RequestRule>,
}

impl HostRule {
    fn validate(&self) -> SandboxResult<()> {
        normalize_host_pattern(&self.host).map(|_| ())?;
        self.rules.iter().try_for_each(RequestRule::validate)
    }
}

impl fmt::Debug for HostRule {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "HostRule{{host={} rules={:?}}}",
            self.host, self.rules
        )
    }
}

/// One request-level rule for a host.
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestRule {
    /// Request condition; absent means every request to the host matches.
    #[serde(default, skip_serializing_if = "Option::is_none", rename = "match")]
    pub match_: Option<MatchCondition>,
    /// Header transforms applied to matching requests, in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub transform: Vec<HeaderTransform>,
    /// Upstream HTTPS URL that matching requests are forwarded to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forward_url: Option<String>,
}

impl RequestRule {
    fn requires_inspection(&self) -> bool {
        self.match_.is_some() || !self.transform.is_empty() || self.forward_url.is_some()
    }

    fn validate(&self) -> SandboxResult<()> {
        if let Some(condition) = &self.match_ {
            condition.validate()?;
        }
        self.transform
            .iter()
            .try_for_each(HeaderTransform::validate)?;
        self.forward_url
            .as_deref()
            .map_or(Ok(()), validate_forward_url)
    }
}

impl fmt::Debug for RequestRule {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let forward = self.forward_url.as_ref().map(|_| REDACTED);
        write!(
            formatter,
            "RequestRule{{match={:?} transform={:?} forward_url={forward:?}}}",
            self.match_, self.transform
        )
    }
}

/// Conditions a request must meet for a rule to apply.
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MatchCondition {
    /// HTTP methods, uppercased; empty matches any method.
    #[serde(default, skip_serializing_if = "Vec::is_empty", rename = "method")]
    pub method: Vec<String>,
    /// Path condition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<PathMatch>,
    /// Query parameters that must be present with exact values.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub query_string: Vec<QueryParamMatch>,
    /// Request headers that must be present with exact values.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
}

impl MatchCondition {
    fn validate(&self) -> SandboxResult<()> {
        self.method
            .iter()
            .try_for_each(|method| validate_method(method))?;
        if let Some(path) = &self.path {
            path.validate()?;
        }
        self.headers
            .keys()
            .try_for_each(|name| validate_header_name(name))
    }
}

impl fmt::Debug for MatchCondition {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "MatchCondition{{method={:?} path={:?} query={:?} headers={:?}}}",
            self.method,
            self.path,
            self.query_string,
            self.headers.keys().collect::<Vec<_>>()
        )
    }
}

/// Path condition where exactly one of `exact`, `prefix`, or `regex` is set.
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathMatch {
    /// Path must equal this value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exact: Option<String>,
    /// Path must start with this value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    /// Path must match this RE2 regular expression.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub regex: Option<String>,
}

impl PathMatch {
    fn validate(&self) -> SandboxResult<()> {
        let forms = usize::from(self.exact.is_some())
            + usize::from(self.prefix.is_some())
            + usize::from(self.regex.is_some());
        if forms != 1 {
            return Err(SandboxError::invalid_request(
                "path match must set exactly one of exact, prefix, or regex",
            ));
        }
        for variant in [&self.exact, &self.prefix, &self.regex]
            .into_iter()
            .flatten()
        {
            if variant.is_empty() {
                return Err(SandboxError::invalid_request(
                    "path match variants must not be empty",
                ));
            }
        }
        self.regex.as_deref().map_or(Ok(()), |regex| {
            if regex.len() > MAX_REGEX_BYTES {
                return Err(SandboxError::invalid_request(format!(
                    "regex must be at most {MAX_REGEX_BYTES} bytes"
                )));
            }
            Ok(())
        })
    }
}

impl fmt::Debug for PathMatch {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let regex = self.regex.as_ref().map(|_| REDACTED);
        write!(
            formatter,
            "PathMatch{{exact={:?} prefix={:?} regex={regex:?}}}",
            self.exact, self.prefix
        )
    }
}

/// One required query parameter.
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QueryParamMatch {
    /// Query parameter name.
    pub key: String,
    /// Expected query parameter value.
    pub value: String,
}

impl fmt::Debug for QueryParamMatch {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "QueryParamMatch{{key={} value={REDACTED}}}",
            self.key
        )
    }
}

/// One header edit; an absent or empty value removes the header.
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeaderTransform {
    /// Header name to set or remove.
    pub name: String,
    /// Replacement value; absent or empty removes the header.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

impl HeaderTransform {
    fn new(name: &str, value: Option<&str>) -> SandboxResult<Self> {
        validate_header_name(name)?;
        Ok(Self {
            name: name.to_string(),
            value: value.filter(|value| !value.is_empty()).map(str::to_string),
        })
    }

    fn validate(&self) -> SandboxResult<()> {
        validate_header_name(&self.name)
    }
}

impl fmt::Debug for HeaderTransform {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let value = self.value.as_ref().map(|_| REDACTED);
        write!(
            formatter,
            "HeaderTransform{{name={} value={value:?}}}",
            self.name
        )
    }
}

/// CIDR allow and deny lists for destination addresses.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubnetPolicy {
    /// CIDR ranges to allow.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<String>,
    /// CIDR ranges to deny.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deny: Vec<String>,
}

impl SubnetPolicy {
    /// Return whether neither the allow nor the deny list has entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.allow.is_empty() && self.deny.is_empty()
    }

    fn validate(&self) -> SandboxResult<()> {
        self.allow
            .iter()
            .chain(&self.deny)
            .try_for_each(|cidr| validate_cidr(cidr))
    }
}

fn sorted_hosts<'a>(hosts: impl Iterator<Item = &'a String>) -> Vec<String> {
    let mut hosts: Vec<String> = hosts.map(|host| host.to_ascii_lowercase()).collect();
    hosts.sort();
    hosts.dedup();
    hosts
}

fn invalid(message: impl Into<String>) -> SandboxError {
    SandboxError::invalid_request(message)
}

enum ParseError {
    Invalid(String),
    Unsupported(&'static str),
}

impl From<&str> for ParseError {
    fn from(message: &str) -> Self {
        Self::Invalid(message.to_string())
    }
}

impl From<String> for ParseError {
    fn from(message: String) -> Self {
        Self::Invalid(message)
    }
}

type ParseResult<T> = Result<T, ParseError>;

fn validate_sdk_value_bounds(value: &Value) -> SandboxResult<()> {
    if !value.is_object() {
        return Err(invalid("network policy must be a JSON object"));
    }
    let mut nodes = 0;
    validate_value_bounds(value, 1, &mut nodes)
}

fn validate_value_bounds(value: &Value, depth: usize, nodes: &mut usize) -> SandboxResult<()> {
    if depth > MAX_POLICY_DEPTH {
        return Err(invalid("network policy is nested too deeply"));
    }
    *nodes += 1;
    if *nodes > MAX_POLICY_NODES {
        return Err(invalid("network policy has too many JSON nodes"));
    }
    match value {
        Value::String(text) => validate_text_bounds(text),
        Value::Array(items) => items
            .iter()
            .try_for_each(|item| validate_value_bounds(item, depth + 1, nodes)),
        Value::Object(map) => map.iter().try_for_each(|(key, item)| {
            validate_text_bounds(key)?;
            validate_value_bounds(item, depth + 1, nodes)
        }),
        _ => Ok(()),
    }
}

fn validate_text_bounds(text: &str) -> SandboxResult<()> {
    if text.len() > MAX_POLICY_STRING_BYTES {
        return Err(invalid("network policy string is too long"));
    }
    Ok(())
}

fn policy(value: &Value) -> ParseResult<NetworkPolicy> {
    let map = object(value)?;
    reject_unknown_fields(map, &["mode", "allow", "subnets"])?;
    let rules = sort_host_rules(optional(map.get("allow"), allow)?.unwrap_or_default());
    let subnets = optional(map.get("subnets"), subnets)?.unwrap_or_default();
    let mode = optional(map.get("mode"), mode)?.unwrap_or(
        if rules.is_empty() && subnets.allow.is_empty() {
            NetworkPolicyMode::DenyAll
        } else {
            NetworkPolicyMode::AllowList
        },
    );
    let policy = NetworkPolicy {
        mode,
        rules,
        subnets,
    };
    policy.validate().map_err(|error| error.to_string())?;
    Ok(policy)
}

fn object(value: &Value) -> ParseResult<&Map<String, Value>> {
    match value {
        Value::Object(map) => Ok(map),
        _ => Err("expected object".into()),
    }
}

fn array<T>(value: &Value, parse: fn(&Value) -> ParseResult<T>) -> ParseResult<Vec<T>> {
    match value {
        Value::Array(items) => items.iter().map(parse).collect(),
        _ => Err("expected array".into()),
    }
}

fn text(value: &Value) -> ParseResult<String> {
    match value {
        Value::String(text) => Ok(text.clone()),
        _ => Err("expected string".into()),
    }
}

fn optional<T>(
    value: Option<&Value>,
    parse: fn(&Value) -> ParseResult<T>,
) -> ParseResult<Option<T>> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(value) => parse(value).map(Some),
    }
}

fn required<T>(
    map: &Map<String, Value>,
    name: &str,
    parse: fn(&Value) -> ParseResult<T>,
) -> ParseResult<T> {
    parse(
        map.get(name)
            .ok_or_else(|| format!("missing field `{name}`"))?,
    )
}

fn reject_unknown_fields(map: &Map<String, Value>, allowed: &[&str]) -> ParseResult<()> {
    if map.keys().all(|key| allowed.contains(&key.as_str())) {
        Ok(())
    } else {
        Err("unknown field".into())
    }
}

fn alias_field<'a>(
    map: &'a Map<String, Value>,
    name: &str,
    alias: &str,
) -> ParseResult<Option<&'a Value>> {
    match (map.get(name), map.get(alias)) {
        (Some(_), Some(_)) => Err(format!("duplicate field `{name}`").into()),
        (value, None) | (None, value) => Ok(value),
    }
}

fn mode(value: &Value) -> ParseResult<NetworkPolicyMode> {
    match value.as_str() {
        Some("allow-all") => Ok(NetworkPolicyMode::AllowAll),
        Some("deny-all") => Ok(NetworkPolicyMode::DenyAll),
        Some("allow-list") => Ok(NetworkPolicyMode::AllowList),
        _ => Err("mode must be allow-all, deny-all, or allow-list".into()),
    }
}

fn allow(value: &Value) -> ParseResult<Vec<HostRule>> {
    let host_rule = |host: &str, rules| -> ParseResult<HostRule> {
        Ok(HostRule {
            host: normalize_host_pattern(host).map_err(|error| error.to_string())?,
            rules,
        })
    };
    match value {
        Value::Array(_) => array(value, text)?
            .iter()
            .map(|host| host_rule(host, Vec::new()))
            .collect(),
        Value::Object(map) => map
            .iter()
            .map(|(host, rules)| {
                host_rule(
                    host,
                    optional(Some(rules), request_rules)?.unwrap_or_default(),
                )
            })
            .collect(),
        _ => Err("allow must be an array of hosts or an object of host rules".into()),
    }
}

fn request_rules(value: &Value) -> ParseResult<Vec<RequestRule>> {
    array(value, request_rule)
}

fn request_rule(value: &Value) -> ParseResult<RequestRule> {
    let map = object(value)?;
    reject_unknown_fields(
        map,
        &[
            "match",
            "transform",
            "forwardURL",
            "forward_url",
            "response",
        ],
    )?;
    if map.get("response").is_some_and(|value| !value.is_null()) {
        return Err(ParseError::Unsupported("network_policy_direct_response"));
    }
    Ok(RequestRule {
        match_: optional(map.get("match"), match_condition)?,
        transform: optional(map.get("transform"), transforms)?.unwrap_or_default(),
        forward_url: optional(alias_field(map, "forwardURL", "forward_url")?, text)?,
    })
}

fn match_condition(value: &Value) -> ParseResult<MatchCondition> {
    let map = object(value)?;
    reject_unknown_fields(
        map,
        &["method", "path", "queryString", "query_string", "headers"],
    )?;
    Ok(MatchCondition {
        method: map
            .get("method")
            .map(methods)
            .transpose()?
            .unwrap_or_default(),
        path: optional(map.get("path"), path)?,
        query_string: optional(
            alias_field(map, "queryString", "query_string")?,
            query_string,
        )?
        .unwrap_or_default(),
        headers: optional(map.get("headers"), match_headers)?.unwrap_or_default(),
    })
}

fn methods(value: &Value) -> ParseResult<Vec<String>> {
    let methods = match value {
        Value::String(_) => vec![text(value)?],
        Value::Array(_) => array(value, text)?,
        _ => return Err("method must be a string or an array of strings".into()),
    };
    if methods.is_empty() || methods.iter().any(|method| method.trim().is_empty()) {
        return Err("method must not be empty".into());
    }
    Ok(methods
        .into_iter()
        .map(|method| method.trim().to_ascii_uppercase())
        .collect())
}

fn path(value: &Value) -> ParseResult<PathMatch> {
    match value {
        Value::String(_) => Ok(PathMatch {
            exact: Some(text(value)?),
            prefix: None,
            regex: None,
        }),
        Value::Object(map) => {
            reject_unknown_fields(map, &["exact", "prefix", "startsWith", "regex"])?;
            Ok(PathMatch {
                exact: optional(map.get("exact"), text)?,
                prefix: optional(alias_field(map, "prefix", "startsWith")?, text)?,
                regex: optional(map.get("regex"), text)?,
            })
        }
        _ => Err("path must be a string or an object".into()),
    }
}

fn query_string(value: &Value) -> ParseResult<Vec<QueryParamMatch>> {
    match value {
        Value::Array(_) => array(value, query_term),
        Value::Object(map) => map
            .iter()
            .map(|(key, value)| {
                Ok(QueryParamMatch {
                    key: key.clone(),
                    value: sdk_text(value)?,
                })
            })
            .collect(),
        _ => Err("queryString must be an array of terms or an object".into()),
    }
}

fn query_term(value: &Value) -> ParseResult<QueryParamMatch> {
    let (key, value) = key_value_term(value)?;
    Ok(QueryParamMatch { key, value })
}

fn match_headers(value: &Value) -> ParseResult<BTreeMap<String, String>> {
    match value {
        Value::Object(_) => string_map(value),
        Value::Array(_) => {
            let mut headers = BTreeMap::new();
            let mut seen = BTreeSet::new();
            for (key, value) in array(value, key_value_term)? {
                let lowered = key.to_ascii_lowercase();
                if !seen.insert(lowered) {
                    return Err("duplicate match header".into());
                }
                headers.insert(key, value);
            }
            Ok(headers)
        }
        _ => Err("headers must be an array of terms or an object".into()),
    }
}

fn key_value_term(value: &Value) -> ParseResult<(String, String)> {
    let map = object(value)?;
    reject_unknown_fields(map, &["key", "value"])?;
    let key = match map.get("key") {
        None | Some(Value::Null) => return Err(ParseError::Unsupported("network_policy_matcher")),
        Some(key) => sdk_text(key)?,
    };
    let value = match map.get("value") {
        None | Some(Value::Null) => return Err(ParseError::Unsupported("network_policy_matcher")),
        Some(value) => sdk_text(value)?,
    };
    Ok((key, value))
}

fn sdk_text(value: &Value) -> ParseResult<String> {
    match value {
        Value::String(_) => text(value),
        Value::Object(map) => {
            reject_unknown_fields(map, &["exact", "startsWith", "regex"])?;
            let has_starts_with = map.get("startsWith").is_some_and(|value| !value.is_null());
            let has_regex = map.get("regex").is_some_and(|value| !value.is_null());
            if has_starts_with || has_regex {
                return Err(ParseError::Unsupported("network_policy_matcher"));
            }
            required(map, "exact", text)
        }
        _ => Err("expected a string or an object with exact".into()),
    }
}

fn string_map(value: &Value) -> ParseResult<BTreeMap<String, String>> {
    object(value)?
        .iter()
        .map(|(name, item)| Ok((name.clone(), text(item)?)))
        .collect()
}

fn transforms(value: &Value) -> ParseResult<Vec<HeaderTransform>> {
    Ok(array(value, transform)?.into_iter().flatten().collect())
}

fn transform(value: &Value) -> ParseResult<Vec<HeaderTransform>> {
    let map = object(value)?;
    if map.contains_key("headers") {
        reject_unknown_fields(map, &["headers"])?;
        return required(map, "headers", string_map)?
            .into_iter()
            .map(|(name, value)| {
                HeaderTransform::new(&name, Some(&value))
                    .map_err(|error| ParseError::from(error.to_string()))
            })
            .collect();
    }
    reject_unknown_fields(map, &["name", "value"])?;
    Ok(vec![HeaderTransform {
        name: required(map, "name", text)?,
        value: optional(map.get("value"), text)?.filter(|value| !value.is_empty()),
    }])
}

fn subnets(value: &Value) -> ParseResult<SubnetPolicy> {
    match value {
        Value::Array(_) => Ok(SubnetPolicy {
            allow: array(value, text)?,
            deny: Vec::new(),
        }),
        Value::Object(map) => {
            reject_unknown_fields(map, &["allow", "deny"])?;
            Ok(SubnetPolicy {
                allow: cidr_list(map, "allow")?,
                deny: cidr_list(map, "deny")?,
            })
        }
        _ => Err("subnets must be an array or an object".into()),
    }
}

fn cidr_list(map: &Map<String, Value>, name: &str) -> ParseResult<Vec<String>> {
    match map.get(name) {
        None => Ok(Vec::new()),
        Some(value) => array(value, text),
    }
}

fn sort_host_rules(rules: Vec<HostRule>) -> Vec<HostRule> {
    let mut rules = rules;
    rules.sort_by(|left, right| {
        host_priority(&left.host)
            .cmp(&host_priority(&right.host))
            .then_with(|| left.host.cmp(&right.host))
    });
    rules
}

fn host_priority(host: &str) -> (u8, Reverse<usize>) {
    if host == "*" {
        return (2, Reverse(0));
    }
    match host.strip_prefix("*.") {
        Some(suffix) => (1, Reverse(suffix.len())),
        None => (0, Reverse(0)),
    }
}

fn reject_duplicate_hosts(rules: &[HostRule]) -> SandboxResult<()> {
    let mut seen = BTreeSet::new();
    for rule in rules {
        let host = normalize_host_pattern(&rule.host)?;
        if !seen.insert(host.clone()) {
            return Err(invalid(format!("duplicate host rule {host:?}")));
        }
    }
    Ok(())
}

/// Normalize a host pattern to its canonical lowercase form, rejecting invalid patterns.
pub fn normalize_host_pattern(pattern: &str) -> SandboxResult<String> {
    let pattern = pattern.trim().to_ascii_lowercase();
    if pattern == "*" {
        return Ok(pattern);
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        return normalize_host(suffix).map(|suffix| format!("*.{suffix}"));
    }
    if pattern.contains('*') {
        return Err(invalid(format!("invalid wildcard host {pattern:?}")));
    }
    normalize_host(&pattern)
}

fn normalize_host(host: &str) -> SandboxResult<String> {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return Err(invalid("host is empty"));
    }
    if host
        .bytes()
        .any(|byte| matches!(byte, b' ' | b'/' | b'\\' | b'\t' | b'\r' | b'\n'))
    {
        return Err(invalid(format!(
            "host {host:?} contains an invalid character"
        )));
    }
    if host.parse::<IpAddr>().is_ok() {
        return Ok(host);
    }
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        {
            return Err(invalid(format!(
                "host {host:?} contains an invalid DNS label"
            )));
        }
    }
    Ok(host)
}

fn validate_method(method: &str) -> SandboxResult<()> {
    if method.is_empty() || !method.bytes().all(is_token_byte) {
        return Err(invalid(format!("invalid match method {method:?}")));
    }
    Ok(())
}

fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || TOKEN_PUNCTUATION.contains(&byte)
}

fn validate_header_name(name: &str) -> SandboxResult<()> {
    let valid = !name.is_empty() && name.bytes().all(is_token_byte);
    if valid {
        Ok(())
    } else {
        Err(invalid(format!("invalid header name {name:?}")))
    }
}

fn validate_cidr(cidr: &str) -> SandboxResult<()> {
    let invalid_cidr = || invalid(format!("invalid CIDR {cidr:?}"));
    let (address, prefix) = cidr.split_once('/').ok_or_else(invalid_cidr)?;
    let max_prefix = match address.parse::<IpAddr>().map_err(|_| invalid_cidr())? {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    if prefix.is_empty()
        || !prefix.bytes().all(|byte| byte.is_ascii_digit())
        || (prefix.len() > 1 && prefix.starts_with('0'))
    {
        return Err(invalid_cidr());
    }
    if prefix
        .parse::<u8>()
        .is_ok_and(|length| length <= max_prefix)
    {
        Ok(())
    } else {
        Err(invalid_cidr())
    }
}

fn validate_forward_url(url: &str) -> SandboxResult<()> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| invalid("forward URL must use https://"))?;
    if url.contains('#') {
        return Err(invalid("forward URL must not contain a fragment"));
    }
    if url
        .bytes()
        .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control())
    {
        return Err(invalid("forward URL must not contain whitespace"));
    }
    let authority = rest.split(['/', '?']).next().unwrap_or_default();
    if authority.contains('@') {
        return Err(invalid("forward URL must not contain userinfo"));
    }
    if let Some(bracketed) = authority.strip_prefix('[') {
        let (host, remainder) = bracketed
            .split_once(']')
            .ok_or_else(|| invalid("forward URL must close the IPv6 host bracket"))?;
        host.parse::<Ipv6Addr>()
            .map_err(|_| invalid("forward URL must carry a valid IPv6 host"))?;
        match remainder.strip_prefix(':') {
            Some(port) => validate_forward_port_number(port)?,
            None if remainder.is_empty() => {}
            None => return Err(invalid("forward URL must not carry an invalid port")),
        }
    } else {
        let (host, port) = authority
            .split_once(':')
            .map_or((authority, None), |(host, port)| (host, Some(port)));
        if let Some(port) = port {
            validate_forward_port_number(port)?;
        }
        normalize_host(host)?;
    }
    Ok(())
}

fn validate_forward_port_number(port: &str) -> SandboxResult<()> {
    if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid("forward URL port must be a number"));
    }
    match port.parse::<u16>() {
        Ok(port) if port > 0 => Ok(()),
        _ => Err(invalid("forward URL port must be between 1 and 65535")),
    }
}

/// Wire mode for a secret-redacted network policy summary.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub enum RedactedNetworkPolicyMode {
    /// Allow all outbound traffic.
    #[serde(rename = "allow-all")]
    AllowAll,
    /// Deny all outbound traffic.
    #[default]
    #[serde(rename = "deny-all")]
    DenyAll,
    /// Custom allowlist, subnet, injection, or forwarding rules.
    #[serde(rename = "custom")]
    Custom,
}

/// Secret-redacted outbound network policy safe for persistence and API responses.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RedactedNetworkPolicy {
    /// Policy mode (`allow-all`, `deny-all`, or `custom`).
    pub mode: RedactedNetworkPolicyMode,
    /// Allowed domain patterns (`*` for subnet-bearing allow-all policies).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_domains: Vec<String>,
    /// Allowed destination CIDRs.
    #[serde(
        default,
        rename = "allowedCIDRs",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub allowed_cidrs: Vec<String>,
    /// Denied destination CIDRs.
    #[serde(default, rename = "deniedCIDRs", skip_serializing_if = "Vec::is_empty")]
    pub denied_cidrs: Vec<String>,
    /// Redacted header-injection or matcher-only rules (header values omitted).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub injection_rules: Vec<RedactedInjectionRule>,
    /// Redacted forwarding rules (URL paths/queries/userinfo stripped).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forward_rules: Vec<RedactedForwardRule>,
}

/// Secret-redacted header-injection or matcher-only rule.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RedactedInjectionRule {
    /// Host pattern matched by this rule.
    pub domain: String,
    /// Transformed header names (never values); may be empty for matcher-only rules.
    #[serde(default)]
    pub header_names: Vec<String>,
    /// Optional secret-redacted request match condition.
    #[serde(default, rename = "match", skip_serializing_if = "Option::is_none")]
    pub match_: Option<RedactedMatchCondition>,
}

/// Secret-redacted forwarding rule.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RedactedForwardRule {
    /// Host pattern matched by this rule.
    pub domain: String,
    /// Forwarding destination origin with path, query, and userinfo stripped.
    #[serde(rename = "forwardURL")]
    pub forward_url: String,
    /// Optional secret-redacted request match condition.
    #[serde(default, rename = "match", skip_serializing_if = "Option::is_none")]
    pub match_: Option<RedactedMatchCondition>,
}

/// Secret-redacted request match condition (omits header and query values).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RedactedMatchCondition {
    /// Allowed HTTP methods.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub method: Vec<String>,
    /// Path matcher.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<RedactedPathMatch>,
    /// Matched query parameter keys (values omitted).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub query_string: Vec<RedactedKeyMatch>,
    /// Matched header keys (values omitted).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub headers: Vec<RedactedKeyMatch>,
}

impl RedactedMatchCondition {
    fn from_match(condition: &MatchCondition) -> Option<Self> {
        let path = condition.path.as_ref().and_then(|path| {
            if let Some(exact) = &path.exact {
                Some(RedactedPathMatch::Exact {
                    exact: exact.clone(),
                })
            } else if let Some(prefix) = &path.prefix {
                Some(RedactedPathMatch::StartsWith {
                    starts_with: prefix.clone(),
                })
            } else {
                path.regex.as_ref().map(|regex| RedactedPathMatch::Regex {
                    regex: regex.clone(),
                })
            }
        });
        let query_string: Vec<RedactedKeyMatch> = condition
            .query_string
            .iter()
            .map(|entry| RedactedKeyMatch {
                key: RedactedExactString {
                    exact: entry.key.clone(),
                },
            })
            .collect();
        let headers: Vec<RedactedKeyMatch> = condition
            .headers
            .keys()
            .map(|key| RedactedKeyMatch {
                key: RedactedExactString { exact: key.clone() },
            })
            .collect();
        let redacted = Self {
            method: condition.method.clone(),
            path,
            query_string,
            headers,
        };
        (!redacted.method.is_empty()
            || redacted.path.is_some()
            || !redacted.query_string.is_empty()
            || !redacted.headers.is_empty())
        .then_some(redacted)
    }
}

/// Redacted path matcher serialized using the SDK 5.x field names.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RedactedPathMatch {
    /// Exact path match.
    Exact {
        /// Exact path string.
        exact: String,
    },
    /// Prefix path match.
    StartsWith {
        /// Path prefix string.
        #[serde(rename = "startsWith")]
        starts_with: String,
    },
    /// Regex path match.
    Regex {
        /// Regular expression pattern.
        regex: String,
    },
}

/// Key-only matcher entry for redacted query-string and header matchers.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RedactedKeyMatch {
    /// Exact key matcher.
    pub key: RedactedExactString,
}

/// Exact string matcher wrapper.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RedactedExactString {
    /// Exact string value.
    pub exact: String,
}

fn redact_forward_url(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.to_string();
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host_port)| host_port);
    if authority.contains('@')
        || url.contains(['?', '#'])
        || rest.find('/').is_some_and(|start| &rest[start..] != "/")
    {
        format!("{scheme}://{host_port}")
    } else {
        url.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn parse(value: &Value) -> NetworkPolicy {
        NetworkPolicy::parse_sdk_value(value).unwrap()
    }

    fn rejected(value: &Value) -> SandboxError {
        NetworkPolicy::parse_sdk_value(value).unwrap_err()
    }

    #[test]
    fn parses_gateway_policy_and_serializes_canonical_go_wire_format() {
        let policy = parse(&json!({
            "mode": "allow-list",
            "allow": {
                "gateway.example.com": [{
                    "match": {"path": {"regex": "^/v1/.*$"}},
                    "transform": [{"headers": {"authorization": "Bearer gateway-token"}}]
                }],
                "api.github.com": [{
                    "match": {"method": ["get"], "path": {"prefix": "/repos/"}},
                    "transform": [{"headers": {"authorization": "Bearer github-token"}}]
                }],
                "api.vercel.com": [{
                    "transform": [{"headers": {"authorization": "Bearer vercel-token"}}]
                }],
                "github.com": [{
                    "match": {
                        "path": {"regex": "^/(login|session)$"},
                        "queryString": [{"key": {"exact": "op"}, "value": {"exact": "Board"}}]
                    },
                    "transform": [{"headers": {"authorization": ""}}]
                }]
            },
            "subnets": {"allow": ["10.0.0.0/8"], "deny": ["169.254.0.0/16"]}
        }));

        assert_eq!(policy.mode, NetworkPolicyMode::AllowList);
        assert_eq!(
            policy.allowed_hosts(),
            vec![
                "api.github.com",
                "api.vercel.com",
                "gateway.example.com",
                "github.com"
            ]
        );
        assert!(policy.requires_inspection());
        assert!(policy.has_secrets());
        assert_eq!(
            policy.demands(),
            NetworkPolicyDemands {
                transforms: true,
                request_matching: true,
                forwarding: false,
                subnets: true,
            }
        );
        assert_eq!(
            serde_json::to_string(&policy).unwrap(),
            r#"{"mode":"allow_list","rules":[{"host":"api.github.com","rules":[{"match":{"method":["GET"],"path":{"prefix":"/repos/"}},"transform":[{"name":"authorization","value":"Bearer github-token"}]}]},{"host":"api.vercel.com","rules":[{"transform":[{"name":"authorization","value":"Bearer vercel-token"}]}]},{"host":"gateway.example.com","rules":[{"match":{"path":{"regex":"^/v1/.*$"}},"transform":[{"name":"authorization","value":"Bearer gateway-token"}]}]},{"host":"github.com","rules":[{"match":{"path":{"regex":"^/(login|session)$"},"query_string":[{"key":"op","value":"Board"}]},"transform":[{"name":"authorization"}]}]}],"subnets":{"allow":["10.0.0.0/8"],"deny":["169.254.0.0/16"]}}"#
        );
    }

    #[test]
    fn serializes_forward_and_header_shapes_canonically() {
        let policy = parse(&json!({
            "allow": {"api.github.com": [{
                "match": {
                    "method": "get",
                    "path": "/repos",
                    "queryString": {"op": "Board"},
                    "headers": {"X-A": "1"}
                },
                "transform": [{"name": "x-trace", "value": "on"}, {"headers": {"x-debug": ""}}],
                "forwardURL": "https://proxy.example.test"
            }]}
        }));

        assert_eq!(
            serde_json::to_string(&policy).unwrap(),
            r#"{"mode":"allow_list","rules":[{"host":"api.github.com","rules":[{"match":{"method":["GET"],"path":{"exact":"/repos"},"query_string":[{"key":"op","value":"Board"}],"headers":{"X-A":"1"}},"transform":[{"name":"x-trace","value":"on"},{"name":"x-debug"}],"forward_url":"https://proxy.example.test"}]}]}"#
        );
        assert!(matches!(
            policy.demands(),
            NetworkPolicyDemands {
                forwarding: true,
                ..
            }
        ));
    }

    #[test]
    fn orders_rules_by_specificity() {
        let policy = parse(&json!({
            "allow": {
                "*": [],
                "*.github.com": [],
                "*.api.github.com": [],
                "api.github.com": []
            }
        }));

        assert_eq!(
            policy
                .rules
                .iter()
                .map(|rule| rule.host.as_str())
                .collect::<Vec<_>>(),
            vec!["api.github.com", "*.api.github.com", "*.github.com", "*"]
        );
    }

    #[test]
    fn rejects_unknown_keys_fail_closed() {
        for case in [
            json!({"mode": "allow-lst", "allow": ["example.com"]}),
            json!({"allow": ["example.com"], "bogus": true}),
            json!({"allow": {"example.com": [{"match": {"method": ["GET"], "bogus": 1}}]}}),
            json!({"allow": {"example.com": [{"match": {"path": {"exact": "/a", "bogus": "/b"}}}]}}),
            json!({"allow": {"example.com": [{"match": {"queryString": [{"key": "a", "bogus": "b"}]}}]}}),
            json!({"allow": {"example.com": [{"transform": [{"headers": {"a": "b"}, "bogus": 1}]}]}}),
            json!({"allow": {"example.com": [{"transform": [{"name": "a", "value": "b", "bogus": 1}]}]}}),
            json!({"allow": {"example.com": [{"bogus": true}]}}),
            json!({"subnets": {"allow": ["10.0.0.0/8"], "bogus": []}}),
        ] {
            assert!(
                matches!(rejected(&case), SandboxError::InvalidRequest { .. }),
                "{case} should be rejected"
            );
        }
    }

    #[test]
    fn rejects_empty_explicit_methods() {
        for method in [json!(" "), json!(["GET", " "]), json!([]), json!(null)] {
            let case = json!({"allow": {"example.com": [{"match": {"method": method}}]}});
            assert!(matches!(
                rejected(&case),
                SandboxError::InvalidRequest { .. }
            ));
        }
        let policy = parse(&json!({"allow": {"example.com": [{"match": {}}]}}));
        assert!(policy.rules[0].rules[0]
            .match_
            .as_ref()
            .unwrap()
            .method
            .is_empty());
    }

    #[test]
    fn rejects_empty_path_variants_and_ambiguous_paths() {
        for case in [
            json!({"allow": {"example.com": [{"match": {"path": {"exact": ""}}}]}}),
            json!({"allow": {"example.com": [{"match": {"path": {"prefix": ""}}}]}}),
            json!({"allow": {"example.com": [{"match": {"path": {"regex": ""}}}]}}),
            json!({"allow": {"example.com": [{"match": {"path": {"exact": "/a", "prefix": "/b"}}}]}}),
        ] {
            assert!(matches!(
                rejected(&case),
                SandboxError::InvalidRequest { .. }
            ));
        }
    }

    #[test]
    fn rejects_allow_all_with_rules_and_accepts_allow_all_with_subnets() {
        assert!(matches!(
            rejected(&json!({
                "mode": "allow-all",
                "allow": {"api.vercel.com": [{"transform": [{"headers": {"a": "b"}}]}]}
            })),
            SandboxError::InvalidRequest { .. }
        ));

        let policy = parse(&json!({
            "mode": "allow-all",
            "subnets": {"deny": ["169.254.0.0/16"]}
        }));
        assert_eq!(policy.mode, NetworkPolicyMode::AllowAll);
        assert!(policy.rules.is_empty());
        assert_eq!(policy.subnets.deny, vec!["169.254.0.0/16"]);
        assert!(policy.demands().subnets);
        assert!(!policy.requires_inspection());
    }

    #[test]
    fn rejects_duplicate_normalized_hosts() {
        for case in [
            json!({"allow": {"API.example.com": [], "api.example.com.": []}}),
            json!({"allow": ["api.example.com", "API.EXAMPLE.COM"]}),
        ] {
            let error = rejected(&case);
            assert!(
                error.to_string().contains("duplicate host rule"),
                "{case}: {error}"
            );
        }
    }

    #[test]
    fn derives_inspection_secrets_and_demands() {
        let passthrough = parse(&json!({"allow": ["Example.COM.", " *.example.org"]}));
        assert_eq!(
            passthrough.allowed_hosts(),
            vec!["*.example.org", "example.com"]
        );
        assert_eq!(passthrough.demands(), NetworkPolicyDemands::default());
        assert!(passthrough.intercepted_hosts().is_empty());
        assert!(!passthrough.requires_inspection());
        assert!(!passthrough.has_secrets());

        let strip_only = parse(&json!({
            "allow": {"strip.test": [{"transform": [{"headers": {"authorization": ""}}]}]}
        }));
        assert!(strip_only.has_transforms());
        assert!(strip_only.requires_inspection());
        assert!(!strip_only.has_secrets());
        assert_eq!(strip_only.intercepted_hosts(), vec!["strip.test"]);

        let forward_only = parse(&json!({
            "allow": {"a.test": [{"forward_url": "https://proxy.test"}]}
        }));
        assert!(forward_only.requires_inspection());
        assert!(!forward_only.has_secrets());
        assert!(forward_only.demands().forwarding);

        let match_only = parse(&json!({"allow": {"a.test": [{"match": {"method": "get"}}]}}));
        assert!(match_only.requires_inspection());
        assert!(!match_only.has_secrets());
        assert!(match_only.demands().request_matching);
    }

    #[test]
    fn classifies_potential_secrets_in_policy_fields() {
        for rule in [
            json!({"forwardURL": "https://proxy.test/?token=secret"}),
            json!({"forwardURL": "https://proxy.test/secret"}),
            json!({"match": {"headers": {"authorization": "secret"}}}),
            json!({"match": {"queryString": {"token": "secret"}}}),
            json!({"transform": [{"name": "authorization", "value": "secret"}]}),
        ] {
            let policy = parse(&json!({"allow": {"example.com": [rule]}}));
            assert!(policy.has_secrets());
        }
        let root =
            parse(&json!({"allow": {"example.com": [{"forwardURL": "https://proxy.test/"}]}}));
        assert!(!root.has_secrets());
    }

    #[test]
    fn rejects_invalid_values_before_reaching_the_helper() {
        for case in [
            json!({"subnets": {"allow": ["10.0.0.0/33"]}}),
            json!({"subnets": {"allow": ["10.0.0.0"]}}),
            json!({"subnets": {"deny": ["::/129"]}}),
            json!({"allow": {"example.com": [{"forwardURL": "http://proxy.test"}]}}),
            json!({"allow": {"example.com": [{"forwardURL": "https://user:pw@proxy.test"}]}}),
            json!({"allow": {"example.com": [{"forwardURL": "https://proxy.test/#frag"}]}}),
            json!({"allow": {"example.com": [{"match": {"path": {"regex": "x".repeat(2049)}}}]}}),
            json!({"allow": {"example.com": [{"match": {"headers": {"bad header": "x"}}}]}}),
            json!({"allow": {"example.com": [{"transform": [{"headers": {"x-a\r\nb": "x"}}]}]}}),
            json!({"allow": ["a..b"]}),
            json!({"allow": ["*example.com"]}),
        ] {
            assert!(
                matches!(rejected(&case), SandboxError::InvalidRequest { .. }),
                "{case} should be rejected"
            );
        }
    }

    #[test]
    fn rejects_bounds_duplicate_aliases_and_redacts_errors() {
        let mut nested = json!(1);
        for _ in 0..16 {
            nested = json!([nested]);
        }
        let hosts: Vec<String> = (0..5000).map(|i| format!("h{i}.example.test")).collect();
        let long_key = "k".repeat(16 * 1024 + 1);
        for (case, expected) in [
            (json!({"x": nested}), "nested too deeply"),
            (json!({"allow": hosts}), "too many JSON nodes"),
            (
                json!({"allow": ["a".repeat(16 * 1024 + 1)]}),
                "string is too long",
            ),
            (json!({"allow": {long_key: []}}), "string is too long"),
            (
                json!({"allow": {"a.test": [{"match": {"queryString": [], "query_string": []}}]}}),
                "duplicate field `queryString`",
            ),
            (
                json!({"allow": {"a.test": [{"forwardURL": "https://p.test", "forward_url": "https://q.test"}]}}),
                "duplicate field `forwardURL`",
            ),
            (json!([]), "must be a JSON object"),
            (json!({"mode": "super-secret-mode"}), "mode must be"),
        ] {
            let error = rejected(&case);
            assert!(
                matches!(error, SandboxError::InvalidRequest { .. }),
                "{case}: {error}"
            );
            assert!(error.to_string().contains(expected), "{error}");
            assert!(!error.to_string().contains("super-secret"), "{error}");
        }
        let at_depth_limit = json!({"x": (0..14).fold(json!(1), |value, _| json!([value]))});
        assert!(validate_sdk_value_bounds(&at_depth_limit).is_ok());
    }

    #[test]
    fn rejects_rules_that_contradict_the_policy_mode() {
        for case in [
            json!({"mode": "deny-all", "allow": ["api.example.com"]}),
            json!({"mode": "deny-all", "allow": {"api.example.com": []}}),
            json!({"mode": "allow-all", "allow": ["api.example.com"]}),
            json!({"mode": "allow-list", "allow": []}),
            json!({"mode": "allow-list"}),
            json!({"mode": "allow-list", "allow": {}}),
        ] {
            assert!(
                matches!(rejected(&case), SandboxError::InvalidRequest { .. }),
                "{case} should be rejected"
            );
        }

        for case in [json!({}), json!({"allow": {}})] {
            let policy = parse(&case);
            assert_eq!(policy.mode, NetworkPolicyMode::DenyAll);
            assert!(policy.rules.is_empty());
        }
    }

    #[test]
    fn validate_rejects_duplicate_hosts_in_directly_built_policies() {
        let policy = NetworkPolicy {
            mode: NetworkPolicyMode::AllowList,
            rules: vec![
                HostRule {
                    host: "API.example.com".to_string(),
                    rules: Vec::new(),
                },
                HostRule {
                    host: "api.example.com.".to_string(),
                    rules: Vec::new(),
                },
            ],
            subnets: SubnetPolicy::default(),
        };

        let error = policy.validate().unwrap_err();
        assert!(error.to_string().contains("duplicate host rule"), "{error}");
    }

    #[test]
    fn validate_rejects_methods_that_are_not_http_tokens() {
        for method in ["GET /bad", "G@T", "POST\n", ""] {
            let policy = NetworkPolicy {
                mode: NetworkPolicyMode::AllowList,
                rules: vec![HostRule {
                    host: "api.example.com".to_string(),
                    rules: vec![RequestRule {
                        match_: Some(MatchCondition {
                            method: vec![method.to_string()],
                            path: None,
                            query_string: Vec::new(),
                            headers: BTreeMap::new(),
                        }),
                        transform: Vec::new(),
                        forward_url: None,
                    }],
                }],
                subnets: SubnetPolicy::default(),
            };

            assert!(
                matches!(policy.validate(), Err(SandboxError::InvalidRequest { .. })),
                "{method:?} should be rejected"
            );
        }
    }

    #[test]
    fn subnet_allow_controls_implicit_and_explicit_allow_list() {
        for case in [
            json!({"subnets": {"allow": ["10.0.0.0/8"]}}),
            json!({"mode": "allow-list", "subnets": {"allow": ["10.0.0.0/8"]}}),
        ] {
            let policy = parse(&case);
            assert_eq!(policy.mode, NetworkPolicyMode::AllowList);
            assert!(policy.validate().is_ok());
        }
        for case in [
            json!({}),
            json!({"allow": {}}),
            json!({"subnets": {}}),
            json!({"subnets": {"deny": ["10.0.0.0/8"]}}),
        ] {
            assert_eq!(parse(&case).mode, NetworkPolicyMode::DenyAll);
        }
        let case = json!({"mode": "allow-list", "subnets": {"deny": ["10.0.0.0/8"]}});
        assert!(matches!(
            rejected(&case),
            SandboxError::InvalidRequest { .. }
        ));
    }

    #[test]
    fn rejects_cidr_prefixes_that_are_not_plain_decimal_numbers() {
        for cidr in ["10.0.0.0/+8", "10.0.0.0/08", "10.0.0.0/ 8", "10.0.0.0/"] {
            let case = json!({"subnets": {"allow": [cidr]}});
            assert!(
                matches!(rejected(&case), SandboxError::InvalidRequest { .. }),
                "{cidr:?} should be rejected"
            );
        }
        for cidr in ["10.0.0.0/8", "10.0.0.0/0", "::/128", "::/0"] {
            let case = json!({"subnets": {"allow": [cidr]}});
            assert_eq!(parse(&case).subnets.allow, vec![cidr.to_string()]);
        }
    }

    #[test]
    fn rejects_forward_urls_with_invalid_hosts_or_ports() {
        for url in [
            "https://%",
            "https://bad_host",
            "https://..example.com",
            "https://proxy.test:abc",
            "https://proxy.test:99999",
            "https://proxy.test:0",
            "https://proxy.test:+80",
            "https://proxy.test:",
            "https://[::1",
            "https://[not-an-ip]:8443",
            "https://::1",
        ] {
            let case = json!({"allow": {"api.example.com": [{"forwardURL": url}]}});
            assert!(
                matches!(rejected(&case), SandboxError::InvalidRequest { .. }),
                "{url} should be rejected"
            );
        }
        for url in [
            "https://proxy.test",
            "https://proxy.test:8443",
            "https://proxy.test:8443/v1/path",
            "https://[::1]:8443/path",
            "https://proxy.example.com:8443/v1",
        ] {
            let policy = parse(&json!({"allow": {"api.example.com": [{"forwardURL": url}]}}));
            assert_eq!(
                policy.rules[0].rules[0].forward_url.as_deref(),
                Some(url),
                "{url} should be accepted"
            );
        }
        let ipv6 =
            parse(&json!({"allow": {"api.example.com": [{"forwardURL": "https://[::1]:8443"}]}}));
        assert_eq!(
            ipv6.rules[0].rules[0].forward_url.as_deref(),
            Some("https://[::1]:8443")
        );
    }

    #[test]
    fn debug_output_redacts_values() {
        let policy = parse(&json!({
            "allow": {"api.example.com": [{
                "match": {
                    "path": {"regex": "^/super-secret$"},
                    "headers": {"x-api-key": "super-secret-key"},
                    "queryString": {"token": "super-secret-query"}
                },
                "transform": [{"headers": {"authorization": "Bearer super-secret-token"}}],
                "forwardURL": "https://proxy.example.test/super-secret-path"
            }]}
        }));

        let rule = &policy.rules[0];
        let request = &rule.rules[0];
        for rendered in [
            format!("{policy:?}"),
            format!("{policy:#?}"),
            format!("{rule:?}"),
            format!("{request:?}"),
            format!("{:?}", request.transform),
            format!("{:?}", request.transform[0]),
            format!("{:?}", request.match_),
        ] {
            assert!(!rendered.contains("super-secret"), "{rendered}");
        }
        let debug = format!("{policy:?}");
        assert!(debug.contains("authorization"));
        assert!(debug.contains("x-api-key"));
    }

    #[test]
    fn parses_sdk_5x_starts_with_path_and_header_matcher_array() {
        let policy = parse(&json!({
            "allow": {
                "api.example.com": [{
                    "match": {
                        "method": ["POST"],
                        "path": { "startsWith": "/v1/" },
                        "headers": [
                            { "key": { "exact": "x-api-key" }, "value": { "exact": "placeholder" } }
                        ]
                    },
                    "transform": [{ "headers": { "x-api-key": "real-secret" } }]
                }]
            }
        }));
        let rule = &policy.rules[0].rules[0];
        let condition = rule.match_.as_ref().unwrap();
        assert_eq!(
            condition.path.as_ref().unwrap().prefix.as_deref(),
            Some("/v1/")
        );
        assert_eq!(
            condition.headers.get("x-api-key").map(String::as_str),
            Some("placeholder")
        );
        assert!(policy.has_secrets());
    }

    #[test]
    fn rejects_sdk_5x_unsupported_direct_response_and_non_exact_matchers_with_unsupported() {
        for (case, expected_op) in [
            (
                json!({
                    "allow": {
                        "api.github.com": [{ "response": { "statusCode": 403 } }]
                    }
                }),
                "network_policy_direct_response",
            ),
            (
                json!({
                    "allow": {
                        "api.example.com": [{
                            "match": {
                                "headers": [{ "key": { "exact": "x-api-key" }, "value": { "startsWith": "sk-" } }]
                            },
                            "transform": [{ "headers": { "x-api-key": "real" } }]
                        }]
                    }
                }),
                "network_policy_matcher",
            ),
            (
                json!({
                    "allow": {
                        "api.example.com": [{
                            "match": {
                                "queryString": [{ "key": { "exact": "token" } }]
                            },
                            "transform": [{ "headers": { "x-ok": "1" } }]
                        }]
                    }
                }),
                "network_policy_matcher",
            ),
        ] {
            let error = rejected(&case);
            assert_eq!(error, SandboxError::unsupported(expected_op), "case={case}");
        }

        // Duplicate prefix/startsWith or duplicate header array entries remain invalid_request.
        for case in [
            json!({"allow": {"a.test": [{"match": {"path": {"prefix": "/a", "startsWith": "/b"}}}]}}),
            json!({"allow": {"a.test": [{"match": {"headers": [
                {"key": {"exact": "X-Foo"}, "value": {"exact": "1"}},
                {"key": {"exact": "x-foo"}, "value": {"exact": "2"}}
            ]}}]}}),
        ] {
            assert!(
                matches!(rejected(&case), SandboxError::InvalidRequest { .. }),
                "case={case}"
            );
        }
    }

    #[test]
    fn redacted_policy_preserves_wildcard_allow_all_with_subnets_and_noop_matchers() {
        let allow_all_with_subnets = parse(&json!({
            "mode": "allow-all",
            "subnets": { "deny": ["169.254.0.0/16"] }
        }));
        let redacted = serde_json::to_value(allow_all_with_subnets.redacted()).unwrap();
        assert_eq!(
            redacted,
            json!({
                "mode": "custom",
                "allowedDomains": ["*"],
                "deniedCIDRs": ["169.254.0.0/16"],
            })
        );

        let path_only = parse(&json!({
            "allow": {
                "api.example.com": [{
                    "match": { "path": { "startsWith": "/v1/" } },
                    "transform": [{ "headers": {} }]
                }]
            }
        }));
        let redacted_path = serde_json::to_value(path_only.redacted()).unwrap();
        assert_eq!(
            redacted_path,
            json!({
                "mode": "custom",
                "allowedDomains": ["api.example.com"],
                "injectionRules": [{
                    "domain": "api.example.com",
                    "headerNames": [],
                    "match": { "path": { "startsWith": "/v1/" } }
                }]
            })
        );

        let scoped_with_catchall = parse(&json!({
            "allow": {
                "api.example.com": [
                    {
                        "match": { "path": { "startsWith": "/v1/" } },
                        "transform": [{ "headers": { "authorization": "Bearer top-secret" } }]
                    },
                    {
                        "transform": [{ "headers": {} }]
                    }
                ]
            }
        }));
        let redacted_catchall = serde_json::to_value(scoped_with_catchall.redacted()).unwrap();
        assert_eq!(
            redacted_catchall,
            json!({
                "mode": "custom",
                "allowedDomains": ["api.example.com"],
                "injectionRules": [
                    {
                        "domain": "api.example.com",
                        "headerNames": ["authorization"],
                        "match": { "path": { "startsWith": "/v1/" } }
                    },
                    {
                        "domain": "api.example.com",
                        "headerNames": []
                    }
                ]
            })
        );

        let forward_with_secret_path = parse(&json!({
            "allow": {
                "git.example.com": [{
                    "forwardURL": "https://proxy.example.test:8443/secret?k=v"
                }]
            }
        }));
        let redacted_forward = serde_json::to_value(forward_with_secret_path.redacted()).unwrap();
        assert_eq!(
            redacted_forward["forwardRules"][0]["forwardURL"],
            json!("https://proxy.example.test:8443")
        );
    }
}
