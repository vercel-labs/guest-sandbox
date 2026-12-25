//! Host rules, request match conditions, header transforms, and `forward_url` validation.

use crate::error::{NetError, NetResult};
use http::{HeaderMap, HeaderName, HeaderValue};
use regex::Regex;
use serde::{Deserialize, Deserializer, Serialize};
use std::{collections::BTreeMap, fmt, net::IpAddr, sync::Arc};

/// Maximum byte length of a compiled path regex pattern.
pub const MAX_REGEX_PATTERN_BYTES: usize = 512;

const REDACTED: &str = "[REDACTED]";

/// One allowed host identity with its ordered request rules.
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct HostRule {
    /// Host pattern (`api.example.com`, `*.example.com`, or `*`).
    pub host: String,
    /// Ordered request rules; empty means passthrough for the host.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<RequestRule>,
}

impl HostRule {
    /// Reports whether any request rule requires decrypted HTTP inspection.
    #[must_use]
    pub fn requires_inspection(&self) -> bool {
        self.rules.iter().any(RequestRule::requires_inspection)
    }

    /// Validates and compiles this host rule.
    pub fn compile(index: usize, raw: Self) -> NetResult<Self> {
        let host = normalize_host_pattern(&raw.host)
            .map_err(|err| NetError::InvalidInput(format!("rules[{index}]: {err}")))?;
        let mut rules = Vec::with_capacity(raw.rules.len());
        for (rule_index, raw_rule) in raw.rules.into_iter().enumerate() {
            let compiled = raw_rule.compile().map_err(|err| {
                NetError::InvalidInput(format!("rules[{index}].rules[{rule_index}]: {err}"))
            })?;
            rules.push(compiled);
        }
        Ok(Self { host, rules })
    }
}

impl fmt::Display for HostRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "host{{name={} rules={}}}", self.host, self.rules.len())
    }
}

impl fmt::Debug for HostRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// Parsed HTTPS forwarding target derived from `forward_url`.
#[derive(Clone, Eq, PartialEq)]
pub struct ForwardTarget {
    /// Host header value (`host` or `host:port`).
    pub host_header: String,
    /// Hostname (without brackets for IPv6 or port).
    pub hostname: String,
    /// Port (defaults to `"443"` when omitted in `forward_url`).
    pub port: u16,
    /// Raw path component (`""` or starts with `'/'`).
    pub raw_path: String,
    /// Raw query component without leading `'?'`.
    pub raw_query: String,
    /// Canonical `https://...` URL string.
    canonical: String,
}

impl ForwardTarget {
    /// Parses and validates an HTTPS `forward_url`.
    pub fn parse(raw: &str) -> NetResult<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(NetError::InvalidInput(
                "forward_url must use https".to_string(),
            ));
        }
        if trimmed
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return Err(NetError::InvalidInput(
                "forward_url is not a valid URL".to_string(),
            ));
        }
        let Some((scheme, rest)) = trimmed.split_once("://") else {
            return Err(NetError::InvalidInput(
                "forward_url must use https".to_string(),
            ));
        };
        if !scheme.eq_ignore_ascii_case("https") {
            return Err(NetError::InvalidInput(
                "forward_url must use https".to_string(),
            ));
        }
        if rest.contains('#') {
            return Err(NetError::InvalidInput(
                "forward_url must not carry a fragment".to_string(),
            ));
        }

        let (authority, suffix) = match rest.find(['/', '?']) {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, ""),
        };
        if authority.contains('@') {
            return Err(NetError::InvalidInput(
                "forward_url must not carry user information".to_string(),
            ));
        }
        let (hostname, port_opt) = parse_authority(authority)?;
        let port = port_opt.unwrap_or(443);

        let (raw_path, raw_query, has_force_query) = match suffix.split_once('?') {
            Some((path, query)) => (path.to_string(), query.to_string(), query.is_empty()),
            None => (suffix.to_string(), String::new(), false),
        };

        let mut canonical = format!("https://{authority}{raw_path}");
        if !raw_query.is_empty() || has_force_query {
            canonical.push('?');
            canonical.push_str(&raw_query);
        }

        Ok(Self {
            host_header: authority.to_string(),
            hostname,
            port,
            raw_path,
            raw_query,
            canonical,
        })
    }

    /// Returns the canonical `https://...` string for this target.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.canonical
    }
}

impl fmt::Display for ForwardTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

impl fmt::Debug for ForwardTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

fn parse_authority(authority: &str) -> NetResult<(String, Option<u16>)> {
    if authority.is_empty() {
        return Err(NetError::InvalidInput(
            "forward_url must carry a host".to_string(),
        ));
    }
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((host, remainder)) = after_open.split_once(']') else {
            return Err(NetError::InvalidInput(
                "forward_url is not a valid URL".to_string(),
            ));
        };
        if host.is_empty() || host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(NetError::InvalidInput(
                "forward_url must carry a host".to_string(),
            ));
        }
        let port = if remainder.is_empty() {
            None
        } else if let Some(port_str) = remainder.strip_prefix(':') {
            Some(parse_forward_port(port_str)?)
        } else {
            return Err(NetError::InvalidInput(
                "forward_url is not a valid URL".to_string(),
            ));
        };
        return Ok((host.to_string(), port));
    }
    if let Some((host, port_str)) = authority.split_once(':') {
        if host.is_empty() {
            return Err(NetError::InvalidInput(
                "forward_url must carry a host".to_string(),
            ));
        }
        if port_str.contains(':') {
            return Err(NetError::InvalidInput(
                "forward_url is not a valid URL".to_string(),
            ));
        }
        let port = if port_str.is_empty() {
            None
        } else {
            Some(parse_forward_port(port_str)?)
        };
        return Ok((host.to_string(), port));
    }
    Ok((authority.to_string(), None))
}

fn parse_forward_port(port_str: &str) -> NetResult<u16> {
    if !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(NetError::InvalidInput(
            "forward_url is not a valid URL".to_string(),
        ));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| NetError::InvalidInput("forward_url is not a valid URL".to_string()))?;
    if port == 0 {
        return Err(NetError::InvalidInput(
            "forward_url is not a valid URL".to_string(),
        ));
    }
    Ok(port)
}

/// One ordered match, transform, or forward rule.
#[derive(Clone, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct RequestRule {
    /// Request match condition; `None` matches every request for the host.
    #[serde(default, skip_serializing_if = "Option::is_none", rename = "match")]
    pub match_: Option<MatchCondition>,
    /// Ordered header mutations applied to matching requests.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub transform: Vec<HeaderOp>,
    /// Optional upstream HTTPS URL to forward matching requests to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forward_url: Option<String>,
    /// Compiled forwarding target populated during normalization.
    #[serde(skip)]
    pub(crate) forward: Option<ForwardTarget>,
}

impl RequestRule {
    /// Constructs an uncompiled [`RequestRule`] from its fields.
    #[must_use]
    pub fn new(
        match_: Option<MatchCondition>,
        transform: Vec<HeaderOp>,
        forward_url: Option<String>,
    ) -> Self {
        Self {
            match_,
            transform,
            forward_url,
            forward: None,
        }
    }
    /// Reports whether the rule requires decrypted request inspection.
    #[must_use]
    pub fn requires_inspection(&self) -> bool {
        self.match_.is_some()
            || !self.transform.is_empty()
            || self.forward_url.as_deref().is_some_and(|u| !u.is_empty())
    }

    /// Reports whether `facts` satisfies this rule's match condition.
    #[must_use]
    pub fn matches(&self, facts: &RequestFacts<'_>) -> bool {
        match &self.match_ {
            None => true,
            Some(cond) => cond.matches(facts),
        }
    }

    /// Returns the compiled forward target, if configured.
    #[must_use]
    pub fn forward_target(&self) -> Option<&ForwardTarget> {
        self.forward.as_ref()
    }

    /// Validates and compiles this request rule.
    pub fn compile(self) -> NetResult<Self> {
        let match_ = match self.match_ {
            Some(cond) => Some(cond.compile()?),
            None => None,
        };
        let mut transform = Vec::with_capacity(self.transform.len());
        for op in self.transform {
            transform.push(HeaderOp::new(&op.name, op.value.as_deref())?);
        }
        let (forward_url, forward) = match self.forward_url {
            Some(raw) if !raw.is_empty() => {
                let target = ForwardTarget::parse(&raw)?;
                (Some(target.as_str().to_string()), Some(target))
            }
            _ => (None, None),
        };
        Ok(Self {
            match_,
            transform,
            forward_url,
            forward,
        })
    }
}

impl fmt::Display for RequestRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "rule{{match={} transforms={} forward={}}}",
            self.match_.is_some(),
            self.transform.len(),
            self.forward_url.as_deref().is_some_and(|u| !u.is_empty())
        )
    }
}

impl fmt::Debug for RequestRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// Request conditions that must all hold for a rule to match.
#[derive(Clone, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct MatchCondition {
    /// HTTP methods (case-insensitive on match, uppercased on compile); empty matches any.
    #[serde(default, skip_serializing_if = "Vec::is_empty", rename = "method")]
    pub methods: Vec<String>,
    /// Optional path condition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<PathMatch>,
    /// Required exact query-string key/value pairs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub query_string: Vec<QueryTerm>,
    /// Required exact header matches (canonicalized keys).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
}

impl MatchCondition {
    /// Reports whether `facts` satisfies every configured condition.
    #[must_use]
    pub fn matches(&self, facts: &RequestFacts<'_>) -> bool {
        if !self.methods.is_empty()
            && !self
                .methods
                .iter()
                .any(|m| m.eq_ignore_ascii_case(facts.method))
        {
            return false;
        }
        if let Some(path) = &self.path {
            if !path.matches(facts.path) {
                return false;
            }
        }
        for term in &self.query_string {
            let matched = facts
                .query
                .get(&term.key)
                .is_some_and(|vals| vals.iter().any(|v| v == &term.value));
            if !matched {
                return false;
            }
        }
        for (name, expected) in &self.headers {
            let actual = facts.header_first(name).unwrap_or("");
            if actual != expected {
                return false;
            }
        }
        true
    }

    /// Validates and compiles this match condition.
    pub fn compile(self) -> NetResult<Self> {
        let mut methods = Vec::with_capacity(self.methods.len());
        for raw_method in self.methods {
            let method = raw_method.trim().to_ascii_uppercase();
            if method.is_empty() || !valid_token(&method) {
                return Err(NetError::InvalidInput(
                    "match method is invalid".to_string(),
                ));
            }
            methods.push(method);
        }
        let path = match self.path {
            Some(p) => Some(p.compile()?),
            None => None,
        };
        let mut headers = BTreeMap::new();
        for (name, value) in self.headers {
            let trimmed = name.trim();
            let canonical = canonical_header_key(trimmed);
            if !valid_token(&canonical) {
                return Err(NetError::InvalidInput(format!(
                    "match header name {name:?} is invalid"
                )));
            }
            headers.insert(canonical, value);
        }
        Ok(Self {
            methods,
            path,
            query_string: self.query_string,
            headers,
        })
    }
}

impl fmt::Display for MatchCondition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let path = self
            .path
            .as_ref()
            .map_or_else(|| "any".to_string(), ToString::to_string);
        write!(
            f,
            "match{{methods={} path={} query={} headers={}}}",
            self.methods.join(","),
            path,
            self.query_string.len(),
            self.headers.len()
        )
    }
}

impl fmt::Debug for MatchCondition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

#[derive(Clone)]
pub(crate) struct CompiledRegex(pub(crate) Arc<Regex>);

impl PartialEq for CompiledRegex {
    fn eq(&self, other: &Self) -> bool {
        self.0.as_str() == other.0.as_str()
    }
}

impl Eq for CompiledRegex {}

/// Path condition where exactly one of `exact`, `prefix`, or `regex` is set.
#[derive(Clone, Default, Eq, PartialEq, Serialize)]
pub struct PathMatch {
    /// Exact path string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exact: Option<String>,
    /// Path prefix string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    /// Regular expression pattern (max 512 bytes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub regex: Option<String>,
    #[serde(skip)]
    pub(crate) compiled: Option<CompiledRegex>,
}

impl PathMatch {
    /// Constructs an uncompiled [`PathMatch`] from optional `exact`, `prefix`, or `regex` variants.
    #[must_use]
    pub fn from_variants(
        exact: Option<String>,
        prefix: Option<String>,
        regex: Option<String>,
    ) -> Self {
        Self {
            exact,
            prefix,
            regex,
            compiled: None,
        }
    }

    /// Constructs an exact path matcher.
    #[must_use]
    pub fn exact(path: impl Into<String>) -> Self {
        Self {
            exact: Some(path.into()),
            prefix: None,
            regex: None,
            compiled: None,
        }
    }

    /// Constructs a prefix path matcher.
    #[must_use]
    pub fn prefix(prefix: impl Into<String>) -> Self {
        Self {
            exact: None,
            prefix: Some(prefix.into()),
            regex: None,
            compiled: None,
        }
    }

    /// Constructs an uncompiled regex path matcher.
    #[must_use]
    pub fn regex(pattern: impl Into<String>) -> Self {
        Self {
            exact: None,
            prefix: None,
            regex: Some(pattern.into()),
            compiled: None,
        }
    }
    /// Reports whether `path` satisfies this path matcher.
    #[must_use]
    pub fn matches(&self, path: &str) -> bool {
        if let Some(exact) = &self.exact {
            return path == exact;
        }
        if let Some(prefix) = &self.prefix {
            return path.starts_with(prefix);
        }
        if let Some(re) = &self.compiled {
            return re.0.is_match(path);
        }
        false
    }

    /// Validates and compiles this path matcher.
    pub fn compile(self) -> NetResult<Self> {
        let exact = self.exact.filter(|s| !s.is_empty());
        let prefix = self.prefix.filter(|s| !s.is_empty());
        let regex = self.regex.filter(|s| !s.is_empty());
        let set = usize::from(exact.is_some())
            + usize::from(prefix.is_some())
            + usize::from(regex.is_some());
        if set != 1 {
            return Err(NetError::InvalidInput(
                "match path needs exactly one of exact, prefix, or regex".to_string(),
            ));
        }
        let compiled = if let Some(pattern) = &regex {
            if pattern.len() > MAX_REGEX_PATTERN_BYTES {
                return Err(NetError::InvalidInput(format!(
                    "match path regex exceeds {MAX_REGEX_PATTERN_BYTES} bytes"
                )));
            }
            let re = Regex::new(pattern)
                .map_err(|_| NetError::InvalidInput("match path regex is invalid".to_string()))?;
            Some(CompiledRegex(Arc::new(re)))
        } else {
            None
        };
        Ok(Self {
            exact,
            prefix,
            regex,
            compiled,
        })
    }
}

impl<'de> Deserialize<'de> for PathMatch {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct RawPathMatch {
            exact: Option<String>,
            prefix: Option<String>,
            regex: Option<String>,
        }
        let raw = RawPathMatch::deserialize(deserializer).map_err(|_| {
            serde::de::Error::custom("path must be an object with exact, prefix, or regex")
        })?;
        for variant in [&raw.exact, &raw.prefix, &raw.regex].into_iter().flatten() {
            if variant.is_empty() {
                return Err(serde::de::Error::custom("path variants must not be empty"));
            }
        }
        Ok(Self {
            exact: raw.exact,
            prefix: raw.prefix,
            regex: raw.regex,
            compiled: None,
        })
    }
}

impl fmt::Display for PathMatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(exact) = &self.exact {
            write!(f, "exact:{exact}")
        } else if let Some(prefix) = &self.prefix {
            write!(f, "prefix:{prefix}")
        } else if self.regex.is_some() {
            write!(f, "regex:{REDACTED}")
        } else {
            f.write_str("empty")
        }
    }
}

impl fmt::Debug for PathMatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// One exact query-string key and value match.
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QueryTerm {
    /// Query parameter name.
    pub key: String,
    /// Expected query parameter value.
    pub value: String,
}

impl fmt::Display for QueryTerm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "query{{key={} value={REDACTED}}}", self.key)
    }
}

impl fmt::Debug for QueryTerm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// One header mutation, where `value: None` removes the header.
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeaderOp {
    /// HTTP header token name.
    pub name: String,
    /// Header value; `None` or `Some("")` removes the header.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

impl HeaderOp {
    /// Validates `name` as an HTTP token and normalizes empty values to removal (`None`).
    pub fn new(name: &str, value: Option<&str>) -> NetResult<Self> {
        let name = name.trim();
        if !valid_token(name) {
            return Err(NetError::InvalidInput(format!(
                "transform header name {name:?} is invalid"
            )));
        }
        let value = value.filter(|v| !v.is_empty()).map(str::to_string);
        Ok(Self {
            name: name.to_string(),
            value,
        })
    }

    /// Applies this header mutation to `headers`.
    pub fn apply(&self, headers: &mut HeaderMap) -> NetResult<()> {
        let name = HeaderName::from_bytes(self.name.as_bytes()).map_err(|_| {
            NetError::InvalidInput(format!("transform header name {:?} is invalid", self.name))
        })?;
        match &self.value {
            None => {
                headers.remove(&name);
            }
            Some(val) if val.is_empty() => {
                headers.remove(&name);
            }
            Some(val) => {
                let value = HeaderValue::from_str(val).map_err(|_| {
                    NetError::InvalidInput(format!(
                        "transform header {:?} contains an invalid value",
                        self.name
                    ))
                })?;
                headers.insert(name, value);
            }
        }
        Ok(())
    }
}

impl fmt::Display for HeaderOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.value {
            Some(v) if !v.is_empty() => write!(f, "header{{name={} action=set}}", self.name),
            _ => write!(f, "header{{name={} action=remove}}", self.name),
        }
    }
}

impl fmt::Debug for HeaderOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// Request view used to evaluate [`MatchCondition`]s.
#[derive(Clone, Debug)]
pub struct RequestFacts<'a> {
    /// HTTP request method.
    pub method: &'a str,
    /// Decoded request path.
    pub path: &'a str,
    /// Parsed query parameters (`key -> values`).
    pub query: BTreeMap<String, Vec<String>>,
    /// Request headers.
    pub headers: &'a HeaderMap,
}

impl RequestFacts<'_> {
    fn header_first(&self, canonical_name: &str) -> Option<&str> {
        let name = HeaderName::from_bytes(canonical_name.as_bytes()).ok()?;
        self.headers
            .get(&name)
            .and_then(|v| std::str::from_utf8(v.as_bytes()).ok())
    }
}

/// Canonicalizes an ASCII HTTP header name using MIME/HTTP hyphen-delimited title-case rules
/// (uppercase first byte and any byte following `'-'`, lowercase all other ASCII letters).
#[must_use]
pub fn canonical_header_key(name: &str) -> String {
    if !name.bytes().all(is_token_byte) {
        return name.to_string();
    }
    let mut out = String::with_capacity(name.len());
    let mut upper_next = true;
    for byte in name.bytes() {
        let ch = if upper_next {
            byte.to_ascii_uppercase()
        } else {
            byte.to_ascii_lowercase()
        };
        out.push(ch as char);
        upper_next = byte == b'-';
    }
    out
}

/// Reports whether `value` is a non-empty RFC 9110 HTTP token.
#[must_use]
pub fn valid_token(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(is_token_byte)
}

const fn is_token_byte(b: u8) -> bool {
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
}

/// Normalizes a concrete hostname (trimmed, lowercased, single trailing dot stripped) and validates
/// it as either an IP address or a valid DNS hostname.
pub fn normalize_host(raw: &str) -> NetResult<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    let host = trimmed.strip_suffix('.').unwrap_or(&trimmed);
    if host.is_empty() {
        return Err(NetError::InvalidInput("host is empty".to_string()));
    }
    if host
        .bytes()
        .any(|b| matches!(b, b' ' | b'/' | b'\\' | b'\t' | b'\r' | b'\n'))
    {
        return Err(NetError::InvalidInput(
            "host contains an invalid character".to_string(),
        ));
    }
    if host.parse::<IpAddr>().is_ok() {
        return Ok(host.to_string());
    }
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(NetError::InvalidInput(
                "host contains an invalid DNS label".to_string(),
            ));
        }
    }
    Ok(host.to_string())
}

/// Normalizes a host rule pattern (`*`, `*.suffix`, or exact host).
pub fn normalize_host_pattern(pattern: &str) -> NetResult<String> {
    let trimmed = pattern.trim().to_ascii_lowercase();
    if trimmed == "*" {
        return Ok(trimmed);
    }
    if let Some(suffix) = trimmed.strip_prefix("*.") {
        let normalized = normalize_host(suffix).map_err(|err| {
            NetError::InvalidInput(format!("invalid wildcard host {trimmed:?}: {err}"))
        })?;
        return Ok(format!("*.{normalized}"));
    }
    if trimmed.contains('*') {
        return Err(NetError::InvalidInput(format!(
            "invalid wildcard host {trimmed:?}"
        )));
    }
    normalize_host(&trimmed)
}
