//! Black-box integration tests for `local_sandbox_net::policy` and `local-sandbox-core` conversions.

#![allow(clippy::too_many_lines)]

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use http::HeaderMap;
use local_sandbox_core::{
    runtime::NetworkServiceSpec, HeaderTransform, HostRule as CoreHostRule,
    MatchCondition as CoreMatchCondition, NetworkPolicy, NetworkPolicyDemands, NetworkPolicyMode,
    PathMatch as CorePathMatch, QueryParamMatch, RequestRule as CoreRequestRule,
    SetNetworkPolicyRequest, SubnetPolicy,
};
use local_sandbox_net::{
    error::NetError,
    policy::{
        canonical_header_key, is_reserved_service_host, is_service_vip, normalize_host,
        normalize_host_pattern, normalize_service_host, parse_service_certificate_der,
        validate_service_specs, ForwardTarget, HeaderOp, HostRule, IpPrefix, MatchCondition,
        PathMatch, PolicyMode, PolicySnapshot, PolicyStore, QueryTerm, RequestFacts, RequestRule,
        ServiceSpec, ServiceStore, SubnetSet, MAX_REGEX_PATTERN_BYTES, MAX_SERVICES,
    },
};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{SystemTime, UNIX_EPOCH};

const SECRET_TOKEN: &str = "super-secret-token";

fn now_unix_ms() -> u64 {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock after epoch");
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

fn must_decode(raw: &str) -> PolicySnapshot {
    serde_json::from_str(raw).expect("decode policy snapshot")
}

fn must_compile(raw: &str) -> PolicySnapshot {
    let snapshot = must_decode(raw);
    let store = PolicyStore::new();
    store.apply(snapshot).expect("apply policy snapshot");
    store.current()
}

fn generate_test_cert_der_base64(cn: &str) -> String {
    let cert = rcgen::generate_simple_self_signed(vec![cn.to_string()])
        .expect("generate self-signed test cert");
    BASE64.encode(cert.cert.der())
}

// ---------------------------------------------------------------------------
// Policy snapshot normalization, matching, and lease validation
// ---------------------------------------------------------------------------

#[test]
fn test_host_patterns() {
    let store = PolicyStore::new();
    store
        .apply(PolicySnapshot {
            revision: 1,
            mode: PolicyMode::AllowList,
            allowed_hosts: vec![
                "api.example.com".to_string(),
                "*.services.example.com".to_string(),
            ],
            ..PolicySnapshot::default()
        })
        .expect("apply host patterns");

    for host in [
        "api.example.com",
        "API.EXAMPLE.COM.",
        "a.services.example.com",
        "a.b.services.example.com",
    ] {
        assert!(store.allows_host(host), "expected {host:?} to be allowed");
    }
    for host in ["example.com", "services.example.com", "notexample.com"] {
        assert!(!store.allows_host(host), "expected {host:?} to be denied");
    }
}

#[test]
fn test_wildcard_still_requires_named_identity() {
    let store = PolicyStore::new();
    store
        .apply(PolicySnapshot {
            revision: 1,
            mode: PolicyMode::AllowList,
            allowed_hosts: vec!["*".to_string()],
            ..PolicySnapshot::default()
        })
        .expect("apply wildcard policy");

    assert!(store.allows_host("example.com"));
    assert!(!store.allows_host(""));
    assert!(!store.allows_host("   "));
}

#[test]
fn test_policy_revision_is_monotonic_and_idempotent() {
    let store = PolicyStore::new();
    let first = PolicySnapshot {
        revision: 2,
        mode: PolicyMode::DenyAll,
        ..PolicySnapshot::default()
    };

    let changed = store.apply(first.clone()).expect("first apply");
    assert!(changed, "first apply should report a change");

    let changed = store.apply(first).expect("idempotent apply");
    assert!(!changed, "idempotent apply should not report a change");

    let older_err = store
        .apply(PolicySnapshot {
            revision: 1,
            mode: PolicyMode::AllowAll,
            ..PolicySnapshot::default()
        })
        .expect_err("older revision must be rejected");
    assert!(matches!(older_err, NetError::RevisionConflict(_)));

    let conflict_err = store
        .apply(PolicySnapshot {
            revision: 2,
            mode: PolicyMode::AllowAll,
            ..PolicySnapshot::default()
        })
        .expect_err("conflicting same revision must be rejected");
    assert!(matches!(conflict_err, NetError::RevisionConflict(_)));

    // Same-revision lease extension succeeds while the current lease is live.
    let future = now_unix_ms() + 60_000;
    let further = future + 60_000;
    let leased = PolicySnapshot {
        revision: 3,
        mode: PolicyMode::AllowList,
        allowed_hosts: vec!["api.example.com".to_string()],
        expires_at_unix_ms: future,
        ..PolicySnapshot::default()
    };
    assert!(store.apply(leased).expect("install leased policy"));
    assert!(store
        .apply(PolicySnapshot {
            revision: 3,
            mode: PolicyMode::AllowList,
            allowed_hosts: vec!["api.example.com".to_string()],
            expires_at_unix_ms: further,
            ..PolicySnapshot::default()
        })
        .expect("extend live lease on same revision"));
    assert_eq!(store.current().expires_at_unix_ms, further);
}

#[test]
fn test_allow_list_accepts_cidr_only_policy() {
    let store = PolicyStore::new();
    store
        .apply(PolicySnapshot {
            revision: 1,
            mode: PolicyMode::AllowList,
            subnets: SubnetSet {
                allow: vec!["10.0.0.0/8".parse().expect("valid prefix")],
                deny: Vec::new(),
            },
            ..PolicySnapshot::default()
        })
        .expect("CIDR-only allow_list policy must be accepted");

    let empty = PolicyStore::new();
    let err = empty
        .apply(PolicySnapshot {
            revision: 1,
            mode: PolicyMode::AllowList,
            ..PolicySnapshot::default()
        })
        .expect_err("allow_list without hosts or subnets must be rejected");
    assert!(matches!(err, NetError::InvalidInput(_)));
}

#[test]
fn test_is_restrictive_does_not_allocate() {
    let store = PolicyStore::new();
    assert!(
        store.is_restrictive(),
        "initial DenyAll must be restrictive"
    );

    store
        .apply(PolicySnapshot {
            revision: 1,
            mode: PolicyMode::AllowList,
            allowed_hosts: vec!["example.com".to_string()],
            ..PolicySnapshot::default()
        })
        .expect("apply allow_list");
    for _ in 0..100 {
        assert!(store.is_restrictive(), "allow_list must be restrictive");
    }

    store
        .apply(PolicySnapshot {
            revision: 2,
            mode: PolicyMode::AllowAll,
            ..PolicySnapshot::default()
        })
        .expect("apply allow_all");
    assert!(!store.is_restrictive(), "allow_all must not be restrictive");

    // Expired AllowAll collapses to restrictive.
    store
        .apply(PolicySnapshot {
            revision: 3,
            mode: PolicyMode::AllowAll,
            expires_at_unix_ms: 1,
            ..PolicySnapshot::default()
        })
        .expect("apply expired allow_all");
    assert!(
        store.is_restrictive(),
        "expired allow_all must be restrictive"
    );
}

#[test]
fn test_subnets_normalize_ipv4_mapped_prefixes_and_addresses() {
    let store = PolicyStore::new();
    store
        .apply(PolicySnapshot {
            revision: 1,
            mode: PolicyMode::AllowAll,
            subnets: SubnetSet {
                allow: Vec::new(),
                deny: vec!["::ffff:10.0.0.0/104".parse().expect("valid mapped prefix")],
            },
            ..PolicySnapshot::default()
        })
        .expect("mapped IPv4 deny CIDR must be accepted");

    let snapshot = store.current();
    assert!(
        snapshot
            .subnets
            .denies(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))),
        "IPv4 address inside mapped deny CIDR must be denied"
    );
    assert!(
        snapshot
            .subnets
            .denies(IpAddr::V6("::ffff:10.1.2.3".parse::<Ipv6Addr>().unwrap())),
        "IPv4-mapped IPv6 address inside mapped deny CIDR must be denied"
    );
    assert!(store.has_subnet_deny());
    assert!(store.denies_destination(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))));

    let err = store
        .apply(PolicySnapshot {
            revision: 2,
            mode: PolicyMode::AllowAll,
            subnets: SubnetSet {
                allow: Vec::new(),
                deny: vec!["::ffff:10.0.0.0/64".parse().expect("prefix")],
            },
            ..PolicySnapshot::default()
        })
        .expect_err("IPv4-mapped CIDR with prefix < 96 must be rejected");
    assert!(matches!(err, NetError::InvalidInput(_)));
}

// ---------------------------------------------------------------------------
// Host/request rule matching and header transforms
// ---------------------------------------------------------------------------

#[test]
fn test_legacy_allowed_hosts_become_passthrough_rules() {
    let store = PolicyStore::new();
    let changed = store
        .apply(PolicySnapshot {
            revision: 1,
            mode: PolicyMode::AllowList,
            allowed_hosts: vec![
                "B.Example.com".to_string(),
                "a.example.com".to_string(),
                "a.example.com".to_string(),
            ],
            ..PolicySnapshot::default()
        })
        .expect("apply legacy allowed_hosts");
    assert!(changed);

    let current = store.current();
    assert_eq!(current.rules.len(), 2);
    assert_eq!(
        current.allowed_hosts,
        vec!["a.example.com", "b.example.com"]
    );
    for rule in &current.rules {
        assert!(rule.rules.is_empty(), "legacy host {} had rules", rule.host);
        assert!(
            !rule.requires_inspection(),
            "legacy host {} required inspection",
            rule.host
        );
    }
    assert!(!current.requires_inspection());
    assert_eq!(current.digest.len(), 64);
}

#[test]
fn test_invalid_policy_input_is_rejected_before_mutation() {
    // 1. Invalid mode in JSON fails deserialization before store mutation.
    assert!(serde_json::from_str::<PolicySnapshot>(r#"{"revision":1,"mode":"bogus"}"#).is_err());

    // 2. Snapshot normalization rejections leave prior store state intact.
    let cases: Vec<(&str, PolicySnapshot, &str)> = vec![
        (
            "allow_all with rules",
            PolicySnapshot {
                revision: 2,
                mode: PolicyMode::AllowAll,
                rules: vec![HostRule {
                    host: "example.com".to_string(),
                    rules: Vec::new(),
                }],
                ..PolicySnapshot::default()
            },
            "cannot carry host rules",
        ),
        (
            "deny_all with rules",
            PolicySnapshot {
                revision: 2,
                mode: PolicyMode::DenyAll,
                rules: vec![HostRule {
                    host: "example.com".to_string(),
                    rules: Vec::new(),
                }],
                ..PolicySnapshot::default()
            },
            "cannot carry host rules",
        ),
        (
            "empty allow_list",
            PolicySnapshot {
                revision: 2,
                mode: PolicyMode::AllowList,
                ..PolicySnapshot::default()
            },
            "requires at least one host or subnet",
        ),
        (
            "duplicate host rule",
            PolicySnapshot {
                revision: 2,
                mode: PolicyMode::AllowList,
                rules: vec![
                    HostRule {
                        host: "api.example.com".to_string(),
                        rules: Vec::new(),
                    },
                    HostRule {
                        host: "API.Example.com.".to_string(),
                        rules: Vec::new(),
                    },
                ],
                ..PolicySnapshot::default()
            },
            "duplicate host rule",
        ),
        (
            "empty host",
            PolicySnapshot {
                revision: 2,
                mode: PolicyMode::AllowList,
                rules: vec![HostRule {
                    host: String::new(),
                    rules: Vec::new(),
                }],
                ..PolicySnapshot::default()
            },
            "host is empty",
        ),
        (
            "invalid regex",
            PolicySnapshot {
                revision: 2,
                mode: PolicyMode::AllowList,
                rules: vec![HostRule {
                    host: "example.com".to_string(),
                    rules: vec![RequestRule::new(
                        Some(MatchCondition {
                            path: Some(PathMatch::regex("(")),
                            ..MatchCondition::default()
                        }),
                        Vec::new(),
                        None,
                    )],
                }],
                ..PolicySnapshot::default()
            },
            "regex is invalid",
        ),
        (
            "oversized regex (>512B)",
            PolicySnapshot {
                revision: 2,
                mode: PolicyMode::AllowList,
                rules: vec![HostRule {
                    host: "example.com".to_string(),
                    rules: vec![RequestRule::new(
                        Some(MatchCondition {
                            path: Some(PathMatch::regex("a".repeat(MAX_REGEX_PATTERN_BYTES + 1))),
                            ..MatchCondition::default()
                        }),
                        Vec::new(),
                        None,
                    )],
                }],
                ..PolicySnapshot::default()
            },
            "exceeds",
        ),
        (
            "ambiguous path",
            PolicySnapshot {
                revision: 2,
                mode: PolicyMode::AllowList,
                rules: vec![HostRule {
                    host: "example.com".to_string(),
                    rules: vec![RequestRule::new(
                        Some(MatchCondition {
                            path: Some(PathMatch::from_variants(
                                Some("/a".to_string()),
                                Some("/b".to_string()),
                                None,
                            )),
                            ..MatchCondition::default()
                        }),
                        Vec::new(),
                        None,
                    )],
                }],
                ..PolicySnapshot::default()
            },
            "exactly one",
        ),
        (
            "plaintext forward_url",
            PolicySnapshot {
                revision: 2,
                mode: PolicyMode::AllowList,
                rules: vec![HostRule {
                    host: "example.com".to_string(),
                    rules: vec![RequestRule::new(
                        None,
                        Vec::new(),
                        Some("http://proxy.example.com".to_string()),
                    )],
                }],
                ..PolicySnapshot::default()
            },
            "must use https",
        ),
        (
            "forward_url with userinfo",
            PolicySnapshot {
                revision: 2,
                mode: PolicyMode::AllowList,
                rules: vec![HostRule {
                    host: "example.com".to_string(),
                    rules: vec![RequestRule::new(
                        None,
                        Vec::new(),
                        Some("https://user:pass@proxy.example.com".to_string()),
                    )],
                }],
                ..PolicySnapshot::default()
            },
            "user information",
        ),
        (
            "forward_url with fragment",
            PolicySnapshot {
                revision: 2,
                mode: PolicyMode::AllowList,
                rules: vec![HostRule {
                    host: "example.com".to_string(),
                    rules: vec![RequestRule::new(
                        None,
                        Vec::new(),
                        Some("https://proxy.example.com/#frag".to_string()),
                    )],
                }],
                ..PolicySnapshot::default()
            },
            "fragment",
        ),
        (
            "forward_url without host",
            PolicySnapshot {
                revision: 2,
                mode: PolicyMode::AllowList,
                rules: vec![HostRule {
                    host: "example.com".to_string(),
                    rules: vec![RequestRule::new(
                        None,
                        Vec::new(),
                        Some("https:///path".to_string()),
                    )],
                }],
                ..PolicySnapshot::default()
            },
            "carry a host",
        ),
        (
            "invalid transform header name",
            PolicySnapshot {
                revision: 2,
                mode: PolicyMode::AllowList,
                rules: vec![HostRule {
                    host: "example.com".to_string(),
                    rules: vec![RequestRule::new(
                        None,
                        vec![HeaderOp {
                            name: "Bad Header".to_string(),
                            value: Some("x".to_string()),
                        }],
                        None,
                    )],
                }],
                ..PolicySnapshot::default()
            },
            "header name",
        ),
        (
            "invalid match header name",
            PolicySnapshot {
                revision: 2,
                mode: PolicyMode::AllowList,
                rules: vec![HostRule {
                    host: "example.com".to_string(),
                    rules: vec![RequestRule::new(
                        Some(MatchCondition {
                            headers: BTreeMap::from([("Bad Header".to_string(), "x".to_string())]),
                            ..MatchCondition::default()
                        }),
                        Vec::new(),
                        None,
                    )],
                }],
                ..PolicySnapshot::default()
            },
            "header name",
        ),
        (
            "invalid method",
            PolicySnapshot {
                revision: 2,
                mode: PolicyMode::AllowList,
                rules: vec![HostRule {
                    host: "example.com".to_string(),
                    rules: vec![RequestRule::new(
                        Some(MatchCondition {
                            methods: vec![String::new()],
                            ..MatchCondition::default()
                        }),
                        Vec::new(),
                        None,
                    )],
                }],
                ..PolicySnapshot::default()
            },
            "method is invalid",
        ),
    ];

    for (name, snapshot, want) in cases {
        let store = PolicyStore::new();
        store
            .apply(PolicySnapshot {
                revision: 1,
                mode: PolicyMode::AllowList,
                allowed_hosts: vec!["seed.example.com".to_string()],
                ..PolicySnapshot::default()
            })
            .expect("seed valid policy");
        let before = store.current();

        let err = store
            .apply(snapshot)
            .expect_err(&format!("{name}: invalid policy was accepted"));
        let msg = err.to_string();
        assert!(
            msg.contains(want),
            "{name}: error {msg:?} does not contain {want:?}"
        );
        assert_eq!(
            store.current().digest,
            before.digest,
            "{name}: rejected policy mutated store"
        );
        assert_eq!(store.current().revision, 1);
    }

    // 3. Invalid CIDRs.
    for bad_cidr in [
        "10.0.0.0/33",
        "not-a-cidr",
        "10.0.0.0/08",
        "fe80::1%eth0/64",
    ] {
        assert!(
            IpPrefix::parse(bad_cidr).is_err(),
            "bad CIDR {bad_cidr:?} should fail to parse"
        );
        assert!(
            SubnetSet::from_strings(&[], &[bad_cidr.to_string()]).is_err(),
            "bad CIDR {bad_cidr:?} should fail SubnetSet::from_strings"
        );
    }

    // 4. Lease validation errors: expired, overflowing (> i64::MAX), unleased non-Host injection.
    let now = now_unix_ms();
    let expired = PolicySnapshot {
        revision: 1,
        mode: PolicyMode::AllowList,
        allowed_hosts: vec!["api.example.com".to_string()],
        expires_at_unix_ms: now,
        ..PolicySnapshot::default()
    }
    .normalize()
    .expect("normalize");
    assert!(expired.validate_lease_at(now).is_err());
    assert!(expired.validate_lease_at(now + 1).is_err());

    let overflow = PolicySnapshot {
        revision: 1,
        mode: PolicyMode::AllowList,
        allowed_hosts: vec!["api.example.com".to_string()],
        expires_at_unix_ms: (i64::MAX as u64) + 1,
        ..PolicySnapshot::default()
    }
    .normalize()
    .expect("normalize");
    assert!(overflow.validate_lease_at(now).is_err());

    let unleased_injection = PolicySnapshot {
        revision: 1,
        mode: PolicyMode::AllowList,
        rules: vec![HostRule {
            host: "api.example.com".to_string(),
            rules: vec![RequestRule::new(
                None,
                vec![HeaderOp {
                    name: "Authorization".to_string(),
                    value: Some(format!("Bearer {SECRET_TOKEN}")),
                }],
                None,
            )],
        }],
        expires_at_unix_ms: 0,
        ..PolicySnapshot::default()
    }
    .normalize()
    .expect("normalize");
    assert!(unleased_injection.validate_lease_at(now).is_err());

    // Host-only rewrite or header removal does NOT require a lease.
    let host_only = PolicySnapshot {
        revision: 1,
        mode: PolicyMode::AllowList,
        rules: vec![HostRule {
            host: "api.example.com".to_string(),
            rules: vec![RequestRule::new(
                None,
                vec![
                    HeaderOp {
                        name: "Host".to_string(),
                        value: Some("proxy.example.com".to_string()),
                    },
                    HeaderOp {
                        name: "X-Remove".to_string(),
                        value: None,
                    },
                ],
                None,
            )],
        }],
        expires_at_unix_ms: 0,
        ..PolicySnapshot::default()
    }
    .normalize()
    .expect("normalize");
    assert!(host_only.validate_lease_at(now).is_ok());
}

#[test]
fn test_digest_is_canonical() {
    let base = format!(
        r#"{{
            "revision": 1,
            "mode": "allow_list",
            "rules": [{{"host": "api.example.com", "rules": [{{
                "transform": [{{"name": "Authorization", "value": "Bearer {SECRET_TOKEN}"}}, {{"name": "X-Trace", "value": "1"}}]
            }}]}}]
        }}"#
    );
    let first = must_compile(&base);
    let repeated = must_compile(&base);
    assert_eq!(first.digest, repeated.digest);
    assert_eq!(first.digest.len(), 64);

    let reformatted = must_compile(&format!(
        r#"{{"revision":1,"mode":"allow_list","rules":[{{"host":"API.example.com.","rules":[{{"transform":[{{"name":"Authorization","value":"Bearer {SECRET_TOKEN}"}},{{"name":"X-Trace","value":"1"}}]}}]}}]}}"#
    ));
    assert_eq!(first.digest, reformatted.digest);

    let reordered = must_compile(&format!(
        r#"{{
            "revision": 1,
            "mode": "allow_list",
            "rules": [{{"host": "api.example.com", "rules": [{{
                "transform": [{{"name": "X-Trace", "value": "1"}}, {{"name": "Authorization", "value": "Bearer {SECRET_TOKEN}"}}]
            }}]}}]
        }}"#
    ));
    assert_ne!(
        first.digest, reordered.digest,
        "transform order must affect digest"
    );

    let rotated = must_compile(
        r#"{
            "revision": 1,
            "mode": "allow_list",
            "rules": [{"host": "api.example.com", "rules": [{
                "transform": [{"name": "Authorization", "value": "Bearer other-token"}, {"name": "X-Trace", "value": "1"}]
            }]}]
        }"#,
    );
    assert_ne!(
        first.digest, rotated.digest,
        "credential rotation must change digest"
    );

    let ordered = must_compile(
        r#"{
            "revision": 1,
            "mode": "allow_list",
            "rules": [{"host": "a.example.com"}, {"host": "b.example.com"}]
        }"#,
    );
    let reversed = must_compile(
        r#"{
            "revision": 1,
            "mode": "allow_list",
            "rules": [{"host": "b.example.com"}, {"host": "a.example.com"}]
        }"#,
    );
    assert_ne!(
        ordered.digest, reversed.digest,
        "rule order must affect digest"
    );

    let legacy_first = must_compile(
        r#"{"revision": 1, "mode": "allow_list", "allowed_hosts": ["b.example.com", "a.example.com"]}"#,
    );
    let legacy_second = must_compile(
        r#"{"revision": 1, "mode": "allow_list", "allowed_hosts": ["a.example.com", "b.example.com"]}"#,
    );
    assert_eq!(
        legacy_first.digest, legacy_second.digest,
        "legacy allowed_hosts order should be canonicalized"
    );
}

#[test]
fn test_redaction_never_leaks_values() {
    let regex_secret = format!("^/v1/{SECRET_TOKEN}/.*$");
    let snapshot = must_compile(&format!(
        r#"{{
            "revision": 3,
            "mode": "allow_list",
            "rules": [{{"host": "api.example.com", "rules": [{{
                "match": {{
                    "method": ["GET"],
                    "path": {{"regex": "{regex_secret}"}},
                    "query_string": [{{"key": "token", "value": "{SECRET_TOKEN}"}}],
                    "headers": {{"X-Sentinel": "{SECRET_TOKEN}"}}
                }},
                "transform": [{{"name": "Authorization", "value": "Bearer {SECRET_TOKEN}"}}, {{"name": "X-Remove"}}],
                "forward_url": "https://proxy.example.com/{SECRET_TOKEN}"
            }}]}}]
        }}"#
    ));

    let rule = &snapshot.rules[0];
    let req = &rule.rules[0];
    let cond = req.match_.as_ref().expect("match condition");
    let path = cond.path.as_ref().expect("path match");
    let target = req.forward_target().expect("forward target");

    let renderings = [
        format!("{snapshot}"),
        format!("{snapshot:?}"),
        format!("{snapshot:#?}"),
        format!("{rule}"),
        format!("{rule:?}"),
        format!("{rule:#?}"),
        format!("{req}"),
        format!("{req:?}"),
        format!("{req:#?}"),
        format!("{:?}", req.transform),
        format!("{:#?}", req.transform),
        format!("{}", req.transform[0]),
        format!("{:?}", req.transform[0]),
        format!("{:#?}", req.transform[0]),
        format!("{cond}"),
        format!("{cond:?}"),
        format!("{cond:#?}"),
        format!("{path}"),
        format!("{path:?}"),
        format!("{}", cond.query_string[0]),
        format!("{:?}", cond.query_string[0]),
        format!("{target}"),
        format!("{target:?}"),
    ];
    for rendered in &renderings {
        assert!(
            !rendered.contains(SECRET_TOKEN),
            "rendering leaked secret: {rendered}"
        );
        assert!(
            !rendered.contains(&regex_secret),
            "rendering leaked regex pattern: {rendered}"
        );
    }

    // Invalid second rule must not leak transform secret from first rule in error message.
    let store = PolicyStore::new();
    let err = store
        .apply(PolicySnapshot {
            revision: 1,
            mode: PolicyMode::AllowList,
            rules: vec![
                HostRule {
                    host: "api.example.com".to_string(),
                    rules: vec![RequestRule::new(
                        None,
                        vec![HeaderOp {
                            name: "Authorization".to_string(),
                            value: Some(format!("Bearer {SECRET_TOKEN}")),
                        }],
                        None,
                    )],
                },
                HostRule {
                    host: "bad host".to_string(),
                    rules: Vec::new(),
                },
            ],
            ..PolicySnapshot::default()
        })
        .expect_err("invalid policy must fail");
    assert!(
        !err.to_string().contains(SECRET_TOKEN),
        "error leaked secret: {err}"
    );
}

#[test]
fn test_summary_omits_credentials() {
    let store = PolicyStore::new();
    store
        .apply(must_decode(&format!(
            r#"{{
                "revision": 4,
                "mode": "allow_list",
                "rules": [
                    {{"host": "api.example.com", "rules": [{{"transform": [{{"name": "Authorization", "value": "Bearer {SECRET_TOKEN}"}}]}}]}},
                    {{"host": "*.internal.example.com"}}
                ]
            }}"#
        )))
        .expect("apply policy");

    let summary = store.summary();
    let encoded = serde_json::to_string(&summary).expect("serialize summary");
    assert!(
        !encoded.contains(SECRET_TOKEN),
        "summary leaked credential: {encoded}"
    );
    for want in [
        r#""revision":4"#,
        r#""mode":"allow_list""#,
        r#""allowed_hosts""#,
        r#""digest""#,
        r#""requires_inspection":true"#,
        r#""intercepted_hosts":["api.example.com"]"#,
    ] {
        assert!(
            encoded.contains(want),
            "summary {encoded} is missing {want}"
        );
    }
    assert_eq!(summary.revision, 4);
    assert_eq!(summary.allowed_hosts.len(), 2);
}

#[test]
fn test_subnet_denial_wins_over_allow() {
    let subnets = SubnetSet {
        allow: vec!["10.0.0.0/8".parse().expect("allow cidr")],
        deny: vec!["10.1.0.0/16".parse().expect("deny cidr")],
    }
    .compile()
    .expect("compile subnets");

    assert!(subnets.allows(IpAddr::V4(Ipv4Addr::new(10, 2, 3, 4))));
    assert!(!subnets.allows(IpAddr::V4(Ipv4Addr::new(10, 1, 3, 4))));
    assert!(!subnets.allows(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));
    assert!(subnets.allows(IpAddr::V6("::ffff:10.2.3.4".parse().expect("v6"))));
    assert!(!subnets.allows(IpAddr::V6("::ffff:10.1.3.4".parse().expect("v6"))));
}

#[test]
fn test_query_string_requires_canonical_list() {
    let snapshot = must_compile(
        r#"{
            "revision": 1,
            "mode": "allow_list",
            "rules": [{"host": "api.example.com", "rules": [{
                "match": {"query_string": [{"key": "op", "value": "Board"}]},
                "transform": [{"name": "X-Op", "value": "board"}]
            }]}]
        }"#,
    );
    let cond = snapshot.rules[0].rules[0]
        .match_
        .as_ref()
        .expect("match condition");
    assert_eq!(cond.query_string.len(), 1);
    assert_eq!(cond.query_string[0].key, "op");
    assert_eq!(cond.query_string[0].value, "Board");

    let map_form = r#"{
        "revision": 1,
        "mode": "allow_list",
        "rules": [{"host": "api.example.com", "rules": [{"match": {"query_string": {"op": "Board"}}}]}]
    }"#;
    assert!(
        serde_json::from_str::<PolicySnapshot>(map_form).is_err(),
        "map query_string must be rejected"
    );
}

#[test]
fn test_match_host_prefers_specific_rules() {
    let snapshot = must_compile(
        r#"{
            "revision": 1,
            "mode": "allow_list",
            "rules": [
                {"host": "*"},
                {"host": "*.github.com"},
                {"host": "*.api.github.com"},
                {"host": "gateway.example.com", "rules": [
                    {"transform": [{"name": "Authorization", "value": "Bearer gw-token"}]}
                ]}
            ]
        }"#,
    );

    let cases = [
        ("gateway.example.com", 3, true),
        ("v3.api.github.com", 2, false),
        ("gist.github.com", 1, false),
        ("example.com", 0, false),
        ("not-allowed.example", 0, false),
    ];
    for (host, want_idx, want_inspect) in cases {
        let (rule, idx) = snapshot
            .match_host(host)
            .unwrap_or_else(|| panic!("{host} matched no rule"));
        assert_eq!(idx, want_idx, "{host} matched rules[{idx}]");
        assert_eq!(
            rule.requires_inspection(),
            want_inspect,
            "{host} inspection mismatch"
        );
    }
}

#[test]
fn test_requires_inspection_covers_every_rule_kind() {
    let cases = [
        ("match only", r#"{"match": {"method": ["GET"]}}"#),
        (
            "transform only",
            &format!(
                r#"{{"transform": [{{"name": "Authorization", "value": "Bearer {SECRET_TOKEN}"}}]}}"#
            ),
        ),
        (
            "forward only",
            r#"{"forward_url": "https://proxy.example.com"}"#,
        ),
    ];
    for (name, rule) in cases {
        let snapshot = must_compile(&format!(
            r#"{{
                "revision": 1,
                "mode": "allow_list",
                "rules": [{{"host": "api.example.com", "rules": [{rule}]}}]
            }}"#
        ));
        assert!(
            snapshot.requires_inspection(),
            "{name} policy must require inspection"
        );
        let summary = snapshot.summary();
        assert!(
            summary.requires_inspection,
            "{name} summary requires_inspection must be true"
        );
        assert_eq!(summary.intercepted_hosts, vec!["api.example.com"]);
    }

    let passthrough = must_compile(
        r#"{
            "revision": 1,
            "mode": "allow_list",
            "rules": [{"host": "api.example.com"}]
        }"#,
    );
    assert!(!passthrough.requires_inspection());
    assert!(!passthrough.summary().requires_inspection);
}

#[test]
fn test_path_matches_reject_empty_variants() {
    for raw in [r#"{"exact": ""}"#, r#"{"prefix": ""}"#, r#"{"regex": ""}"#] {
        assert!(
            serde_json::from_str::<PathMatch>(raw).is_err(),
            "{raw} must be rejected"
        );
    }
    assert!(
        serde_json::from_str::<PathMatch>(r#""/repos""#).is_err(),
        "bare string path must be rejected"
    );

    let decoded: PathMatch =
        serde_json::from_str(r#"{"exact": "/repos"}"#).expect("canonical path must decode");
    assert_eq!(decoded.exact.as_deref(), Some("/repos"));

    let compiled = decoded.compile().expect("compile canonical path");
    assert!(compiled.matches("/repos"));
    assert!(!compiled.matches("/repos/1"));
}

#[test]
fn test_transform_requires_canonical_header_ops() {
    let legacy_map_transform = r#"{
        "revision": 1,
        "mode": "allow_list",
        "rules": [{"host": "api.example.com", "rules": [
            {"transform": [{"headers": {"Authorization": "Bearer x"}}]}
        ]}]
    }"#;
    assert!(
        serde_json::from_str::<PolicySnapshot>(legacy_map_transform).is_err(),
        "legacy headers map transform must be rejected"
    );

    let rule: RequestRule = serde_json::from_str(
        r#"{"transform": [{"name": "Authorization", "value": "Bearer x"}, {"name": "X-Trace"}]}"#,
    )
    .expect("canonical transform must decode");
    assert_eq!(rule.transform.len(), 2);
    assert_eq!(rule.transform[0].name, "Authorization");
    assert_eq!(rule.transform[0].value.as_deref(), Some("Bearer x"));
    assert_eq!(rule.transform[1].name, "X-Trace");
    assert!(rule.transform[1].value.is_none());

    // Also verify MatchCondition evaluation, HeaderOp application, ForwardTarget::parse, and canonical_header_key.
    assert_eq!(canonical_header_key("x-sentinel"), "X-Sentinel");
    let target =
        ForwardTarget::parse("https://[::1]:8443/v1?a=1").expect("valid IPv6 forward target");
    assert_eq!(target.hostname, "::1");
    assert_eq!(target.port, 8443);
    assert_eq!(target.host_header, "[::1]:8443");
    assert_eq!(target.raw_path, "/v1");
    assert_eq!(target.raw_query, "a=1");
    assert!(ForwardTarget::parse("https://proxy.example.com:0/path").is_err());
    assert!(ForwardTarget::parse("http://proxy.example.com").is_err());
    assert!(ForwardTarget::parse("https://user@proxy.example.com").is_err());
    assert!(ForwardTarget::parse("https://proxy.example.com/#frag").is_err());
    assert!(ForwardTarget::parse("https:///path").is_err());
    let mut headers = HeaderMap::new();
    headers.insert("x-sentinel", "val".parse().unwrap());
    headers.insert("x-trace", "remove-me".parse().unwrap());
    let mut query = BTreeMap::new();
    query.insert("op".to_string(), vec!["Board".to_string()]);
    let facts = RequestFacts {
        method: "get",
        path: "/v1/items",
        query,
        headers: &headers,
    };
    let compiled_rule = RequestRule::new(
        Some(MatchCondition {
            methods: vec!["GET".to_string()],
            path: Some(PathMatch::prefix("/v1/")),
            query_string: vec![QueryTerm {
                key: "op".to_string(),
                value: "Board".to_string(),
            }],
            headers: BTreeMap::from([("x-sentinel".to_string(), "val".to_string())]),
        }),
        rule.transform,
        None,
    )
    .compile()
    .expect("compile rule");
    assert!(compiled_rule.matches(&facts));
    for op in &compiled_rule.transform {
        op.apply(&mut headers).expect("apply header op");
    }
    assert_eq!(headers.get("authorization").unwrap(), "Bearer x");
    assert!(headers.get("x-trace").is_none());
}

// ---------------------------------------------------------------------------
// Owner-registered `.internal` service validation and VIP assignment
// ---------------------------------------------------------------------------

#[test]
fn test_normalize_service_host() {
    let valid = [
        ("board.example.internal", "board.example.internal"),
        ("BOARD.Example.INTERNAL.", "board.example.internal"),
        ("  svc-1.internal  ", "svc-1.internal"),
    ];
    for (input, want) in valid {
        let got = normalize_service_host(input)
            .unwrap_or_else(|err| panic!("normalize_service_host({input:?}) failed: {err}"));
        assert_eq!(got, want);
    }

    let invalid = [
        "",
        "internal",
        ".internal",
        "example.com",
        "api.github.com",
        "containers.internal",
        "host.containers.internal",
        "a.b.containers.internal",
        "*.internal",
        "*.example.internal",
        "127.0.0.1",
        "::1",
        "board.example.internal:443",
        "board..internal",
        "-bad.internal",
        "bad-.internal",
        "bad/path.internal",
    ];
    for input in invalid {
        assert!(
            normalize_service_host(input).is_err(),
            "normalize_service_host({input:?}) must fail"
        );
    }

    // Also exercise normalize_host / normalize_host_pattern helpers.
    assert_eq!(
        normalize_host("API.Example.COM.").unwrap(),
        "api.example.com"
    );
    assert_eq!(
        normalize_host_pattern("*.Services.Example.COM.").unwrap(),
        "*.services.example.com"
    );
    assert!(normalize_host_pattern("api.*.example.com").is_err());
}

#[test]
fn test_validate_service_specs() {
    let empty = validate_service_specs(&[]).expect("empty service list");
    assert!(empty.is_empty());

    assert!(validate_service_specs(&[ServiceSpec {
        host: "board.example.internal".to_string(),
        loopback_port: 0,
        protocol: "http".to_string(),
        server_certificate: String::new(),
    }])
    .is_err());

    assert!(validate_service_specs(&[ServiceSpec {
        host: "board.example.internal".to_string(),
        loopback_port: 4100,
        protocol: "https".to_string(),
        server_certificate: String::new(),
    }])
    .is_err());

    assert!(validate_service_specs(&[
        ServiceSpec {
            host: "board.example.internal".to_string(),
            loopback_port: 4100,
            protocol: "http".to_string(),
            server_certificate: String::new(),
        },
        ServiceSpec {
            host: "BOARD.EXAMPLE.INTERNAL.".to_string(),
            loopback_port: 4101,
            protocol: "http".to_string(),
            server_certificate: String::new(),
        },
    ])
    .is_err());

    // tls-http requires valid DER certificate; http rejects non-empty certificate.
    let cert_b64 = generate_test_cert_der_base64("local-sandbox-service.internal");
    assert!(!parse_service_certificate_der(&cert_b64)
        .expect("valid cert DER")
        .is_empty());
    assert!(validate_service_specs(&[ServiceSpec {
        host: "board.example.internal".to_string(),
        loopback_port: 4100,
        protocol: "tls-http".to_string(),
        server_certificate: String::new(),
    }])
    .is_err());
    assert!(validate_service_specs(&[ServiceSpec {
        host: "board.example.internal".to_string(),
        loopback_port: 4100,
        protocol: "http".to_string(),
        server_certificate: cert_b64.clone(),
    }])
    .is_err());
    assert!(validate_service_specs(&[ServiceSpec {
        host: "board.example.internal".to_string(),
        loopback_port: 4100,
        protocol: "tls-http".to_string(),
        server_certificate: cert_b64,
    }])
    .is_ok());

    let too_many: Vec<ServiceSpec> = (0..=MAX_SERVICES)
        .map(|i| ServiceSpec {
            host: format!("svc-{i}.internal"),
            loopback_port: u16::try_from(4100 + i).expect("port fits"),
            protocol: "http".to_string(),
            server_certificate: String::new(),
        })
        .collect();
    assert!(validate_service_specs(&too_many).is_err());
}

#[test]
fn test_service_store_lifecycle_and_vip_stability() {
    let store = ServiceStore::new();

    let (removed, changed) = store
        .apply(&[ServiceSpec {
            host: "board.example.internal".to_string(),
            loopback_port: 41001,
            protocol: "http".to_string(),
            server_certificate: String::new(),
        }])
        .expect("first apply");
    assert!(changed && removed.is_empty());
    let route = store
        .by_host("board.example.internal")
        .expect("route present");
    assert_eq!(
        route.virtual_ip,
        "198.19.254.1".parse::<IpAddr>().expect("vip")
    );

    // Idempotent re-apply produces no change and no removals.
    let (removed, changed) = store
        .apply(&[ServiceSpec {
            host: "BOARD.example.internal.".to_string(),
            loopback_port: 41001,
            protocol: "http".to_string(),
            server_certificate: String::new(),
        }])
        .expect("idempotent apply");
    assert!(!changed && removed.is_empty());

    // Retarget keeps the same virtual IP and reports the old loopback port as removed.
    let (removed, changed) = store
        .apply(&[ServiceSpec {
            host: "board.example.internal".to_string(),
            loopback_port: 41002,
            protocol: "http".to_string(),
            server_certificate: String::new(),
        }])
        .expect("retarget apply");
    assert!(changed);
    assert_eq!(removed.len(), 1);
    assert_eq!(removed[0].loopback_port, 41001);
    let retargeted = store
        .by_host("board.example.internal")
        .expect("retargeted route");
    assert_eq!(retargeted.virtual_ip, route.virtual_ip);
    assert_eq!(retargeted.loopback_port, 41002);

    // Clearing empties the store and reports the removed route.
    let (removed, changed) = store.apply(&[]).expect("clear apply");
    assert!(changed);
    assert_eq!(removed.len(), 1);
    assert_eq!(removed[0].loopback_port, 41002);
    assert!(store.by_host("board.example.internal").is_none());
}

#[test]
fn test_revoke_permanently_clears_services_and_policy() {
    let services = ServiceStore::new();
    services
        .apply(&[ServiceSpec {
            host: "board.example.internal".to_string(),
            loopback_port: 41001,
            protocol: "http".to_string(),
            server_certificate: String::new(),
        }])
        .expect("apply service");
    let route = services
        .by_host("board.example.internal")
        .expect("active route");
    assert!(services.matches(&route.host, route.loopback_port, route.generation));

    let removed = services.revoke();
    assert_eq!(removed.len(), 1);
    assert_eq!(removed[0].host, "board.example.internal");
    assert!(services.by_host("board.example.internal").is_none());
    assert!(services.by_ip(route.virtual_ip).is_none());
    assert!(!services.matches(&route.host, route.loopback_port, route.generation));
    assert!(services.summary().is_empty());
    assert_eq!(
        services
            .apply(&[ServiceSpec {
                host: "board.example.internal".to_string(),
                loopback_port: 41001,
                protocol: "http".to_string(),
                server_certificate: String::new(),
            }])
            .unwrap_err(),
        NetError::ServicesRevoked
    );
    assert_eq!(services.apply(&[]).unwrap_err(), NetError::ServicesRevoked);
    assert!(services.revoke().is_empty());

    let policies = PolicyStore::new();
    policies
        .apply(PolicySnapshot {
            revision: 1,
            mode: PolicyMode::AllowList,
            allowed_hosts: vec!["api.example.com".to_string()],
            ..PolicySnapshot::default()
        })
        .expect("apply policy");
    assert!(!policies.is_revoked());
    policies.revoke();
    assert!(policies.is_revoked());
    let after = policies.current();
    assert_eq!(after.mode, PolicyMode::DenyAll);
    assert_eq!(after.revision, 2);
    assert!(after.allowed_hosts.is_empty());
    assert!(!policies.allows_host("api.example.com"));

    policies.revoke();
    assert_eq!(policies.current().revision, 2);
    assert_eq!(
        policies
            .apply(PolicySnapshot {
                revision: 3,
                mode: PolicyMode::AllowList,
                allowed_hosts: vec!["api.example.com".to_string()],
                ..PolicySnapshot::default()
            })
            .unwrap_err(),
        NetError::AuthorityRevoked
    );
}

#[test]
fn test_snapshot_match_exact_host_ignores_wildcards() {
    let store = PolicyStore::new();
    store
        .apply(PolicySnapshot {
            revision: 1,
            mode: PolicyMode::AllowList,
            rules: vec![
                HostRule {
                    host: "*".to_string(),
                    rules: Vec::new(),
                },
                HostRule {
                    host: "*.internal".to_string(),
                    rules: Vec::new(),
                },
                HostRule {
                    host: "board.example.internal".to_string(),
                    rules: Vec::new(),
                },
            ],
            ..PolicySnapshot::default()
        })
        .expect("apply rules");

    let snap = store.current();
    assert!(snap.match_exact_host("other.internal").is_none());
    let (rule, idx) = snap
        .match_exact_host("BOARD.EXAMPLE.INTERNAL.")
        .expect("exact host match");
    assert_eq!(idx, 2);
    assert_eq!(rule.host, "board.example.internal");
}

#[test]
fn test_is_reserved_service_host_and_vip() {
    for host in [
        "board.example.internal",
        "BOARD.Example.INTERNAL.",
        "board.example.internal:443",
        "absent.internal",
        "sub.absent.internal.",
        "notcontainers.internal",
        "internal",
        "INTERNAL.",
    ] {
        assert!(
            is_reserved_service_host(host),
            "is_reserved_service_host({host:?}) = false, want true"
        );
    }

    for host in [
        "",
        "containers.internal",
        "CONTAINERS.INTERNAL.",
        "host.containers.internal",
        "gateway.containers.internal",
        "a.b.containers.internal.",
        "example.com",
        "internal.example.com",
        "127.0.0.1",
        "[::1]:443",
    ] {
        assert!(
            !is_reserved_service_host(host),
            "is_reserved_service_host({host:?}) = true, want false"
        );
    }

    for addr in ["198.19.254.1", "198.19.254.254", "::ffff:198.19.254.7"] {
        assert!(
            is_service_vip(addr.parse().expect("addr")),
            "is_service_vip({addr}) must be true"
        );
    }
    for addr in ["198.19.253.1", "93.184.216.34", "127.0.0.1", "::1"] {
        assert!(
            !is_service_vip(addr.parse().expect("addr")),
            "is_service_vip({addr}) must be false"
        );
    }
}

#[test]
fn test_service_store_remove_and_readd_advances_generation() {
    let store = ServiceStore::new();
    store
        .apply(&[ServiceSpec {
            host: "board.example.internal".to_string(),
            loopback_port: 41001,
            protocol: "http".to_string(),
            server_certificate: String::new(),
        }])
        .expect("initial apply");
    let first = store
        .by_host("board.example.internal")
        .expect("initial route");
    assert_ne!(first.generation, 0);

    // Adding an unrelated service keeps board's generation unchanged.
    store
        .apply(&[
            ServiceSpec {
                host: "board.example.internal".to_string(),
                loopback_port: 41001,
                protocol: "http".to_string(),
                server_certificate: String::new(),
            },
            ServiceSpec {
                host: "other.internal".to_string(),
                loopback_port: 42000,
                protocol: "http".to_string(),
                server_certificate: String::new(),
            },
        ])
        .expect("add unrelated service");
    let preserved = store
        .by_host("board.example.internal")
        .expect("preserved route");
    assert_eq!(preserved.generation, first.generation);

    // Removing and re-adding the exact same host and port allocates a new generation
    // while keeping the sticky VIP.
    let (removed, changed) = store.apply(&[]).expect("clear services");
    assert!(changed && removed.len() == 2);

    store
        .apply(&[ServiceSpec {
            host: "board.example.internal".to_string(),
            loopback_port: 41001,
            protocol: "http".to_string(),
            server_certificate: String::new(),
        }])
        .expect("re-add service");
    let readded = store
        .by_host("board.example.internal")
        .expect("re-added route");
    assert_eq!(readded.virtual_ip, first.virtual_ip);
    assert_ne!(readded.generation, first.generation);
    assert!(!store.matches("board.example.internal", 41001, first.generation));
    assert!(store.matches("board.example.internal", 41001, readded.generation));
}

// ---------------------------------------------------------------------------
// local-sandbox-core conversion parity
// ---------------------------------------------------------------------------

#[test]
fn test_conversion_parity_from_core_network_policy_and_request() {
    // 1. Full NetworkPolicy -> PolicySnapshot via SetNetworkPolicyRequest.
    let future = now_unix_ms() + 120_000;
    let core_policy = NetworkPolicy {
        mode: NetworkPolicyMode::AllowList,
        rules: vec![CoreHostRule {
            host: "API.Example.com.".to_string(),
            rules: vec![CoreRequestRule {
                match_: Some(CoreMatchCondition {
                    method: vec!["post".to_string()],
                    path: Some(CorePathMatch {
                        exact: None,
                        prefix: Some("/v1/".to_string()),
                        regex: None,
                    }),
                    query_string: vec![QueryParamMatch {
                        key: "op".to_string(),
                        value: "Board".to_string(),
                    }],
                    headers: BTreeMap::from([("x-sentinel".to_string(), "ok".to_string())]),
                }),
                transform: vec![
                    HeaderTransform {
                        name: "Authorization".to_string(),
                        value: Some(format!("Bearer {SECRET_TOKEN}")),
                    },
                    HeaderTransform {
                        name: "X-Remove".to_string(),
                        value: None,
                    },
                ],
                forward_url: Some("https://proxy.example.com:8443/base?a=1".to_string()),
            }],
        }],
        subnets: SubnetPolicy {
            allow: vec!["10.0.0.0/8".to_string()],
            deny: vec!["10.1.0.0/16".to_string()],
        },
    };
    let mut req = SetNetworkPolicyRequest::from_policy(core_policy);
    req.expires_at_unix_ms = Some(future);

    let snap = PolicySnapshot::from_core_request(&req, 7)
        .expect("from_core_request")
        .normalize()
        .expect("normalize converted request");
    assert_eq!(snap.revision, 7);
    assert_eq!(snap.mode, PolicyMode::AllowList);
    assert_eq!(snap.expires_at_unix_ms, future);
    assert_eq!(snap.allowed_hosts, vec!["api.example.com"]);
    assert!(snap.requires_inspection());
    assert!(snap.validate_lease().is_ok());
    assert!(snap.subnets.allows(IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1))));
    assert!(!snap.subnets.allows(IpAddr::V4(Ipv4Addr::new(10, 1, 0, 1))));
    let rr = &snap.rules[0].rules[0];
    let target = rr.forward_target().expect("compiled forward target");
    assert_eq!(target.hostname, "proxy.example.com");
    assert_eq!(target.port, 8443);
    assert_eq!(target.raw_path, "/base");
    assert_eq!(target.raw_query, "a=1");

    // 2. Direct PolicySnapshot::from_core_policy parity for AllowAll & DenyAll.
    let allow_all = PolicySnapshot::from_core_policy(
        &NetworkPolicy {
            mode: NetworkPolicyMode::AllowAll,
            rules: Vec::new(),
            subnets: SubnetPolicy::default(),
        },
        8,
        0,
    )
    .expect("allow_all from_core_policy")
    .normalize()
    .expect("normalize");
    assert_eq!(allow_all.mode, PolicyMode::AllowAll);
    assert_eq!(allow_all.revision, 8);

    let deny_all = PolicySnapshot::from_core_policy(&NetworkPolicy::deny_all(), 9, 0)
        .expect("deny_all from_core_policy")
        .normalize()
        .expect("normalize");
    assert_eq!(deny_all.mode, PolicyMode::DenyAll);
    assert_eq!(deny_all.revision, 9);

    // 3. Legacy SetNetworkPolicyRequest without `policy` field converts allowed_hosts.
    let legacy_req = SetNetworkPolicyRequest {
        expires_at_unix_ms: None,
        mode: NetworkPolicyMode::AllowList,
        allowed_hosts: vec!["B.Example.com".to_string(), "a.example.com".to_string()],
        demands: NetworkPolicyDemands::default(),
        policy: None,
    };
    let legacy_snap = PolicySnapshot::from_core_request(&legacy_req, 10)
        .expect("legacy from_core_request")
        .normalize()
        .expect("normalize");
    assert_eq!(
        legacy_snap.allowed_hosts,
        vec!["a.example.com", "b.example.com"]
    );
    assert!(!legacy_snap.requires_inspection());

    // 4. Legacy request with demands but no `policy` maps to NetError::Unsupported.
    let unsupported_req = SetNetworkPolicyRequest {
        expires_at_unix_ms: None,
        mode: NetworkPolicyMode::AllowList,
        allowed_hosts: vec!["a.example.com".to_string()],
        demands: NetworkPolicyDemands {
            transforms: true,
            ..NetworkPolicyDemands::default()
        },
        policy: None,
    };
    let err = PolicySnapshot::from_core_request(&unsupported_req, 11)
        .expect_err("unsupported legacy demands must fail");
    assert!(matches!(err, NetError::Unsupported(_)));

    // 5. Core NetworkPolicy allows up to 2048B regex, while local-sandbox-net enforces 512B.
    let long_regex_req = SetNetworkPolicyRequest::from_policy(NetworkPolicy {
        mode: NetworkPolicyMode::AllowList,
        rules: vec![CoreHostRule {
            host: "api.example.com".to_string(),
            rules: vec![CoreRequestRule {
                match_: Some(CoreMatchCondition {
                    method: Vec::new(),
                    path: Some(CorePathMatch {
                        exact: None,
                        prefix: None,
                        regex: Some("a".repeat(600)),
                    }),
                    query_string: Vec::new(),
                    headers: BTreeMap::new(),
                }),
                transform: Vec::new(),
                forward_url: None,
            }],
        }],
        subnets: SubnetPolicy::default(),
    });
    let converted =
        PolicySnapshot::from_core_request(&long_regex_req, 12).expect("core allows 600B regex");
    assert!(
        converted.normalize().is_err(),
        "net policy must enforce 512B regex limit"
    );
}

#[test]
fn test_conversion_parity_from_core_helper_service_spec() {
    let cert_b64 = generate_test_cert_der_base64("local-sandbox-service.internal");
    let helper_specs = [
        NetworkServiceSpec {
            host: "API.Board.INTERNAL.".to_string(),
            loopback_port: 41001,
            protocol: "http".to_string(),
            server_certificate: String::new(),
        },
        NetworkServiceSpec {
            host: "tls.board.internal".to_string(),
            loopback_port: 41002,
            protocol: "tls-http".to_string(),
            server_certificate: cert_b64.clone(),
        },
    ];

    let specs: Vec<ServiceSpec> = helper_specs.iter().map(ServiceSpec::from).collect();
    let store = ServiceStore::new();
    let (removed, changed) = store.apply(&specs).expect("apply converted service specs");
    assert!(changed && removed.is_empty());

    let http_route = store.by_host("api.board.internal").expect("http route");
    assert_eq!(http_route.loopback_port, 41001);
    assert_eq!(http_route.protocol, "http");
    assert!(http_route.server_certificate.is_empty());

    let tls_route = store.by_host("tls.board.internal").expect("tls route");
    assert_eq!(tls_route.loopback_port, 41002);
    assert_eq!(tls_route.protocol, "tls-http");
    assert_eq!(tls_route.server_certificate, cert_b64);
    assert_ne!(http_route.virtual_ip, tls_route.virtual_ip);
    assert!(is_service_vip(http_route.virtual_ip));
    assert!(is_service_vip(tls_route.virtual_ip));
}
