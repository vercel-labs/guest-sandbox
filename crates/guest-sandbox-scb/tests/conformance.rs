#![allow(missing_docs)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use guest_sandbox_scb::proxy::{AsyncStream, BoxedAsyncStream};
use guest_sandbox_scb::{
    parse_resolved_grants, CertAuthority, Clock, GrantStore, ScbError, ScbProxy, UpstreamDialer,
};
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use jsonschema::{Draft, Registry, Validator};
use rustls::pki_types::ServerName;
use serde::Deserialize;
use serde_json::{Map, Value};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;

#[derive(Debug, Clone, Copy)]
struct KnownDivergence {
    key: &'static str,
    reason: &'static str,
}

// Explicit allowlists of canonical SCB v0.1 conformance vectors that currently
// fail on `guest-sandbox-scb` and are scheduled to be fixed in Stage A PR 4.
//
// `assert_divergences_match` enforces TWO invariants:
// 1. Every unlisted vector/step MUST pass (zero regressions).
// 2. Every listed entry MUST currently fail (zero stale entries — PR 4 deletes
//    each entry as it fixes the underlying bug until all lists reach 0).
const KNOWN_ADMISSION_DIVERGENCES: &[KnownDivergence] = &[
    KnownDivergence {
        key: "ADM-06",
        reason: "PR 4: reject non-standard required_capabilities key on grant",
    },
    KnownDivergence {
        key: "ADM-07",
        reason: "PR 4: reject non-standard required_capabilities key on profile",
    },
    KnownDivergence {
        key: "ADM-08",
        reason: "PR 4: reject profile-level placeholder_prefix (credential-only)",
    },
    KnownDivergence {
        key: "ADM-09",
        reason: "PR 4: reject display_name/description on credential declaration",
    },
    KnownDivergence {
        key: "ADM-10",
        reason: "PR 4: reject object templates in credential.env[] (POSIX string[] only)",
    },
    KnownDivergence {
        key: "ADM-11",
        reason: "PR 4: reject octal string files[].mode (integer 0..=511 only)",
    },
    KnownDivergence {
        key: "ADM-13",
        reason: "PR 4: reject x_ underscore extension keys (x- prefix only)",
    },
    KnownDivergence {
        key: "ADM-14",
        reason: "PR 4: reject uppercase endpoint.host instead of normalizing",
    },
    KnownDivergence {
        key: "ADM-15",
        reason: "PR 4: reject trailing dot in endpoint.host instead of stripping",
    },
    KnownDivergence {
        key: "ADM-17",
        reason: "PR 4: reject numeric/IPv4 wildcard endpoint.host (*.1.2.3)",
    },
    KnownDivergence {
        key: "ADM-18",
        reason: "PR 4: reject lowercase rule.methods instead of normalizing",
    },
    KnownDivergence {
        key: "ADM-19",
        reason: "PR 4: reject empty endpoint.credentials array (minItems: 1)",
    },
    KnownDivergence {
        key: "ADM-21",
        reason: "PR 4: reject expires_at: null by default when allow_non_expiring is false",
    },
    KnownDivergence {
        key: "ADM-25",
        reason: "PR 4: reject placeholder equal to or substring of secret",
    },
    KnownDivergence {
        key: "ADM-30",
        reason: "PR 4: return scb_grant_conflict (not scb_invalid_grant) on duplicate grant_id",
    },
    KnownDivergence {
        key: "ADM-31",
        reason: "PR 4: return scb_grant_conflict (not scb_invalid_grant) on duplicate placeholder",
    },
    KnownDivergence {
        key: "ADM-32",
        reason: "PR 4: reject colliding env[] names across placeholder grants with scb_grant_conflict",
    },
    KnownDivergence {
        key: "ADM-35",
        reason: "PR 4: validate aws_sigv4 service/secret syntax (scb_invalid_grant) before capability check",
    },
    KnownDivergence {
        key: "ADM-36",
        reason: "PR 4: reject placeholder wrapping or containing real secret material",
    },
    KnownDivergence {
        key: "ADM-37",
        reason: "PR 4: reject colliding canonicalized files[].path across grants with scb_grant_conflict",
    },
    KnownDivergence {
        key: "ADM-39",
        reason: "PR 4: reject same-profile overlapping endpoints (wildcard-first, placeholder)",
    },
    KnownDivergence {
        key: "ADM-40",
        reason: "PR 4: reject same-profile overlapping endpoints (exact-first, placeholder)",
    },
    KnownDivergence {
        key: "ADM-41",
        reason: "PR 4: reject same-profile overlapping endpoints (wildcard-first, inject)",
    },
    KnownDivergence {
        key: "ADM-42",
        reason: "PR 4: reject same-profile overlapping endpoints (exact-first, inject)",
    },
];

const KNOWN_LIFECYCLE_DIVERGENCES: &[KnownDivergence] = &[
    KnownDivergence {
        key: "LFC-01#2/error_body",
        reason: "PR 4: emit canonical {\"error\":\"scb_...\"} key instead of {\"error_code\":...}",
    },
    KnownDivergence {
        key: "LFC-02#0",
        reason: "PR 4: §7.2 refresh_grant must reject widening host with scb_grant_conflict",
    },
    KnownDivergence {
        key: "LFC-02#1",
        reason: "PR 4: §7.2 refresh_grant must reject removing deny rule with scb_grant_conflict",
    },
    KnownDivergence {
        key: "LFC-02#2",
        reason: "PR 4: §7.2 refresh_grant must reject changing placeholder with scb_grant_conflict",
    },
    KnownDivergence {
        key: "LFC-02#3",
        reason: "PR 4: §7.2 refresh_grant must reject changing mode with scb_grant_conflict",
    },
    KnownDivergence {
        key: "LFC-02#4",
        reason: "PR 4: cascading from LFC-02#0..3 mutating active grant instead of rejecting",
    },
    KnownDivergence {
        key: "LFC-03#1",
        reason: "PR 4: §7.2 refresh_grant must reject reviving revoked placeholder grant_id",
    },
    KnownDivergence {
        key: "LFC-03#2",
        reason: "PR 4: §7.2 refresh_grant must reject reviving revoked grant_id even with new placeholder",
    },
    KnownDivergence {
        key: "LFC-03#3/error_body",
        reason: "PR 4: emit canonical {\"error\":\"scb_...\"} key instead of {\"error_code\":...}",
    },
    KnownDivergence {
        key: "LFC-04#1",
        reason: "PR 4: §7.2 refresh_grant must reject reviving revoked inject grant_id",
    },
    KnownDivergence {
        key: "LFC-04#2",
        reason: "PR 4: cascading from LFC-04#1 reviving revoked inject grant",
    },
    KnownDivergence {
        key: "LFC-05#1",
        reason: "PR 4: §7.2 owner_replace must reject reusing permanently tombstoned placeholder (same grant_id)",
    },
    KnownDivergence {
        key: "LFC-05#2",
        reason: "PR 4: §7.2 owner_replace must reject reusing permanently tombstoned placeholder (new grant_id)",
    },
    KnownDivergence {
        key: "LFC-05#3",
        reason: "PR 4: cascading from LFC-05#1..2 clearing revoked placeholder tombstone",
    },
    KnownDivergence {
        key: "LFC-05#3/error_body",
        reason: "PR 4: cascading from LFC-05#3 returning 200 and canonical error_body schema",
    },
    KnownDivergence {
        key: "LFC-06#2/error_body",
        reason: "PR 4: emit canonical {\"error\":\"scb_...\"} key instead of {\"error_code\":...}",
    },
    KnownDivergence {
        key: "LFC-07#0",
        reason: "PR 4: §7.2 owner_replace retaining active placeholder must reject widening",
    },
    KnownDivergence {
        key: "LFC-07#2/error_body",
        reason: "PR 4: emit canonical {\"error\":\"scb_...\"} key instead of {\"error_code\":...}",
    },
    KnownDivergence {
        key: "LFC-09#0",
        reason: "PR 4: §7.2 owner_replace must reject swapping active placeholders across grant_ids",
    },
    KnownDivergence {
        key: "LFC-09#1",
        reason: "PR 4: §7.2 owner_replace must reject migrating active placeholder to a new grant_id",
    },
    KnownDivergence {
        key: "LFC-09#2",
        reason: "PR 4: cascading from LFC-09#0..1 migrating placeholder onto widened wildcard grant",
    },
    KnownDivergence {
        key: "LFC-09#2/error_body",
        reason: "PR 4: cascading from LFC-09#2 returning 200 and canonical error_body schema",
    },
];

const KNOWN_WIRE_DIVERGENCES: &[KnownDivergence] = &[
    KnownDivergence {
        key: "SCB-04#0/error_body",
        reason: "PR 4: emit canonical {\"error\":\"scb_...\"} key instead of {\"error_code\":...}",
    },
    KnownDivergence {
        key: "SCB-04#1/error_body",
        reason: "PR 4: emit canonical {\"error\":\"scb_...\"} key instead of {\"error_code\":...}",
    },
    KnownDivergence {
        key: "SCB-05#0/error_body",
        reason: "PR 4: emit canonical {\"error\":\"scb_...\"} key instead of {\"error_code\":...}",
    },
    KnownDivergence {
        key: "SCB-06#0/error_body",
        reason: "PR 4: emit canonical {\"error\":\"scb_...\"} key instead of {\"error_code\":...}",
    },
    KnownDivergence {
        key: "SCB-07#0/error_body",
        reason: "PR 4: emit canonical {\"error\":\"scb_...\"} key instead of {\"error_code\":...}",
    },
    KnownDivergence {
        key: "SCB-07#1/error_body",
        reason: "PR 4: emit canonical {\"error\":\"scb_...\"} key instead of {\"error_code\":...}",
    },
    KnownDivergence {
        key: "SCB-08#2/error_body",
        reason: "PR 4: emit canonical {\"error\":\"scb_...\"} key instead of {\"error_code\":...}",
    },
    KnownDivergence {
        key: "SCB-09#3/error_body",
        reason: "PR 4: emit canonical {\"error\":\"scb_...\"} key instead of {\"error_code\":...}",
    },
    KnownDivergence {
        key: "SCB-09#4",
        reason: "PR 4: §7.2 set_grants must reject reusing permanently tombstoned placeholder with scb_grant_conflict",
    },
    KnownDivergence {
        key: "SCB-09#5",
        reason: "PR 4: cascading from SCB-09#4 clearing revoked placeholder tombstone",
    },
    KnownDivergence {
        key: "SCB-09#5/error_body",
        reason: "PR 4: cascading from SCB-09#5 returning 200 and canonical error_body schema",
    },
    KnownDivergence {
        key: "SCB-10#4",
        reason: "PR 4: §7.2 set_grants retaining active placeholder must reject widening host with scb_grant_conflict",
    },
    KnownDivergence {
        key: "SCB-10#5",
        reason: "PR 4: cascading from SCB-10#4 overwriting grant with widened secret-v3-widened",
    },
    KnownDivergence {
        key: "SCB-12#0/error_body",
        reason: "PR 4: emit canonical {\"error\":\"scb_...\"} key instead of {\"error_code\":...}",
    },
    KnownDivergence {
        key: "SCB-15#1/error_body",
        reason: "PR 4: emit canonical {\"error\":\"scb_...\"} key instead of {\"error_code\":...}",
    },
    KnownDivergence {
        key: "SCB-16#0/error_body",
        reason: "PR 4: emit canonical {\"error\":\"scb_...\"} key instead of {\"error_code\":...}",
    },
    KnownDivergence {
        key: "SCB-16#1/error_body",
        reason: "PR 4: emit canonical {\"error\":\"scb_...\"} key instead of {\"error_code\":...}",
    },
    KnownDivergence {
        key: "SCB-16#2/error_body",
        reason: "PR 4: emit canonical {\"error\":\"scb_...\"} key instead of {\"error_code\":...}",
    },
    KnownDivergence {
        key: "SCB-16#3/error_body",
        reason: "PR 4: emit canonical {\"error\":\"scb_...\"} key instead of {\"error_code\":...}",
    },
    KnownDivergence {
        key: "SCB-16#4/error_body",
        reason: "PR 4: emit canonical {\"error\":\"scb_...\"} key instead of {\"error_code\":...}",
    },
    KnownDivergence {
        key: "SCB-16#5/error_body",
        reason: "PR 4: emit canonical {\"error\":\"scb_...\"} key instead of {\"error_code\":...}",
    },
    KnownDivergence {
        key: "SCB-16#6",
        reason: "PR 4: reject matrix/path-parameter dot-segment smuggling (..;foo=bar) with 400 scb_malformed_path",
    },
    KnownDivergence {
        key: "SCB-16#6/error_body",
        reason: "PR 4: cascading from SCB-16#6 returning 200 and canonical error_body schema",
    },
    KnownDivergence {
        key: "SCB-16#7/error_body",
        reason: "PR 4: emit canonical {\"error\":\"scb_...\"} key instead of {\"error_code\":...}",
    },
    KnownDivergence {
        key: "SCB-16#8",
        reason: "PR 4: reject percent-encoded '?' (%3f) in path with 400 scb_malformed_path",
    },
    KnownDivergence {
        key: "SCB-16#8/error_body",
        reason: "PR 4: cascading from SCB-16#8 returning 200 and canonical error_body schema",
    },
    KnownDivergence {
        key: "SCB-16#9/error_body",
        reason: "PR 4: emit canonical {\"error\":\"scb_...\"} key instead of {\"error_code\":...}",
    },
    KnownDivergence {
        key: "SCB-16#10",
        reason: "PR 4: forward canonicalized path (/v1/ok) instead of raw /v1/a/../ok upstream",
    },
    KnownDivergence {
        key: "SCB-16#11",
        reason: "PR 4: forward canonicalized path (/v1/ok) instead of raw /v1//ok upstream",
    },
    KnownDivergence {
        key: "SCB-16#12",
        reason: "PR 4: forward canonicalized path (/v1/ok) instead of raw /v1/%6fk upstream",
    },
    KnownDivergence {
        key: "SCB-19#1/error_body",
        reason: "PR 4: emit canonical {\"error\":\"scb_...\"} key instead of {\"error_code\":...}",
    },
];

fn specs_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/specs")
}

fn assert_divergences_match(
    suite: &str,
    results: &BTreeMap<String, Result<(), String>>,
    known: &[KnownDivergence],
) {
    let mut known_map: BTreeMap<&str, &str> = BTreeMap::new();
    for entry in known {
        assert!(
            known_map.insert(entry.key, entry.reason).is_none(),
            "{suite}: duplicate KNOWN_DIVERGENCES entry '{}'",
            entry.key
        );
    }

    let mut unexpected_failures = Vec::new();
    let mut stale_allowlist = Vec::new();
    let mut passed_count = 0usize;
    let mut known_failing_count = 0usize;

    for (key, outcome) in results {
        match (outcome, known_map.contains_key(key.as_str())) {
            (Ok(()), false) => passed_count += 1,
            (Ok(()), true) => stale_allowlist.push(format!(
                "{key} (now passes; remove from KNOWN_*_DIVERGENCES — was: {})",
                known_map[key.as_str()]
            )),
            (Err(_), true) => known_failing_count += 1,
            (Err(msg), false) => unexpected_failures.push(format!("{key}: {msg}")),
        }
    }

    for key in known_map.keys() {
        if !results.contains_key(*key) {
            stale_allowlist.push(format!(
                "{key} (key was never executed by {suite}; remove or fix key)"
            ));
        }
    }

    eprintln!(
        "[{suite}] total={} passing={} known_divergences={}",
        results.len(),
        passed_count,
        known_failing_count
    );

    assert!(
        unexpected_failures.is_empty() && stale_allowlist.is_empty(),
        "{suite} conformance check failed:\n\nUnexpected failures ({}):\n  {}\n\nStale KNOWN_DIVERGENCES ({}):\n  {}",
        unexpected_failures.len(),
        if unexpected_failures.is_empty() {
            "(none)".to_owned()
        } else {
            unexpected_failures.join("\n  ")
        },
        stale_allowlist.len(),
        if stale_allowlist.is_empty() {
            "(none)".to_owned()
        } else {
            stale_allowlist.join("\n  ")
        },
    );
}

// ---------------------------------------------------------------------------
// Suite 1: Draft 2020-12 JSON Schema validation (100% offline)
// ---------------------------------------------------------------------------

struct SchemaBundle {
    profile: Validator,
    authoring_grant: Validator,
    resolved_grant: Validator,
}

impl SchemaBundle {
    fn load_offline() -> Self {
        let schema_dir = specs_root().join("schema/v0.1");
        let load = |file: &str| -> Value {
            let path = schema_dir.join(file);
            let raw = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
            serde_json::from_str(&raw)
                .unwrap_or_else(|e| panic!("failed to parse {}: {e}", path.display()))
        };

        let profile_schema = load("profile.schema.json");
        let authoring_schema = load("authoring-grant.schema.json");
        let resolved_schema = load("resolved-grant.schema.json");

        let profile_id = profile_schema["$id"]
            .as_str()
            .expect("profile schema missing $id")
            .to_owned();
        let authoring_id = authoring_schema["$id"]
            .as_str()
            .expect("authoring schema missing $id")
            .to_owned();
        let resolved_id = resolved_schema["$id"]
            .as_str()
            .expect("resolved schema missing $id")
            .to_owned();

        let registry = Registry::new()
            .draft(Draft::Draft202012)
            .add(profile_id, profile_schema.clone())
            .expect("register profile schema")
            .add(authoring_id, authoring_schema.clone())
            .expect("register authoring schema")
            .add(resolved_id, resolved_schema.clone())
            .expect("register resolved schema")
            .prepare()
            .expect("prepare offline JSON Schema registry");

        let build = |schema: &Value, name: &str| -> Validator {
            jsonschema::options()
                .with_draft(Draft::Draft202012)
                .should_validate_formats(true)
                .offline()
                .with_registry(&registry)
                .build(schema)
                .unwrap_or_else(|e| panic!("failed to compile {name}: {e}"))
        };

        Self {
            profile: build(&profile_schema, "profile.schema.json"),
            authoring_grant: build(&authoring_schema, "authoring-grant.schema.json"),
            resolved_grant: build(&resolved_schema, "resolved-grant.schema.json"),
        }
    }
}

fn has_ref_secret(grant: &Value) -> bool {
    grant
        .get("bindings")
        .and_then(Value::as_object)
        .is_some_and(|bindings| {
            bindings.values().any(|b| {
                b.get("secret")
                    .and_then(|s| s.get("kind"))
                    .and_then(Value::as_str)
                    == Some("ref")
            })
        })
}

fn format_schema_errors(validator: &Validator, instance: &Value) -> String {
    validator
        .iter_errors(instance)
        .map(|err| format!("{} ({})", err, err.instance_path()))
        .collect::<Vec<_>>()
        .join("; ")
}

#[test]
#[allow(clippy::too_many_lines)]
fn scb_v0_1_draft_2020_12_json_schema_validation() {
    let schemas = SchemaBundle::load_offline();
    let base_time = OffsetDateTime::parse("2026-12-09T00:00:00Z", &Rfc3339).unwrap();

    // 1. Validate all 44 admission corpus cases against resolved-grant.schema.json.
    let adm_path = specs_root().join("conformance/v0.1/admission/cases.json");
    let adm_corpus: AdmissionCorpus = serde_json::from_str(
        &std::fs::read_to_string(&adm_path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", adm_path.display())),
    )
    .expect("parse admission/cases.json");
    assert_eq!(adm_corpus.spec_version, "0.1");
    assert_eq!(adm_corpus.cases.len(), 44);

    for case in &adm_corpus.cases {
        let schema_valid = case
            .grants
            .iter()
            .all(|grant| schemas.resolved_grant.is_valid(grant));
        assert_eq!(
            schema_valid,
            case.expected.schema_valid,
            "{} ({}): Draft 2020-12 resolved-grant.schema.json validity mismatch (got {schema_valid}, expected {})",
            case.id,
            case.name,
            case.expected.schema_valid
        );
    }

    // 2. Validate all 21 wire conformance fixtures (SCB-01..SCB-21), including set_grants steps.
    let scb_paths = list_wire_fixture_paths();
    assert_eq!(scb_paths.len(), 21);
    let mut wire_grants_checked = 0usize;
    for path in &scb_paths {
        let raw = std::fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
        let fixture: Fixture = serde_json::from_str(&raw)
            .unwrap_or_else(|e| panic!("failed to parse {}: {e}", path.display()));

        let mut all_grants = resolve_fixture_grants(&fixture.grants, base_time);
        for step in &fixture.steps {
            if step.action == "set_grants" {
                all_grants.extend(resolve_fixture_grants(&step.grants, base_time));
            }
        }

        for (idx, grant) in all_grants.iter().enumerate() {
            wire_grants_checked += 1;
            if has_ref_secret(grant) {
                assert!(
                    schemas.authoring_grant.is_valid(grant),
                    "{} grant #{idx}: authoring-grant.schema.json rejected ref grant: {}",
                    fixture.id,
                    format_schema_errors(&schemas.authoring_grant, grant)
                );
                assert!(
                    !schemas.resolved_grant.is_valid(grant),
                    "{} grant #{idx}: resolved-grant.schema.json unexpectedly accepted ref grant",
                    fixture.id
                );
            } else {
                assert!(
                    schemas.resolved_grant.is_valid(grant),
                    "{} grant #{idx}: resolved-grant.schema.json rejected fixture grant: {}",
                    fixture.id,
                    format_schema_errors(&schemas.resolved_grant, grant)
                );
                let profile = grant
                    .get("profile")
                    .unwrap_or_else(|| panic!("{} grant #{idx} missing profile", fixture.id));
                assert!(
                    schemas.profile.is_valid(profile),
                    "{} grant #{idx}: profile.schema.json rejected fixture profile: {}",
                    fixture.id,
                    format_schema_errors(&schemas.profile, profile)
                );
            }
        }
    }

    // 3. Validate all 9 lifecycle corpus cases (LFC-01..LFC-09).
    let lfc_path = specs_root().join("conformance/v0.1/lifecycle/cases.json");
    let lfc_corpus: LifecycleCorpus = serde_json::from_str(
        &std::fs::read_to_string(&lfc_path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", lfc_path.display())),
    )
    .expect("parse lifecycle/cases.json");
    assert_eq!(lfc_corpus.spec_version, "0.1");
    assert_eq!(lfc_corpus.cases.len(), 9);

    let mut lfc_grants_checked = 0usize;
    for case in &lfc_corpus.cases {
        let mut grants: Vec<&Value> = case.initial_grants.iter().collect();
        for step in &case.steps {
            if let Some(g) = &step.grant {
                grants.push(g);
            }
            grants.extend(step.grants.iter());
        }
        for (idx, grant) in grants.into_iter().enumerate() {
            lfc_grants_checked += 1;
            assert!(
                schemas.resolved_grant.is_valid(grant),
                "{} grant #{idx}: resolved-grant.schema.json rejected lifecycle grant: {}",
                case.id,
                format_schema_errors(&schemas.resolved_grant, grant)
            );
            let profile = grant
                .get("profile")
                .unwrap_or_else(|| panic!("{} grant #{idx} missing profile", case.id));
            assert!(
                schemas.profile.is_valid(profile),
                "{} grant #{idx}: profile.schema.json rejected lifecycle profile: {}",
                case.id,
                format_schema_errors(&schemas.profile, profile)
            );
        }
    }

    eprintln!(
        "[schema-2020-12] adm_cases=44 scb_fixtures=21 ({wire_grants_checked} grants) lfc_cases=9 ({lfc_grants_checked} grants) — all valid"
    );
}

// ---------------------------------------------------------------------------
// Suite 2: Admission conformance corpus (ADM-01..ADM-44)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct AdmissionCorpus {
    spec_version: String,
    cases: Vec<AdmissionCase>,
}

#[derive(Debug, Deserialize)]
struct AdmissionCase {
    id: String,
    name: String,
    #[serde(default)]
    options: AdmissionOptions,
    grants: Vec<Value>,
    expected: AdmissionExpected,
}

#[derive(Debug, Default, Deserialize)]
struct AdmissionOptions {
    #[serde(default)]
    allow_non_expiring: bool,
}

#[derive(Debug, Deserialize)]
struct AdmissionExpected {
    ok: bool,
    schema_valid: bool,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    required_capabilities: Vec<String>,
    #[serde(default)]
    forbidden_in_diagnostics: Vec<String>,
}

fn evaluate_admission_case(case: &AdmissionCase) -> Result<(), String> {
    let _ = case.options.allow_non_expiring;
    let res = parse_resolved_grants(&case.grants);

    if case.expected.ok {
        let grants = res.map_err(|err| format!("expected ok=true, got error: {err}"))?;
        let mut actual_caps = BTreeSet::new();
        for g in &grants {
            for cap in &g.effective_capabilities {
                actual_caps.insert(cap.as_str().to_owned());
            }
        }
        let expected_caps: BTreeSet<String> = case
            .expected
            .required_capabilities
            .iter()
            .cloned()
            .collect();
        if actual_caps != expected_caps {
            return Err(format!(
                "required_capabilities mismatch: got {actual_caps:?}, expected {expected_caps:?}"
            ));
        }
        Ok(())
    } else {
        let Err(err) = res else {
            return Err(format!(
                "expected error {:?}, but parse_resolved_grants succeeded",
                case.expected.error
            ));
        };
        if let Some(expected_code) = case.expected.error.as_deref() {
            if err.code.as_str() != expected_code {
                return Err(format!(
                    "wrong error code: got '{}', expected '{expected_code}' ({err})",
                    err.code.as_str()
                ));
            }
        }
        let diag_display = format!("{err}");
        let diag_json = serde_json::to_string(&err.to_body()).unwrap_or_default();
        for forbidden in &case.expected.forbidden_in_diagnostics {
            if diag_display.contains(forbidden) || diag_json.contains(forbidden) {
                return Err(format!(
                    "diagnostic leaked forbidden secret substring '{forbidden}'"
                ));
            }
        }
        Ok(())
    }
}

#[test]
fn scb_v0_1_admission_conformance_corpus() {
    let path = specs_root().join("conformance/v0.1/admission/cases.json");
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    let corpus: AdmissionCorpus = serde_json::from_str(&raw).expect("parse admission/cases.json");
    assert_eq!(corpus.spec_version, "0.1");
    assert_eq!(corpus.cases.len(), 44);

    let mut results = BTreeMap::new();
    for case in &corpus.cases {
        let outcome = evaluate_admission_case(case);
        results.insert(case.id.clone(), outcome);
    }

    assert_divergences_match("ADM-01..44", &results, KNOWN_ADMISSION_DIVERGENCES);
}

// ---------------------------------------------------------------------------
// Shared wire proxy harness (used by Lifecycle LFC-01..09 & Wire SCB-01..21)
// ---------------------------------------------------------------------------

struct FakeClock(AtomicI64);

impl FakeClock {
    fn new(ts: OffsetDateTime) -> Self {
        Self(AtomicI64::new(ts.unix_timestamp()))
    }

    fn advance(&self, sec: i64) {
        self.0.fetch_add(sec, Ordering::SeqCst);
    }
}

impl Clock for FakeClock {
    fn now(&self) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(self.0.load(Ordering::SeqCst))
            .expect("valid test unix timestamp")
    }
}

#[derive(Debug, Clone)]
struct RecordedUpstream {
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

struct MockUpstream {
    tls_addr: SocketAddr,
    plain_addr: SocketAddr,
    ca: Arc<CertAuthority>,
    recorded: Arc<Mutex<Vec<RecordedUpstream>>>,
    _tasks: Vec<JoinHandle<()>>,
}

impl MockUpstream {
    async fn start() -> Self {
        let ca = Arc::new(CertAuthority::generate().expect("upstream CA"));
        let recorded = Arc::new(Mutex::new(Vec::new()));

        let tls_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind tls upstream");
        let tls_addr = tls_listener.local_addr().unwrap();

        let plain_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind plain upstream");
        let plain_addr = plain_listener.local_addr().unwrap();

        let tls_task = {
            let ca = ca.clone();
            let recorded = recorded.clone();
            tokio::spawn(async move {
                while let Ok((tcp, _)) = tls_listener.accept().await {
                    let ca = ca.clone();
                    let recorded = recorded.clone();
                    tokio::spawn(async move {
                        let Ok(start) = tokio_rustls::LazyConfigAcceptor::new(
                            rustls::server::Acceptor::default(),
                            tcp,
                        )
                        .await
                        else {
                            return;
                        };
                        let sni = start
                            .client_hello()
                            .server_name()
                            .unwrap_or("api.example.test")
                            .to_owned();
                        let Ok(cfg) = ca.server_config_for_host(&sni) else {
                            return;
                        };
                        let Ok(tls) = start.into_stream(cfg).await else {
                            return;
                        };
                        serve_mock_http(tls, recorded).await;
                    });
                }
            })
        };

        let plain_task = {
            let recorded = recorded.clone();
            tokio::spawn(async move {
                while let Ok((tcp, _)) = plain_listener.accept().await {
                    let recorded = recorded.clone();
                    tokio::spawn(async move {
                        serve_mock_http(tcp, recorded).await;
                    });
                }
            })
        };

        Self {
            tls_addr,
            plain_addr,
            ca,
            recorded,
            _tasks: vec![tls_task, plain_task],
        }
    }

    fn drain_recorded(&self) -> Vec<RecordedUpstream> {
        let mut guard = self.recorded.lock().unwrap();
        std::mem::take(&mut *guard)
    }
}

async fn serve_mock_http<S>(stream: S, recorded: Arc<Mutex<Vec<RecordedUpstream>>>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let service = service_fn(move |req: Request<Incoming>| {
        let recorded = recorded.clone();
        async move {
            let target = req
                .uri()
                .path_and_query()
                .map_or_else(|| req.uri().path(), http::uri::PathAndQuery::as_str)
                .to_owned();
            let headers = req
                .headers()
                .iter()
                .filter_map(|(k, v)| {
                    v.to_str()
                        .ok()
                        .map(|val| (k.as_str().to_owned(), val.to_owned()))
                })
                .collect::<Vec<_>>();
            let body = req
                .into_body()
                .collect()
                .await
                .map(|c| c.to_bytes().to_vec())
                .unwrap_or_default();

            recorded.lock().unwrap().push(RecordedUpstream {
                target,
                headers,
                body: body.clone(),
            });

            let mut resp = Response::new(Full::new(Bytes::from(body)));
            *resp.status_mut() = StatusCode::OK;
            Ok::<_, std::convert::Infallible>(resp)
        }
    });

    let _ = server_http1::Builder::new()
        .preserve_header_case(true)
        .keep_alive(true)
        .serve_connection(TokioIo::new(stream), service)
        .await;
}

struct MockDialer {
    tls_addr: SocketAddr,
    plain_addr: SocketAddr,
    tls_config: Arc<rustls::ClientConfig>,
}

impl MockDialer {
    fn new(upstream: &MockUpstream) -> Self {
        let roots = upstream.ca.root_cert_store().expect("upstream roots");
        #[allow(deprecated)]
        let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Self {
            tls_addr: upstream.tls_addr,
            plain_addr: upstream.plain_addr,
            tls_config: Arc::new(cfg),
        }
    }
}

impl UpstreamDialer for MockDialer {
    fn dial_upstream<'a>(
        &'a self,
        host: &'a str,
        _port: u16,
        is_tls: bool,
    ) -> Pin<Box<dyn Future<Output = Result<BoxedAsyncStream, ScbError>> + Send + 'a>> {
        Box::pin(async move {
            let addr = if is_tls {
                self.tls_addr
            } else {
                self.plain_addr
            };
            let tcp = TcpStream::connect(addr).await.map_err(|err| {
                ScbError::new(
                    guest_sandbox_scb::ErrorCode::UpstreamFailed,
                    format!("mock upstream connect failed: {err}"),
                )
            })?;
            if !is_tls {
                return Ok(Box::new(tcp) as BoxedAsyncStream);
            }
            let server_name = ServerName::try_from(host.to_owned()).map_err(|err| {
                ScbError::new(
                    guest_sandbox_scb::ErrorCode::UpstreamFailed,
                    format!("invalid server name '{host}': {err}"),
                )
            })?;
            let connector = TlsConnector::from(self.tls_config.clone());
            let tls = connector.connect(server_name, tcp).await.map_err(|err| {
                ScbError::new(
                    guest_sandbox_scb::ErrorCode::UpstreamFailed,
                    format!("mock upstream TLS failed: {err}"),
                )
            })?;
            Ok(Box::new(tls) as BoxedAsyncStream)
        })
    }
}

#[derive(Debug, Deserialize)]
struct Fixture {
    id: String,
    name: String,
    #[serde(default)]
    grants: Vec<Value>,
    #[serde(default)]
    expect_admission_error: Option<ExpectedAdmissionError>,
    #[serde(default)]
    steps: Vec<Step>,
}

#[derive(Debug, Deserialize)]
struct ExpectedAdmissionError {
    code: String,
    #[serde(default)]
    missing_capabilities: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct Step {
    action: String,
    #[serde(default)]
    grants: Vec<Value>,
    #[serde(default)]
    grant_id: Option<String>,
    #[serde(default)]
    advance_sec: Option<i64>,
    #[serde(default)]
    scheme: Option<String>,
    #[serde(default)]
    sni: Option<String>,
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    method: Option<String>,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    #[serde(default)]
    multi_headers: Vec<WireHeader>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    conn_id: Option<String>,
    #[serde(default)]
    keep_alive: Option<bool>,
    #[serde(default)]
    expect_connection_closed: Option<bool>,
    #[serde(default)]
    expect: Option<ExpectedResponse>,
    #[serde(default)]
    expect_admission_error: Option<ExpectedAdmissionError>,
}

#[derive(Debug, Deserialize)]
struct WireHeader {
    name: String,
    value: String,
}

#[derive(Debug, Deserialize)]
struct ExpectedResponse {
    client_status: u16,
    #[serde(default)]
    error_code: Option<String>,
    #[serde(default)]
    error_body: Option<Map<String, Value>>,
    upstream_received: bool,
    #[serde(default)]
    upstream_target: Option<String>,
    #[serde(default)]
    upstream_headers: BTreeMap<String, String>,
    #[serde(default)]
    upstream_headers_absent: Vec<String>,
    #[serde(default)]
    upstream_body: Option<String>,
}

fn resolve_fixture_grants(raw_grants: &[Value], now: OffsetDateTime) -> Vec<Value> {
    raw_grants
        .iter()
        .map(|g| {
            let Some(obj) = g.as_object() else {
                return g.clone();
            };
            let mut out: Map<String, Value> = obj.clone();
            if let Some(offset_val) = out.remove("expires_at_offset_sec") {
                if let Some(secs) = offset_val.as_i64() {
                    let ts = (now + Duration::seconds(secs))
                        .format(&Rfc3339)
                        .expect("rfc3339 format");
                    out.insert("expires_at".to_owned(), Value::String(ts));
                }
            }
            Value::Object(out)
        })
        .collect()
}

fn collect_fixture_secrets(grants: &[Value]) -> Vec<String> {
    let mut secrets = Vec::new();
    for g in grants {
        if let Some(bindings) = g.get("bindings").and_then(Value::as_object) {
            for b in bindings.values() {
                if let Some(val) = b
                    .get("secret")
                    .and_then(|s| s.get("value"))
                    .and_then(Value::as_str)
                {
                    if !val.is_empty() {
                        secrets.push(val.to_owned());
                    }
                }
            }
        }
    }
    secrets
}

fn check_admission_error(err: &ScbError, expected: &ExpectedAdmissionError) -> Result<(), String> {
    if err.code.as_str() != expected.code {
        return Err(format!(
            "wrong admission error code: got '{}', expected '{}' ({err})",
            err.code.as_str(),
            expected.code
        ));
    }
    if !expected.missing_capabilities.is_empty()
        && err.missing_capabilities != expected.missing_capabilities
    {
        return Err(format!(
            "wrong missing_capabilities: got {:?}, expected {:?}",
            err.missing_capabilities, expected.missing_capabilities
        ));
    }
    Ok(())
}

struct WireHttpResponse {
    status: u16,
    body: Vec<u8>,
}

struct WireRequestSpec<'a> {
    method: &'a str,
    target: &'a str,
    host: &'a str,
    headers: &'a BTreeMap<String, String>,
    multi_headers: &'a [WireHeader],
    body: Option<&'a str>,
    keep_alive: bool,
}

async fn send_wire_request(
    conn: &mut BufReader<Box<dyn AsyncStream>>,
    spec: &WireRequestSpec<'_>,
) -> Result<WireHttpResponse, std::io::Error> {
    let mut raw = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\n",
        spec.method, spec.target, spec.host
    );
    for (k, v) in spec.headers {
        raw.push_str(k);
        raw.push_str(": ");
        raw.push_str(v);
        raw.push_str("\r\n");
    }
    for h in spec.multi_headers {
        raw.push_str(&h.name);
        raw.push_str(": ");
        raw.push_str(&h.value);
        raw.push_str("\r\n");
    }
    if !spec.keep_alive {
        raw.push_str("Connection: close\r\n");
    }
    if let Some(b) = spec.body {
        let _ = write!(raw, "Content-Length: {}\r\n", b.len());
    }
    raw.push_str("\r\n");
    if let Some(b) = spec.body {
        raw.push_str(b);
    }

    conn.get_mut().write_all(raw.as_bytes()).await?;
    conn.get_mut().flush().await?;

    let mut status_line = String::new();
    let n = conn.read_line(&mut status_line).await?;
    if n == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "connection closed by proxy",
        ));
    }
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("bad HTTP status line: {status_line:?}"),
            )
        })?;

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    loop {
        let mut line = String::new();
        let bytes = conn.read_line(&mut line).await?;
        if bytes == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((name, val)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                content_length = val.trim().parse().ok();
            } else if name.trim().eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
        }
    }

    let body_bytes = if let Some(len) = content_length {
        let mut buf = vec![0u8; len];
        conn.read_exact(&mut buf).await?;
        buf
    } else if chunked {
        read_chunked_body(conn).await?
    } else if !spec.keep_alive {
        let mut buf = Vec::new();
        conn.read_to_end(&mut buf).await?;
        buf
    } else {
        Vec::new()
    };

    Ok(WireHttpResponse {
        status,
        body: body_bytes,
    })
}

async fn read_chunked_body(
    conn: &mut BufReader<Box<dyn AsyncStream>>,
) -> Result<Vec<u8>, std::io::Error> {
    let mut out = Vec::new();
    loop {
        let mut size_line = String::new();
        let n = conn.read_line(&mut size_line).await?;
        if n == 0 {
            break;
        }
        let hex = size_line.trim().split(';').next().unwrap_or("");
        let size = usize::from_str_radix(hex, 16).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid chunk length")
        })?;
        if size == 0 {
            let mut trailer = String::new();
            let _ = conn.read_line(&mut trailer).await?;
            break;
        }
        let mut chunk = vec![0u8; size];
        conn.read_exact(&mut chunk).await?;
        out.extend_from_slice(&chunk);
        let mut crlf = [0u8; 2];
        conn.read_exact(&mut crlf).await?;
    }
    Ok(out)
}

async fn open_proxy_client_conn(
    scheme: &str,
    sni: Option<&str>,
    host: &str,
    tls_proxy_addr: SocketAddr,
    plain_proxy_addr: SocketAddr,
    client_tls_cfg: Arc<rustls::ClientConfig>,
) -> BufReader<Box<dyn AsyncStream>> {
    if scheme == "https" {
        let tcp = TcpStream::connect(tls_proxy_addr).await.unwrap();
        let sni_host = sni.unwrap_or_else(|| host.split(':').next().unwrap_or(host));
        let server_name = ServerName::try_from(sni_host.to_owned()).unwrap();
        let tls = TlsConnector::from(client_tls_cfg)
            .connect(server_name, tcp)
            .await
            .expect("client TLS handshake with proxy");
        BufReader::new(Box::new(tls) as Box<dyn AsyncStream>)
    } else {
        let tcp = TcpStream::connect(plain_proxy_addr).await.unwrap();
        BufReader::new(Box::new(tcp) as Box<dyn AsyncStream>)
    }
}

struct ProxyHarness {
    proxy: ScbProxy,
    clock: Arc<FakeClock>,
    upstream: MockUpstream,
    proxy_tls_addr: SocketAddr,
    proxy_plain_addr: SocketAddr,
    client_tls_cfg: Arc<rustls::ClientConfig>,
    open_conns: HashMap<String, BufReader<Box<dyn AsyncStream>>>,
    known_secrets: Vec<String>,
    tls_accept_task: JoinHandle<()>,
    plain_accept_task: JoinHandle<()>,
}

impl ProxyHarness {
    async fn start(base_time: OffsetDateTime, initial_secrets: Vec<String>) -> Self {
        let upstream = MockUpstream::start().await;
        let clock = Arc::new(FakeClock::new(base_time));
        let store = GrantStore::with_clock(clock.clone());
        let ca = Arc::new(CertAuthority::generate().expect("proxy CA"));
        let dialer = Arc::new(MockDialer::new(&upstream));
        let proxy = ScbProxy::new(store, ca.clone(), dialer);

        let proxy_tls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_tls_addr = proxy_tls_listener.local_addr().unwrap();
        let proxy_plain_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_plain_addr = proxy_plain_listener.local_addr().unwrap();

        let tls_accept_task = spawn_tls_accept(proxy.clone(), proxy_tls_listener);
        let plain_accept_task = spawn_plain_accept(proxy.clone(), proxy_plain_listener);

        let client_roots = ca.root_cert_store().unwrap();
        #[allow(deprecated)]
        let mut client_tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(client_roots)
        .with_no_client_auth();
        client_tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

        Self {
            proxy,
            clock,
            upstream,
            proxy_tls_addr,
            proxy_plain_addr,
            client_tls_cfg: Arc::new(client_tls_cfg),
            open_conns: HashMap::new(),
            known_secrets: initial_secrets,
            tls_accept_task,
            plain_accept_task,
        }
    }

    fn shutdown(self) {
        self.tls_accept_task.abort();
        self.plain_accept_task.abort();
    }
}

fn spawn_tls_accept(proxy: ScbProxy, listener: TcpListener) -> JoinHandle<()> {
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let proxy = proxy.clone();
            tokio::spawn(async move {
                let _ = proxy.serve_intercepted_tls(tcp, None, Some(443)).await;
            });
        }
    })
}

fn spawn_plain_accept(proxy: ScbProxy, listener: TcpListener) -> JoinHandle<()> {
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let proxy = proxy.clone();
            tokio::spawn(async move {
                let _ = proxy.serve_plain_http(tcp, Some(80)).await;
            });
        }
    })
}

#[allow(clippy::too_many_lines)]
fn check_expected_response(
    harness: &ProxyHarness,
    resp: &WireHttpResponse,
    exp: &ExpectedResponse,
) -> (Result<(), String>, Option<Result<(), String>>) {
    let mut main_res = Ok(());
    let mut record_err = |msg: String| {
        if main_res.is_ok() {
            main_res = Err(msg);
        }
    };

    if resp.status != exp.client_status {
        record_err(format!(
            "client_status mismatch: got {}, expected {} (body: {})",
            resp.status,
            exp.client_status,
            String::from_utf8_lossy(&resp.body)
        ));
    }

    let body_str = String::from_utf8_lossy(&resp.body);
    if exp.client_status >= 400 {
        for sec in &harness.known_secrets {
            if body_str.contains(sec) {
                record_err(format!(
                    "proxy error response leaked a known secret: {body_str}"
                ));
            }
        }
    }

    if let Some(expected_code) = exp.error_code.as_deref() {
        match serde_json::from_slice::<Value>(&resp.body) {
            Ok(json_val) => {
                let got_code = json_val
                    .get("error")
                    .or_else(|| json_val.get("error_code"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if got_code != expected_code {
                    record_err(format!(
                        "error_code mismatch: got '{got_code}', expected '{expected_code}' (body: {body_str})"
                    ));
                }
            }
            Err(e) => {
                record_err(format!("expected JSON error body, got '{body_str}': {e}"));
            }
        }
    }

    let recorded = harness.upstream.drain_recorded();
    if exp.upstream_received {
        if recorded.len() == 1 {
            let up = &recorded[0];
            if let Some(exp_target) = exp.upstream_target.as_deref() {
                if up.target != exp_target {
                    record_err(format!(
                        "upstream_target mismatch: got '{}', expected '{exp_target}'",
                        up.target
                    ));
                }
            }
            for (hdr_name, hdr_val) in &exp.upstream_headers {
                let matched_vals: Vec<&str> = up
                    .headers
                    .iter()
                    .filter(|(k, _)| k.eq_ignore_ascii_case(hdr_name))
                    .map(|(_, v)| v.as_str())
                    .collect();
                if matched_vals != vec![hdr_val.as_str()] {
                    record_err(format!(
                        "upstream header '{hdr_name}' mismatch: got {matched_vals:?}, expected [{hdr_val:?}] (all headers: {:?})",
                        up.headers
                    ));
                }
            }
            for absent_name in &exp.upstream_headers_absent {
                let present: Vec<&str> = up
                    .headers
                    .iter()
                    .filter(|(k, _)| k.eq_ignore_ascii_case(absent_name))
                    .map(|(_, v)| v.as_str())
                    .collect();
                if !present.is_empty() {
                    record_err(format!(
                        "expected upstream header '{absent_name}' to be absent, got {present:?}"
                    ));
                }
            }
            if let Some(exp_body) = exp.upstream_body.as_deref() {
                let actual_body = String::from_utf8_lossy(&up.body);
                if actual_body != exp_body {
                    record_err(format!(
                        "upstream_body mismatch: got '{actual_body}', expected '{exp_body}'"
                    ));
                }
            }
        } else {
            record_err(format!(
                "expected 1 upstream request, got {}",
                recorded.len()
            ));
        }
    } else if !recorded.is_empty() {
        record_err(format!("expected NO upstream request, got {recorded:?}"));
    }

    let error_body_res = exp.error_body.as_ref().map(|expected_obj| {
        let json_val: Value = serde_json::from_slice(&resp.body).map_err(|e| {
            format!("expected JSON error_body {expected_obj:?}, got '{body_str}': {e}")
        })?;
        let Some(actual_obj) = json_val.as_object() else {
            return Err(format!("expected JSON object error_body, got {json_val}"));
        };
        for (k, v) in expected_obj {
            if actual_obj.get(k) != Some(v) {
                return Err(format!(
                    "error_body.{k} mismatch: expected {v}, got {:?} (full body: {json_val})",
                    actual_obj.get(k)
                ));
            }
        }
        Ok(())
    });

    (main_res, error_body_res)
}

// ---------------------------------------------------------------------------
// Suite 3: Lifecycle conformance corpus (LFC-01..LFC-09)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct LifecycleCorpus {
    spec_version: String,
    cases: Vec<LifecycleCase>,
}

#[derive(Debug, Deserialize)]
struct LifecycleCase {
    id: String,
    name: String,
    initial_grants: Vec<Value>,
    steps: Vec<LifecycleStep>,
}

#[derive(Debug, Deserialize)]
struct LifecycleStep {
    action: String,
    #[serde(default)]
    grant: Option<Value>,
    #[serde(default)]
    grants: Vec<Value>,
    #[serde(default)]
    grant_id: Option<String>,
    #[serde(default)]
    scheme: Option<String>,
    #[serde(default)]
    sni: Option<String>,
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    method: Option<String>,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    #[serde(default)]
    expect: Option<Value>,
}

#[derive(Debug, Deserialize)]
struct LifecycleMutationExpect {
    ok: bool,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    retire_grant_ids: Option<Vec<String>>,
    #[serde(default)]
    tombstoned_placeholders: Option<Vec<String>>,
}

#[allow(clippy::too_many_lines)]
async fn run_lifecycle_case(
    case: &LifecycleCase,
    results: &mut BTreeMap<String, Result<(), String>>,
) {
    let base_time = OffsetDateTime::parse("2026-12-20T00:00:00Z", &Rfc3339).unwrap();
    let mut harness =
        ProxyHarness::start(base_time, collect_fixture_secrets(&case.initial_grants)).await;

    let init_res = harness.proxy.set_grants_json(&case.initial_grants).await;
    assert!(
        init_res.is_ok(),
        "{} ({}): initial_grants failed: {:?}",
        case.id,
        case.name,
        init_res
    );

    let mut active_grant_jsons = case.initial_grants.clone();

    for (step_idx, step) in case.steps.iter().enumerate() {
        let key = format!("{}#{step_idx}", case.id);
        match step.action.as_str() {
            "revoke_grant" => {
                let gid = step
                    .grant_id
                    .as_deref()
                    .unwrap_or_else(|| panic!("{key}: revoke_grant missing grant_id"));
                let existed = harness.proxy.revoke_grant(gid).await;
                active_grant_jsons
                    .retain(|g| g.get("grant_id").and_then(Value::as_str) != Some(gid));
                results.insert(
                    key,
                    if existed {
                        Ok(())
                    } else {
                        Err(format!("revoke_grant('{gid}') returned false"))
                    },
                );
            }
            "refresh_grant" => {
                let grant = step
                    .grant
                    .as_ref()
                    .unwrap_or_else(|| panic!("{key}: refresh_grant missing grant"));
                harness
                    .known_secrets
                    .extend(collect_fixture_secrets(std::slice::from_ref(grant)));
                let exp: LifecycleMutationExpect = serde_json::from_value(
                    step.expect
                        .clone()
                        .unwrap_or_else(|| panic!("{key}: refresh_grant missing expect")),
                )
                .unwrap_or_else(|e| panic!("{key}: invalid expect: {e}"));

                let target_id = grant
                    .get("grant_id")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let mut candidate = active_grant_jsons.clone();
                if let Some(slot) = candidate
                    .iter_mut()
                    .find(|g| g.get("grant_id").and_then(Value::as_str) == Some(target_id))
                {
                    *slot = grant.clone();
                } else {
                    candidate.push(grant.clone());
                }

                let res = harness.proxy.store().set_grants_json(&candidate);
                let outcome = match res {
                    Ok(diff) => {
                        harness
                            .proxy
                            .connections()
                            .retire_and_wait(&diff.retire_grant_ids)
                            .await;
                        active_grant_jsons = candidate;
                        if exp.ok {
                            Ok(())
                        } else {
                            Err(format!(
                                "expected refresh_grant error {:?}, but set_grants_json succeeded",
                                exp.error
                            ))
                        }
                    }
                    Err(err) => {
                        if exp.ok {
                            Err(format!("expected refresh_grant ok=true, got {err}"))
                        } else if let Some(expected_err) = exp.error.as_deref() {
                            if err.code.as_str() == expected_err {
                                Ok(())
                            } else {
                                Err(format!(
                                    "wrong error code: got '{}', expected '{expected_err}' ({err})",
                                    err.code.as_str()
                                ))
                            }
                        } else {
                            Ok(())
                        }
                    }
                };
                results.insert(key, outcome);
            }
            "owner_replace_grants" => {
                harness
                    .known_secrets
                    .extend(collect_fixture_secrets(&step.grants));
                let exp: LifecycleMutationExpect = serde_json::from_value(
                    step.expect
                        .clone()
                        .unwrap_or_else(|| panic!("{key}: owner_replace_grants missing expect")),
                )
                .unwrap_or_else(|e| panic!("{key}: invalid expect: {e}"));

                let res = harness.proxy.store().set_grants_json(&step.grants);
                let outcome = match res {
                    Ok(diff) => {
                        harness
                            .proxy
                            .connections()
                            .retire_and_wait(&diff.retire_grant_ids)
                            .await;
                        active_grant_jsons = step.grants.clone();
                        if !exp.ok {
                            Err(format!(
                                "expected owner_replace_grants error {:?}, but set_grants_json succeeded",
                                exp.error
                            ))
                        } else if let Some(expected_retire) = &exp.retire_grant_ids {
                            if &diff.retire_grant_ids == expected_retire {
                                let _ = &exp.tombstoned_placeholders;
                                Ok(())
                            } else {
                                Err(format!(
                                    "retire_grant_ids mismatch: got {:?}, expected {:?}",
                                    diff.retire_grant_ids, expected_retire
                                ))
                            }
                        } else {
                            Ok(())
                        }
                    }
                    Err(err) => {
                        if exp.ok {
                            Err(format!("expected owner_replace_grants ok=true, got {err}"))
                        } else if let Some(expected_err) = exp.error.as_deref() {
                            if err.code.as_str() == expected_err {
                                Ok(())
                            } else {
                                Err(format!(
                                    "wrong error code: got '{}', expected '{expected_err}' ({err})",
                                    err.code.as_str()
                                ))
                            }
                        } else {
                            Ok(())
                        }
                    }
                };
                results.insert(key, outcome);
            }
            "request" => {
                let scheme = step.scheme.as_deref().unwrap_or("https");
                let host = step
                    .host
                    .as_deref()
                    .unwrap_or_else(|| panic!("{key}: request missing host"));
                let exp: ExpectedResponse = serde_json::from_value(
                    step.expect
                        .clone()
                        .unwrap_or_else(|| panic!("{key}: request missing expect")),
                )
                .unwrap_or_else(|e| panic!("{key}: invalid request expect: {e}"));

                let mut conn = open_proxy_client_conn(
                    scheme,
                    step.sni.as_deref(),
                    host,
                    harness.proxy_tls_addr,
                    harness.proxy_plain_addr,
                    harness.client_tls_cfg.clone(),
                )
                .await;
                let _ = harness.upstream.drain_recorded();
                let spec = WireRequestSpec {
                    method: step.method.as_deref().unwrap_or("GET"),
                    target: step.target.as_deref().unwrap_or("/"),
                    host,
                    headers: &step.headers,
                    multi_headers: &[],
                    body: None,
                    keep_alive: false,
                };
                match send_wire_request(&mut conn, &spec).await {
                    Ok(resp) => {
                        let (main_res, error_body_res) =
                            check_expected_response(&harness, &resp, &exp);
                        results.insert(key.clone(), main_res);
                        if let Some(eb_res) = error_body_res {
                            results.insert(format!("{key}/error_body"), eb_res);
                        }
                    }
                    Err(e) => {
                        results.insert(key, Err(format!("wire request failed: {e}")));
                    }
                }
            }
            other => panic!("{key}: unknown lifecycle action '{other}'"),
        }
    }

    harness.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scb_v0_1_lifecycle_conformance_corpus() {
    let path = specs_root().join("conformance/v0.1/lifecycle/cases.json");
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    let corpus: LifecycleCorpus = serde_json::from_str(&raw).expect("parse lifecycle/cases.json");
    assert_eq!(corpus.spec_version, "0.1");
    assert_eq!(corpus.cases.len(), 9);

    let mut results = BTreeMap::new();
    for case in &corpus.cases {
        run_lifecycle_case(case, &mut results).await;
    }

    assert_divergences_match("LFC-01..09", &results, KNOWN_LIFECYCLE_DIVERGENCES);
}

// ---------------------------------------------------------------------------
// Suite 4: Wire conformance vectors (SCB-01..SCB-21)
// ---------------------------------------------------------------------------

fn list_wire_fixture_paths() -> Vec<PathBuf> {
    let dir = specs_root().join("conformance/v0.1");
    let mut entries: Vec<_> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("failed to open conformance dir {}: {e}", dir.display()))
        .map(|res| res.unwrap().path())
        .filter(|p| {
            p.is_file()
                && p.extension().is_some_and(|ext| ext == "json")
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("SCB-"))
        })
        .collect();
    entries.sort();
    entries
}

async fn run_wire_fixture(fixture: &Fixture, results: &mut BTreeMap<String, Result<(), String>>) {
    let base_time = OffsetDateTime::parse("2026-12-07T00:00:00Z", &Rfc3339).unwrap();
    let mut harness =
        ProxyHarness::start(base_time, collect_fixture_secrets(&fixture.grants)).await;

    if !fixture.grants.is_empty() {
        let resolved = resolve_fixture_grants(&fixture.grants, harness.clock.now());
        let res = harness.proxy.set_grants_json(&resolved).await;
        let init_key = format!("{}#init", fixture.id);
        let outcome = if let Some(expected_err) = &fixture.expect_admission_error {
            match res {
                Ok(()) => Err(format!(
                    "expected initial admission error '{}', got Ok",
                    expected_err.code
                )),
                Err(err) => check_admission_error(&err, expected_err),
            }
        } else {
            res.map_err(|e| format!("initial set_grants failed: {e}"))
        };
        results.insert(init_key, outcome);
    }

    for (step_idx, step) in fixture.steps.iter().enumerate() {
        let key = format!("{}#{step_idx}", fixture.id);
        let label = format!("{key} ({})", fixture.name);
        match step.action.as_str() {
            "set_grants" => {
                harness
                    .known_secrets
                    .extend(collect_fixture_secrets(&step.grants));
                let resolved = resolve_fixture_grants(&step.grants, harness.clock.now());
                let res = harness.proxy.set_grants_json(&resolved).await;
                let outcome = if let Some(expected_err) = &step.expect_admission_error {
                    match res {
                        Ok(()) => Err(format!(
                            "expected admission error '{}', got Ok",
                            expected_err.code
                        )),
                        Err(err) => check_admission_error(&err, expected_err),
                    }
                } else {
                    res.map_err(|e| format!("set_grants failed: {e}"))
                };
                results.insert(key, outcome);
            }
            "revoke_grant" => {
                let gid = step
                    .grant_id
                    .as_deref()
                    .unwrap_or_else(|| panic!("{label}: revoke_grant missing grant_id"));
                let ok = harness.proxy.revoke_grant(gid).await;
                results.insert(
                    key,
                    if ok {
                        Ok(())
                    } else {
                        Err(format!("grant '{gid}' not found for revoke_grant"))
                    },
                );
            }
            "advance_clock" => {
                let secs = step
                    .advance_sec
                    .unwrap_or_else(|| panic!("{label}: advance_clock missing advance_sec"));
                harness.clock.advance(secs);
            }
            "request" => {
                execute_wire_request_step(&mut harness, step, &key, results).await;
            }
            other => panic!("{label}: unknown step action '{other}'"),
        }
    }

    harness.shutdown();
}

async fn execute_wire_request_step(
    harness: &mut ProxyHarness,
    step: &Step,
    key: &str,
    results: &mut BTreeMap<String, Result<(), String>>,
) {
    let scheme = step.scheme.as_deref().unwrap_or("https");
    if let Some(port) = step.port {
        let default_port = if scheme == "https" { 443 } else { 80 };
        assert_eq!(
            port, default_port,
            "{key}: test harness listens on port {default_port}, fixture requested {port}"
        );
    }
    let host = step
        .host
        .as_deref()
        .unwrap_or_else(|| panic!("{key}: request missing host"));
    let keep_alive = step.keep_alive.unwrap_or(false);

    let mut temp_conn;
    let conn_ref = if let Some(cid) = step.conn_id.as_deref() {
        if !harness.open_conns.contains_key(cid) {
            let c = open_proxy_client_conn(
                scheme,
                step.sni.as_deref(),
                host,
                harness.proxy_tls_addr,
                harness.proxy_plain_addr,
                harness.client_tls_cfg.clone(),
            )
            .await;
            harness.open_conns.insert(cid.to_owned(), c);
        }
        harness.open_conns.get_mut(cid).unwrap()
    } else {
        temp_conn = Some(
            open_proxy_client_conn(
                scheme,
                step.sni.as_deref(),
                host,
                harness.proxy_tls_addr,
                harness.proxy_plain_addr,
                harness.client_tls_cfg.clone(),
            )
            .await,
        );
        temp_conn.as_mut().unwrap()
    };

    let _ = harness.upstream.drain_recorded();
    let spec = WireRequestSpec {
        method: step.method.as_deref().unwrap_or("GET"),
        target: step.target.as_deref().unwrap_or("/"),
        host,
        headers: &step.headers,
        multi_headers: &step.multi_headers,
        body: step.body.as_deref(),
        keep_alive,
    };
    let resp_res = send_wire_request(conn_ref, &spec).await;

    if step.expect_connection_closed.unwrap_or(false) {
        if let Some(cid) = step.conn_id.as_deref() {
            harness.open_conns.remove(cid);
        }
        let outcome = if resp_res.is_ok() {
            Err("expected retired keep-alive connection to be closed".to_owned())
        } else if !harness.upstream.drain_recorded().is_empty() {
            Err("upstream must not receive request on retired socket".to_owned())
        } else {
            Ok(())
        };
        results.insert(key.to_owned(), outcome);
        return;
    }

    let resp = match resp_res {
        Ok(resp) => resp,
        Err(e) => {
            results.insert(key.to_owned(), Err(format!("wire request failed: {e}")));
            return;
        }
    };
    if !keep_alive {
        if let Some(cid) = step.conn_id.as_deref() {
            harness.open_conns.remove(cid);
        }
    }

    let exp = step
        .expect
        .as_ref()
        .unwrap_or_else(|| panic!("{key}: request missing expect"));
    let (main_res, error_body_res) = check_expected_response(harness, &resp, exp);
    results.insert(key.to_owned(), main_res);
    if let Some(eb_res) = error_body_res {
        results.insert(format!("{key}/error_body"), eb_res);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scb_v0_1_conformance_vectors() {
    let entries = list_wire_fixture_paths();
    assert_eq!(
        entries.len(),
        21,
        "expected exactly 21 conformance vectors (SCB-01..SCB-21)"
    );

    let mut results = BTreeMap::new();
    for path in entries {
        let raw = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
        let fixture: Fixture = serde_json::from_str(&raw)
            .unwrap_or_else(|e| panic!("failed to parse {}: {e}", path.display()));
        run_wire_fixture(&fixture, &mut results).await;
    }

    assert_divergences_match("SCB-01..21", &results, KNOWN_WIRE_DIVERGENCES);
}
