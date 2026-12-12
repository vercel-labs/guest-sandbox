//! Sandbox lifecycle and persistence contract tests.

use guest_sandbox_core::{
    validate_sandbox_name, CreateSandboxRequest, CreateSnapshotRequest, InMemorySandboxProvider,
    ListSandboxesRequest, ListSnapshotsRequest, SandboxError, SandboxErrorCode, SandboxProvider,
    SandboxStatus, SnapshotId,
};

fn named(name: &str) -> CreateSandboxRequest {
    CreateSandboxRequest {
        name: Some(name.to_string()),
        ..CreateSandboxRequest::default()
    }
}

fn persistent_named(name: &str) -> CreateSandboxRequest {
    CreateSandboxRequest {
        persistent: true,
        ..named(name)
    }
}

#[test]
fn sandbox_names_follow_the_public_charset_and_length_rules() {
    let longest = "a".repeat(96);
    let too_long = "a".repeat(97);
    let cases = [
        ("a", true),
        ("Dev_Box.1-x", true),
        ("-edge-", true),
        ("-leading-hyphen", true),
        ("x.y", true),
        ("My.App_v1-Beta", true),
        ("Sessions", true),
        (longest.as_str(), true),
        ("", false),
        (".", false),
        ("..", false),
        ("dev box", false),
        ("dev/box", false),
        ("a/b", false),
        ("sessions", false),
        ("drives", false),
        (too_long.as_str(), false),
    ];
    for (name, valid) in cases {
        match validate_sandbox_name(name) {
            Ok(()) => assert!(valid, "{name:?} should be rejected"),
            Err(error) => {
                assert!(!valid, "{name:?} should be valid");
                assert_eq!(error.code(), SandboxErrorCode::InvalidRequest, "{name:?}");
            }
        }
    }
}

#[tokio::test]
async fn uuid_name_keeps_the_requested_id_and_labels() {
    let provider = InMemorySandboxProvider::new();
    let id = guest_sandbox_core::SandboxId::new();
    let mut request = named(&id.to_string());
    request
        .labels
        .insert("owner".to_string(), "test".to_string());
    let info = provider.create_sandbox(request).await.unwrap();
    assert_eq!(info.id, id);
    assert_eq!(info.labels.get("owner").map(String::as_str), Some("test"));
    assert_eq!(
        provider.resolve_sandbox_id(&id.to_string()).await.unwrap(),
        id
    );
}

#[tokio::test]
async fn resolving_a_missing_name_fails() {
    let provider = InMemorySandboxProvider::new();
    let error = provider
        .resolve_sandbox_id("missing")
        .await
        .expect_err("missing name should not resolve");
    assert!(
        matches!(error, SandboxError::SandboxNameNotFound { .. }),
        "unexpected error: {error:?}"
    );
}

#[tokio::test]
async fn resuming_running_sandbox_is_idempotent() {
    let provider = InMemorySandboxProvider::new();
    let created = provider
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .unwrap();
    assert_eq!(provider.resume_sandbox(created.id).await.unwrap(), created);
}

#[tokio::test]
async fn stop_and_resume_keep_the_name_and_record() {
    let provider = InMemorySandboxProvider::new();
    let created = provider
        .create_sandbox(persistent_named("dev"))
        .await
        .expect("named sandbox should be created");

    provider
        .stop_sandbox(created.id)
        .await
        .expect("stop should succeed");
    let stopped = provider
        .get_sandbox(created.id)
        .await
        .expect("stopped sandbox should still exist");
    assert_eq!(stopped.status, SandboxStatus::Stopped);
    assert_eq!(stopped.name.as_deref(), Some("dev"));

    let resolved = provider
        .resolve_sandbox_id("dev")
        .await
        .expect("name should still resolve while stopped");
    assert_eq!(resolved, created.id);

    provider
        .resume_sandbox(created.id)
        .await
        .expect("resume should succeed");
    let resumed = provider
        .get_sandbox(created.id)
        .await
        .expect("resumed sandbox should exist");
    assert_eq!(resumed.status, SandboxStatus::Running);
}

#[tokio::test]
async fn list_sandboxes_pages_through_every_record() {
    let provider = InMemorySandboxProvider::new();
    let mut ids = Vec::new();
    for _ in 0..3 {
        ids.push(
            provider
                .create_sandbox(CreateSandboxRequest::default())
                .await
                .expect("sandbox should be created")
                .id,
        );
    }

    let mut seen = Vec::new();
    let mut cursor = None;
    loop {
        let page = provider
            .list_sandboxes(ListSandboxesRequest {
                limit: Some(2),
                cursor: cursor.clone(),
                ..ListSandboxesRequest::default()
            })
            .await
            .expect("list should succeed");
        seen.extend(page.sandboxes.iter().map(|sandbox| sandbox.id));
        match page.next_cursor {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }

    ids.sort();
    seen.sort();
    assert_eq!(seen, ids);
}

#[tokio::test]
async fn name_sort_orders_prefix_names_like_tuples() {
    let provider = InMemorySandboxProvider::new();
    for name in ["a-1", "a", "a.1"] {
        provider.create_sandbox(named(name)).await.unwrap();
    }
    let result = provider
        .list_sandboxes(ListSandboxesRequest {
            sort_by: Some("name".to_string()),
            ..ListSandboxesRequest::default()
        })
        .await
        .unwrap();
    let names: Vec<_> = result
        .sandboxes
        .iter()
        .map(|info| info.name.as_deref().unwrap())
        .collect();
    assert_eq!(names, vec!["a", "a-1", "a.1"]);
}

#[tokio::test]
async fn list_cursor_survives_deleting_the_cursor_row() {
    for sort_order in ["asc", "desc"] {
        for sort_by in ["created_at", "name"] {
            let provider = InMemorySandboxProvider::new();
            for name in ["dev", "dev-a", "dev-b"] {
                provider.create_sandbox(named(name)).await.unwrap();
            }
            let order = ListSandboxesRequest {
                sort_by: Some(sort_by.to_string()),
                sort_order: Some(sort_order.to_string()),
                ..ListSandboxesRequest::default()
            };
            let all: Vec<_> = provider
                .list_sandboxes(order.clone())
                .await
                .unwrap()
                .sandboxes
                .iter()
                .map(|sandbox| sandbox.id)
                .collect();
            let first = provider
                .list_sandboxes(ListSandboxesRequest {
                    limit: Some(1),
                    ..order.clone()
                })
                .await
                .unwrap();
            let cursor = first.next_cursor.expect("first page should have a cursor");
            provider
                .delete_sandbox(first.sandboxes[0].id)
                .await
                .unwrap();

            let rest = provider
                .list_sandboxes(ListSandboxesRequest {
                    cursor: Some(cursor),
                    ..order
                })
                .await
                .unwrap_or_else(|error| panic!("{sort_by}/{sort_order}: {error:?}"));
            let seen: Vec<_> = rest.sandboxes.iter().map(|sandbox| sandbox.id).collect();
            assert_eq!(seen, all[1..].to_vec(), "{sort_by}/{sort_order}");
        }
    }
}

#[tokio::test]
async fn list_filters_labels_and_names_in_descending_order() {
    let provider = InMemorySandboxProvider::new();
    for (name, owner) in [("dev-a", "one"), ("dev-b", "one"), ("dev-c", "two")] {
        let mut request = named(name);
        request
            .labels
            .insert("owner".to_string(), owner.to_string());
        provider.create_sandbox(request).await.unwrap();
    }
    let mut request = ListSandboxesRequest {
        name_prefix: Some("dev-".to_string()),
        sort_by: Some("name".to_string()),
        sort_order: Some("desc".to_string()),
        ..ListSandboxesRequest::default()
    };
    request
        .labels
        .insert("owner".to_string(), "one".to_string());
    let result = provider.list_sandboxes(request).await.unwrap();
    let names: Vec<_> = result
        .sandboxes
        .iter()
        .map(|info| info.name.as_deref())
        .collect();
    assert_eq!(names, vec![Some("dev-b"), Some("dev-a")]);
}

#[tokio::test]
async fn shutdown_stops_persistent_removes_ephemeral_and_reset_removes_the_rest() {
    let provider = InMemorySandboxProvider::new();
    let first = provider
        .create_sandbox(persistent_named("first"))
        .await
        .expect("sandbox should be created");
    let second = provider
        .create_sandbox(persistent_named("second"))
        .await
        .expect("sandbox should be created");
    let ephemeral = provider
        .create_sandbox(named("scratch"))
        .await
        .expect("ephemeral sandbox should be created");

    provider
        .shutdown_sandboxes()
        .await
        .expect("shutdown should succeed");
    let removed = provider
        .get_sandbox(ephemeral.id)
        .await
        .expect_err("ephemeral sandbox should be removed on shutdown");
    assert_eq!(removed.code(), SandboxErrorCode::SandboxNotFound);
    for id in [first.id, second.id] {
        let info = provider
            .get_sandbox(id)
            .await
            .expect("graceful shutdown should keep persistent records");
        assert_eq!(info.status, SandboxStatus::Stopped);
    }

    let deleted = provider
        .delete_sandbox(first.id)
        .await
        .expect("delete should succeed");
    assert_eq!(deleted.id, first.id);
    let missing = provider
        .get_sandbox(first.id)
        .await
        .expect_err("delete should remove the record");
    assert_eq!(missing.code(), SandboxErrorCode::SandboxNotFound);
}

#[tokio::test]
async fn list_cursor_survives_deletion_leaving_one_descending_row() {
    for sort_by in ["created_at", "name"] {
        let provider = InMemorySandboxProvider::new();
        for name in ["dev-a", "dev-b"] {
            provider.create_sandbox(named(name)).await.unwrap();
        }
        let order = ListSandboxesRequest {
            sort_by: Some(sort_by.to_string()),
            sort_order: Some("desc".to_string()),
            ..ListSandboxesRequest::default()
        };
        let first = provider
            .list_sandboxes(ListSandboxesRequest {
                limit: Some(1),
                ..order.clone()
            })
            .await
            .unwrap();
        let cursor = first.next_cursor.expect("first page should have a cursor");
        let survivor = first.sandboxes[0].name.clone();
        provider
            .delete_sandbox(first.sandboxes[0].id)
            .await
            .unwrap();
        let other = if survivor.as_deref() == Some("dev-a") {
            "dev-b"
        } else {
            "dev-a"
        };

        let rest = provider
            .list_sandboxes(ListSandboxesRequest {
                cursor: Some(cursor),
                ..order
            })
            .await
            .unwrap_or_else(|error| panic!("{sort_by}: {error:?}"));
        let names: Vec<_> = rest
            .sandboxes
            .iter()
            .map(|info| info.name.as_deref())
            .collect();
        assert_eq!(names, vec![Some(other)], "{sort_by}");
        assert!(rest.next_cursor.is_none(), "{sort_by}");
    }
}

#[tokio::test]
async fn list_rejects_malformed_cursors_for_the_selected_sort() {
    const UUID: &str = "0123abcd-0000-4000-8000-00000000000a";
    let provider = InMemorySandboxProvider::new();
    provider.create_sandbox(named("dev")).await.unwrap();
    let cases = [
        ("created_at", "not-a-cursor".to_string()),
        ("created_at", format!("1234/{UUID}")),
        ("created_at", format!("0000000000000000000a/{UUID}")),
        (
            "created_at",
            format!("00000000000000000001/{}", UUID.to_uppercase()),
        ),
        (
            "created_at",
            format!("00000000000000000001/{}", UUID.replace('-', "")),
        ),
        ("name", format!("6/{UUID}")),
        ("name", format!("646A/{UUID}")),
        ("name", format!("zz/{UUID}")),
        ("name", format!("/{UUID}")),
        ("name", "6465/not-a-uuid".to_string()),
    ];
    for (sort_by, cursor) in cases {
        let error = provider
            .list_sandboxes(ListSandboxesRequest {
                sort_by: Some(sort_by.to_string()),
                cursor: Some(cursor.clone()),
                ..ListSandboxesRequest::default()
            })
            .await
            .expect_err("malformed cursor should be rejected");
        assert_eq!(
            error.code(),
            SandboxErrorCode::InvalidRequest,
            "{sort_by}: {cursor}"
        );
    }
}

#[tokio::test]
async fn snapshot_filter_intersects_sandbox_id_and_name() {
    let provider = InMemorySandboxProvider::new();
    let alpha = provider
        .create_sandbox(named("alpha"))
        .await
        .expect("sandbox should be created");
    let beta = provider
        .create_sandbox(named("beta"))
        .await
        .expect("sandbox should be created");
    let alpha_snapshot = provider
        .create_snapshot(alpha.id, CreateSnapshotRequest::default())
        .await
        .expect("snapshot should be created");
    provider
        .create_snapshot(beta.id, CreateSnapshotRequest::default())
        .await
        .expect("snapshot should be created");

    let matching = provider
        .list_snapshots(ListSnapshotsRequest {
            sandbox_id: Some(alpha.id),
            sandbox_name: Some("alpha".to_string()),
            ..ListSnapshotsRequest::default()
        })
        .await
        .expect("combined filter should succeed");
    assert_eq!(matching.snapshots, vec![alpha_snapshot]);

    let disagreeing = provider
        .list_snapshots(ListSnapshotsRequest {
            sandbox_id: Some(alpha.id),
            sandbox_name: Some("beta".to_string()),
            ..ListSnapshotsRequest::default()
        })
        .await
        .expect("disagreeing filter should succeed with no rows");
    assert!(disagreeing.snapshots.is_empty());

    let unknown = provider
        .list_snapshots(ListSnapshotsRequest {
            sandbox_id: Some(alpha.id),
            sandbox_name: Some("never-existed".to_string()),
            ..ListSnapshotsRequest::default()
        })
        .await
        .expect("unknown name should not be an error");
    assert!(unknown.snapshots.is_empty());
}

#[tokio::test]
async fn uuid_references_match_in_every_textual_form() {
    let provider = InMemorySandboxProvider::new();
    let created = provider
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .expect("sandbox should be created");
    let snapshot = provider
        .create_snapshot(created.id, CreateSnapshotRequest::default())
        .await
        .expect("snapshot should be created");

    let hyphenated = created.id.to_string();
    let variants = [
        hyphenated.to_uppercase(),
        hyphenated.replace('-', ""),
        format!("{{{hyphenated}}}"),
        format!("urn:uuid:{hyphenated}"),
    ];
    for variant in &variants {
        assert_eq!(
            provider.resolve_sandbox_id(variant).await.unwrap(),
            created.id,
            "{variant}"
        );
        let listed = provider
            .list_snapshots(ListSnapshotsRequest {
                sandbox_name: Some(variant.clone()),
                ..ListSnapshotsRequest::default()
            })
            .await
            .unwrap();
        assert_eq!(listed.snapshots, vec![snapshot.clone()], "{variant}");
    }
}

#[tokio::test]
async fn historical_names_survive_delete_and_name_reuse() {
    let provider = InMemorySandboxProvider::new();
    let first = provider
        .create_sandbox(named("web-app"))
        .await
        .expect("sandbox should be created");
    let old_snapshot = provider
        .create_snapshot(first.id, CreateSnapshotRequest::default())
        .await
        .expect("snapshot should be created");
    provider
        .delete_sandbox(first.id)
        .await
        .expect("delete should succeed");

    assert!(matches!(
        provider.resolve_sandbox_id("web-app").await,
        Err(SandboxError::SandboxNameNotFound { .. })
    ));
    let by_stored_name = provider
        .list_snapshots(ListSnapshotsRequest {
            sandbox_name: Some("web-app".to_string()),
            ..ListSnapshotsRequest::default()
        })
        .await
        .unwrap();
    assert_eq!(by_stored_name.snapshots, vec![old_snapshot.clone()]);

    let second = provider
        .create_sandbox(named("web-app"))
        .await
        .expect("name should be reusable after delete");
    let new_snapshot = provider
        .create_snapshot(second.id, CreateSnapshotRequest::default())
        .await
        .expect("snapshot should be created");
    let reused = provider
        .list_snapshots(ListSnapshotsRequest {
            sandbox_name: Some("web-app".to_string()),
            ..ListSnapshotsRequest::default()
        })
        .await
        .unwrap();
    let mut ids: Vec<SnapshotId> = reused.snapshots.iter().map(|item| item.id).collect();
    ids.sort();
    let mut expected = vec![old_snapshot.id, new_snapshot.id];
    expected.sort();
    assert_eq!(ids, expected);

    let by_old_uuid = provider
        .list_snapshots(ListSnapshotsRequest {
            sandbox_id: Some(first.id),
            sandbox_name: Some(first.id.to_string()),
            ..ListSnapshotsRequest::default()
        })
        .await
        .unwrap();
    assert_eq!(by_old_uuid.snapshots, vec![old_snapshot.clone()]);

    let by_uuid_only = provider
        .list_snapshots(ListSnapshotsRequest {
            sandbox_name: Some(first.id.to_string()),
            ..ListSnapshotsRequest::default()
        })
        .await
        .unwrap();
    assert_eq!(by_uuid_only.snapshots, vec![old_snapshot]);
}
