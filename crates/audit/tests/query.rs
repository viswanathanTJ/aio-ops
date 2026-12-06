use std::sync::{Arc, Mutex};

use aio_ops_audit::{
    ActorKind, Audit, AuditEntry, AuditFilter, AuditResult, LocalKey, StoredEntry,
};
use aio_ops_core::Clock;
use futures_util::TryStreamExt;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

struct FakeClock(Mutex<OffsetDateTime>);

impl Clock for FakeClock {
    fn now(&self) -> OffsetDateTime {
        *self.0.lock().unwrap()
    }
}

fn at(s: &str) -> OffsetDateTime {
    OffsetDateTime::parse(s, &Rfc3339).unwrap()
}

async fn setup() -> (tempfile::TempDir, Arc<Audit>, Arc<FakeClock>) {
    let dir = tempfile::tempdir().unwrap();
    let pool = aio_ops_db::open(&dir.path().join("t.db")).await.unwrap();
    let key = Arc::new(LocalKey::load_or_create(&dir.path().join("local.key")).unwrap());
    let clock = Arc::new(FakeClock(Mutex::new(at("2026-12-06T10:00:00Z"))));
    let audit = Arc::new(Audit::new(pool, key, clock.clone()));
    (dir, audit, clock)
}

fn entry(kind: ActorKind, actor: Option<&str>, action: &str) -> AuditEntry {
    AuditEntry {
        actor_kind: kind,
        actor_id: actor.map(Into::into),
        ip: None,
        user_agent: None,
        action: action.into(),
        target: None,
        summary: serde_json::json!({}),
        result: AuditResult::Ok,
    }
}

async fn append_actions(audit: &Audit, actions: &[&str]) {
    for a in actions {
        audit
            .append(entry(ActorKind::User, Some("u1"), a))
            .await
            .unwrap();
    }
}

fn prefixes(p: &[&str]) -> AuditFilter {
    AuditFilter {
        action_prefixes: p.iter().map(|s| (*s).to_owned()).collect(),
        ..AuditFilter::default()
    }
}

fn seqs(rows: &[StoredEntry]) -> Vec<i64> {
    rows.iter().map(|r| r.seq).collect()
}

fn actions(rows: &[StoredEntry]) -> Vec<&str> {
    rows.iter().map(|r| r.action.as_str()).collect()
}

#[tokio::test]
async fn page_is_newest_first_with_cursor() {
    let (_d, audit, _c) = setup().await;
    append_actions(&audit, &["a.one", "a.two", "a.three", "a.four", "a.five"]).await;
    let f = AuditFilter::default();
    assert_eq!(seqs(&audit.page(&f, 2).await.unwrap().entries), [5, 4]);
    let f = AuditFilter {
        before_seq: Some(4),
        ..AuditFilter::default()
    };
    assert_eq!(seqs(&audit.page(&f, 2).await.unwrap().entries), [3, 2]);
}

#[tokio::test]
async fn action_prefix_matches_category_not_substring() {
    let (_d, audit, _c) = setup().await;
    append_actions(&audit, &["auth.signin", "authx.y", "auth", "user.removed"]).await;
    let rows = audit.page(&prefixes(&["auth"]), 50).await.unwrap().entries;
    assert_eq!(actions(&rows), ["auth", "auth.signin"]);
    let rows = audit
        .page(&prefixes(&["auth", "user"]), 50)
        .await
        .unwrap()
        .entries;
    assert_eq!(rows.len(), 3);
}

#[tokio::test]
async fn underscore_in_prefix_is_literal() {
    let (_d, audit, _c) = setup().await;
    append_actions(&audit, &["auth.sign_in", "auth.signxin"]).await;
    let rows = audit
        .page(&prefixes(&["auth.sign_in"]), 50)
        .await
        .unwrap()
        .entries;
    assert_eq!(actions(&rows), ["auth.sign_in"]);
}

#[tokio::test]
async fn from_to_with_non_utc_offset() {
    let (_d, audit, clock) = setup().await;
    for t in [
        "2026-12-06T10:00:00Z",
        "2026-12-06T11:00:00Z",
        "2026-12-06T12:00:00Z",
    ] {
        *clock.0.lock().unwrap() = at(t);
        append_actions(&audit, &["a.b"]).await;
    }
    let f = AuditFilter {
        from: Some(at("2026-12-06T16:30:00+05:30")),
        to: Some(at("2026-12-06T17:30:00+05:30")),
        ..AuditFilter::default()
    };
    let rows = audit.page(&f, 50).await.unwrap().entries;
    assert_eq!(seqs(&rows), [2]);
    assert!(rows[0].ts.starts_with("2026-12-06T11:00:00"));
}

#[tokio::test]
async fn actor_filters() {
    let (_d, audit, _c) = setup().await;
    audit
        .append(entry(ActorKind::User, Some("u1"), "a.b"))
        .await
        .unwrap();
    audit
        .append(entry(ActorKind::System, None, "a.b"))
        .await
        .unwrap();
    audit
        .append(entry(ActorKind::User, Some("u2"), "a.b"))
        .await
        .unwrap();
    let f = AuditFilter {
        actor_kind: Some(ActorKind::System),
        ..AuditFilter::default()
    };
    assert_eq!(seqs(&audit.page(&f, 50).await.unwrap().entries), [2]);
    let f = AuditFilter {
        actor_id: Some("u2".into()),
        ..AuditFilter::default()
    };
    assert_eq!(seqs(&audit.page(&f, 50).await.unwrap().entries), [3]);
}

#[tokio::test]
async fn stream_is_oldest_first_and_filtered() {
    let (_d, audit, _c) = setup().await;
    // More than one 500-row batch, to cross the batch boundary.
    for n in 0..1203 {
        let action = if n % 3 == 0 { "keep.x" } else { "drop.x" };
        audit
            .append(entry(ActorKind::User, Some("u1"), action))
            .await
            .unwrap();
    }
    let all: Vec<StoredEntry> = audit
        .stream(AuditFilter::default())
        .try_collect()
        .await
        .unwrap();
    assert_eq!(all.len(), 1203);
    assert!(all.windows(2).all(|w| w[0].seq + 1 == w[1].seq));
    let kept: Vec<StoredEntry> = audit
        .stream(prefixes(&["keep"]))
        .try_collect()
        .await
        .unwrap();
    assert_eq!(kept.len(), 401);
    assert!(kept.windows(2).all(|w| w[0].seq < w[1].seq));
    assert!(kept.iter().all(|r| r.action == "keep.x"));
}

#[tokio::test]
async fn stream_and_page_skip_undecodable_rows() {
    let (_d, audit, _c) = setup().await;
    append_actions(&audit, &["a.one", "a.two", "a.three"]).await;
    // The decoder is shared with verify: a row verify calls bad is skipped here.
    let pool = aio_ops_db::open(_d.path().join("t.db").as_path())
        .await
        .unwrap();
    let mut c = pool.acquire().await.unwrap();
    aio_ops_db::sqlx::query("DROP TRIGGER audit_no_update")
        .execute(&mut *c)
        .await
        .unwrap();
    aio_ops_db::sqlx::query("UPDATE audit_log SET summary = '{not json' WHERE seq = 2")
        .execute(&mut *c)
        .await
        .unwrap();
    drop(c);
    let rows = audit
        .page(&AuditFilter::default(), 50)
        .await
        .unwrap()
        .entries;
    assert_eq!(seqs(&rows), [3, 1]);
    let streamed: Vec<StoredEntry> = audit
        .stream(AuditFilter::default())
        .try_collect()
        .await
        .unwrap();
    assert_eq!(seqs(&streamed), [1, 3]);
}

#[test]
fn valid_prefix_cases() {
    for ok in ["auth", "auth.signin", "user_role.changed"] {
        assert!(AuditFilter::valid_prefix(ok), "{ok}");
    }
    for bad in ["", "Auth", "a.b.c", "a%", "a'--", "auth.", ".x"] {
        assert!(!AuditFilter::valid_prefix(bad), "{bad}");
    }
}

#[tokio::test]
async fn page_cursor_survives_an_undecodable_row() {
    let (_d, audit, _c) = setup().await;
    append_actions(&audit, &["a.one", "a.two", "a.three", "a.four"]).await;
    // Row 3 cannot be decoded: its summary is not JSON.
    let pool = aio_ops_db::open(_d.path().join("t.db").as_path())
        .await
        .unwrap();
    aio_ops_db::sqlx::query("DROP TRIGGER audit_no_update")
        .execute(&pool)
        .await
        .unwrap();
    aio_ops_db::sqlx::query("UPDATE audit_log SET summary = 'not json' WHERE seq = 3")
        .execute(&pool)
        .await
        .unwrap();
    let f = AuditFilter::default();
    let p = audit.page(&f, 2).await.unwrap();
    // Two rows were scanned (4 and 3) but only one decodes: more exist, and
    // the cursor is the last scanned seq.
    assert_eq!(seqs(&p.entries), [4]);
    assert_eq!(p.next_cursor, Some(3));
    let f = AuditFilter {
        before_seq: p.next_cursor,
        ..AuditFilter::default()
    };
    let p = audit.page(&f, 2).await.unwrap();
    assert_eq!(seqs(&p.entries), [2, 1]);
    assert_eq!(p.next_cursor, None);
}
