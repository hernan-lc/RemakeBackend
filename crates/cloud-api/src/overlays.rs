//! Widget backup documents.
//!
//! The cloud is a backup store for local widget documents: it keeps the
//! source (`title`, `behavior`, `template`) as immutable revisions and
//! serves them back for restore. Templates are validated with the desktop
//! compiler crate (`tiktools-widget-template`: vize parse + restrictions +
//! utilitycss compilation) and the artifacts discarded — nothing is ever
//! executed server-side, and the desktop compiles again on restore.
//! Behavior configs stay closed (known types, known keys, bounded numbers).

use crate::{
    api_error::{Authenticated, Kind, RequestId, V3Error},
    paging::{self, Position},
    remote::{binding_digest, parse_body, parse_uuid, throttle},
    AppState,
};
use axum::{
    body::Bytes,
    extract::{Path, Query, RawQuery, State},
    http::StatusCode,
    routing::get,
    Extension, Json, Router,
};
use better_auth::axum_integration::AuthUser;
use cloud_persistence::OverlayStoreError;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use uuid::Uuid;

/// Backup document schema version. Version 1 was the canvas-element layout;
/// version 2 is the widget source backup above.
pub const SCHEMA_VERSION: i64 = 2;
/// Starter kinds announced to clients; a backup's kind is derived from its
/// behavior (see `document_kind`).
pub const OVERLAY_KINDS: &[&str] = &[
    "follow",
    "gift",
    "chat",
    "share",
    "subscribe",
    "likes",
    "ranking",
    "reveal",
];
const MAX_DOCUMENT_BYTES: usize = 64 * 1024;
const MAX_TEMPLATE_BYTES: usize = 32 * 1024;
/// Per-account limits. Every revision is retained as its own row, so both the
/// revision count per backup and the total stored bytes are bounded.
pub const MAX_OVERLAYS_PER_OWNER: i64 = 50;
pub const MAX_REVISIONS_PER_OVERLAY: i64 = 100;
pub const MAX_BYTES_PER_OWNER: i64 = 16 * 1024 * 1024;
const SCOPE: &str = "overlays";
const TOP_KEYS: &[&str] = &["title", "behavior", "template"];

pub fn routes() -> Router<AppState> {
    let no_store = || axum::middleware::map_response(crate::sync::no_store);
    Router::new()
        .route("/api/v3/overlays", get(list).layer(no_store()).post(create))
        .route(
            "/api/v3/overlays/{id}",
            get(read).merge(axum::routing::delete(remove).layer(no_store())),
        )
        .route(
            "/api/v3/overlays/{id}/revisions",
            get(revisions).layer(no_store()).post(revise),
        )
        .route(
            "/api/v3/overlays/{id}/revisions/{revision}",
            get(revision).layer(no_store()),
        )
        .route(
            "/api/v3/overlays/{id}/prune",
            axum::routing::post(prune_revisions),
        )
        .route(
            "/api/v3/overlays/{id}/revisions/{revision}/submit",
            axum::routing::post(submit_review),
        )
        .route(
            "/api/v3/overlays/{id}/revisions/{revision}/withdraw",
            axum::routing::post(withdraw_review),
        )
        // Independent review: cookie session + reviewer role, like v2
        // document moderation. Reviewers see source text only; nothing is
        // executed on this side, ever.
        .route(
            "/api/v3/moderation/overlays",
            get(review_queue).layer(no_store()),
        )
        .route(
            "/api/v3/moderation/overlays/{id}/versions/{revision}/decision",
            axum::routing::post(decide_review),
        )
        .route(
            "/api/v3/moderation/overlays/{id}/versions/{revision}/withdraw",
            axum::routing::post(moderate_withdraw),
        )
        // Public catalog: only the published revision of each overlay.
        .route(
            "/api/v3/catalog/overlays",
            get(public_catalog).layer(no_store()),
        )
        .route(
            "/api/v3/catalog/overlays/{id}",
            get(public_current).layer(no_store()),
        )
        .route(
            "/api/v3/catalog/overlays/{id}/versions/{revision}",
            get(public_version).layer(no_store()),
        )
        .route(
            "/api/v3/catalog/overlays/{id}/fork",
            axum::routing::post(fork_published),
        )
}

/// Result of a successful structural check. Widget backups reference no
/// cloud assets and declare no capabilities, so both sets stay empty; the
/// fields remain for the store contract.
#[derive(Debug, PartialEq, Eq)]
pub struct Checked {
    pub assets: BTreeSet<Uuid>,
    pub capabilities: BTreeSet<&'static str>,
}

fn check_number(behavior: &Value, key: &str, max: f64) -> Result<(), &'static str> {
    match behavior.get(key).and_then(Value::as_f64) {
        Some(value) if value.is_finite() && (0.0..=max).contains(&value) => Ok(()),
        _ => Err("invalidBehavior"),
    }
}

/// Closed behavior validation, mirroring the desktop document rules:
/// known types, known keys only, bounded numbers, required ids.
fn check_behavior(behavior: &Value) -> Result<(), &'static str> {
    let object = behavior.as_object().ok_or("invalidBehavior")?;
    let kind = behavior
        .get("type")
        .and_then(Value::as_str)
        .ok_or("invalidBehavior")?;
    let allowed_keys: &[&str] = match kind {
        "alert" => &["type", "event", "visibleMs"],
        "gift-combo" => &["type", "visibleMs", "comboTimeoutMs", "minDiamonds"],
        "chat-list" | "leaderboard" => &["type", "limit"],
        "ranking" => &["type", "rankingId"],
        "reveal" => &["type", "rankingId", "competitionId"],
        _ => return Err("invalidBehavior"),
    };
    if object
        .keys()
        .any(|key| !allowed_keys.contains(&key.as_str()))
    {
        return Err("invalidBehavior");
    }
    match kind {
        "alert" => {
            match behavior.get("event").and_then(Value::as_str) {
                Some("follow" | "share" | "subscribe") => {}
                _ => return Err("invalidBehavior"),
            }
            check_number(behavior, "visibleMs", 600_000.0)
        }
        "gift-combo" => {
            check_number(behavior, "visibleMs", 600_000.0)?;
            check_number(behavior, "comboTimeoutMs", 600_000.0)?;
            check_number(behavior, "minDiamonds", 1_000_000.0)
        }
        "chat-list" | "leaderboard" => match behavior.get("limit").and_then(Value::as_i64) {
            Some(limit) if (1..=500).contains(&limit) => Ok(()),
            _ => Err("invalidBehavior"),
        },
        "ranking" | "reveal" => {
            let ranking_id = behavior
                .get("rankingId")
                .and_then(Value::as_str)
                .unwrap_or("");
            if ranking_id.trim().is_empty() || ranking_id.len() > 128 {
                return Err("invalidBehavior");
            }
            Ok(())
        }
        _ => Err("invalidBehavior"),
    }
}

/// Validates a widget backup without touching the database.
pub fn check(document: &Value) -> Result<Checked, &'static str> {
    let text = serde_json::to_vec(document).map_err(|_| "invalidDocument")?;
    if text.len() > MAX_DOCUMENT_BYTES {
        return Err("documentTooLarge");
    }
    let object = document.as_object().ok_or("invalidDocument")?;
    if object.keys().any(|key| !TOP_KEYS.contains(&key.as_str())) {
        return Err("unknownKey");
    }
    if TOP_KEYS.iter().any(|key| !object.contains_key(*key)) {
        return Err("invalidDocument");
    }
    let title = document["title"].as_str().ok_or("invalidTitle")?;
    if title.trim().is_empty() || title.chars().count() > 120 || title.chars().any(char::is_control)
    {
        return Err("invalidTitle");
    }
    let template = document["template"].as_str().ok_or("invalidTemplate")?;
    // Scripted documents (`<script setup>`) are accepted as private backups
    // and for package pinning: the shared compiler below validates them
    // (allowlisted imports, no plain `<script>`, no external or dynamic
    // imports, handlers only over script-defined names) and discards the
    // artifacts. Nothing executes server-side, scripted backups are never
    // published through the v2 review catalog, and every read/preflight
    // labels them (`hasScript`) so a restorer or moderator can review the
    // code before the desktop compiles and runs it in the OBS page.
    if template.len() > MAX_TEMPLATE_BYTES || !template.contains("<template") {
        return Err("invalidTemplate");
    }
    check_behavior(&document["behavior"])?;
    // Full template validation through the shared desktop compiler crate:
    // vize parse, expression restrictions and utility CSS compilation.
    // Artifacts are discarded; execution happens only on the desktop.
    tiktools_widget_template::compile_template(
        template,
        &document["behavior"],
        "[data-widget-doc=\"backup\"]",
    )
    .map_err(|_| "invalidTemplate")?;
    Ok(Checked {
        assets: BTreeSet::new(),
        capabilities: BTreeSet::new(),
    })
}

/// Whether a stored backup document carries a `<script setup>` block.
/// Computed from the source on every read: scripted backups stay private
/// to their owner, but clients must label them so restoring or applying
/// one through a package is a reviewed, explicit act — never silent.
pub fn document_has_script(document: &Value) -> bool {
    document["template"]
        .as_str()
        .is_some_and(tiktools_widget_template::template_has_script)
}

/// Display kind for list summaries: the legacy `kind` field when present,
/// otherwise derived from the behavior type.
pub fn document_kind(document: &Value) -> String {
    if let Some(kind) = document.get("kind").and_then(Value::as_str) {
        return kind.to_owned();
    }
    match document["behavior"]["type"].as_str() {
        Some("alert") => document["behavior"]["event"]
            .as_str()
            .unwrap_or("follow")
            .to_owned(),
        Some("gift-combo") => "gift".to_owned(),
        Some("chat-list") => "chat".to_owned(),
        Some("leaderboard") => "likes".to_owned(),
        Some("ranking") | Some("reveal") => "ranking".to_owned(),
        _ => "chat".to_owned(),
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateOverlay {
    document: Value,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ReviseOverlay {
    document: Value,
    #[serde(rename = "expectedRevision")]
    expected_revision: i64,
}

fn refusal(rid: &RequestId, _reason: &'static str) -> V3Error {
    // The reason is stable for clients but never echoes document content.
    V3Error::new(rid, Kind::InvalidRequest)
}

fn overlay_error(rid: &RequestId, error: OverlayStoreError) -> V3Error {
    match error {
        OverlayStoreError::NotFound => V3Error::new(rid, Kind::NotFound),
        OverlayStoreError::Forbidden => V3Error::new(rid, Kind::Forbidden),
        OverlayStoreError::Conflict => V3Error::new(rid, Kind::Conflict),
        OverlayStoreError::QuotaExceeded => V3Error::new(rid, Kind::QuotaExceeded),
        OverlayStoreError::Database(error) => crate::api_error::database(rid, error),
    }
}

fn document_title(document: &Value) -> String {
    document["title"]
        .as_str()
        .unwrap_or_default()
        .trim()
        .to_owned()
}

pub async fn create(
    Authenticated(user): Authenticated,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), V3Error> {
    let owner = &user.user.id;
    throttle(&state, &rid, owner, "overlay-write", 60).await?;
    let request: CreateOverlay = parse_body(&rid, &body, MAX_DOCUMENT_BYTES + 1024)?;
    let checked = check(&request.document).map_err(|r| refusal(&rid, r))?;
    let id = Uuid::new_v4();
    let slug = format!("ov-{}", id.simple());
    let title = document_title(&request.document);
    let digest = binding_digest(&request.document);
    let limits = crate::plans::limits_for_repo(state.plans.as_ref(), owner).await;
    state
        .overlays
        .create(
            owner,
            id,
            &slug,
            &title,
            &request.document,
            &digest,
            checked.assets.iter().copied().collect(),
            limits.max_overlays,
            limits.max_overlay_bytes,
        )
        .await
        .map_err(|error| overlay_error(&rid, error))?;
    Ok((
        StatusCode::CREATED,
        Json(json!({"id": id, "revision": 1, "status": "draft", "schemaVersion": SCHEMA_VERSION})),
    ))
}

pub async fn read(
    Authenticated(user): Authenticated,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, V3Error> {
    let overlay = parse_uuid(&rid, &id)?;
    let row = state
        .overlays
        .read(&user.user.id, overlay)
        .await
        .map_err(|error| overlay_error(&rid, error))?;
    Ok(Json(json!({
        "id": overlay,
        "revision": row.revision,
        "status": row.status,
        "schemaVersion": SCHEMA_VERSION,
        "hasScript": document_has_script(&row.document),
        "document": row.document,
    })))
}

/// Adds a revision. The expected revision guards against overwriting a newer edit.
pub async fn revise(
    Authenticated(user): Authenticated,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), V3Error> {
    let owner = &user.user.id;
    throttle(&state, &rid, owner, "overlay-write", 60).await?;
    let overlay = parse_uuid(&rid, &id)?;
    let request: ReviseOverlay = parse_body(&rid, &body, MAX_DOCUMENT_BYTES + 1024)?;
    let checked = check(&request.document).map_err(|r| refusal(&rid, r))?;
    let limits = crate::plans::limits_for_repo(state.plans.as_ref(), owner).await;
    let next = state
        .overlays
        .revise(
            owner,
            overlay,
            request.expected_revision,
            &document_title(&request.document),
            &request.document,
            &binding_digest(&request.document),
            checked.assets.iter().copied().collect(),
            limits.max_revisions_per_overlay,
            limits.max_overlay_bytes,
        )
        .await
        .map_err(|error| overlay_error(&rid, error))?;
    Ok((
        StatusCode::CREATED,
        Json(json!({"id": overlay, "revision": next, "status": "draft"})),
    ))
}

fn element_count(document: &Value) -> usize {
    // Widget backups have no element list; report the single template.
    document["elements"].as_array().map_or(1, Vec::len)
}

/// `GET /api/v3/overlays`: the caller's overlays, newest created first, as
/// bounded summaries (no document body). `name` is the document title.
pub async fn list(
    Authenticated(user): Authenticated,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    RawQuery(raw): RawQuery,
) -> Result<Json<Value>, V3Error> {
    let owner = &user.user.id;
    let (limit, cursor) = paging::request(&rid, raw)?;
    let (after_at, after_id) = match cursor {
        None => (None, None),
        Some(raw) => match paging::decode(&rid, &raw, SCOPE, owner, false)? {
            Position::Time(at, id) => (Some(at), Some(id)),
            Position::Number(_) => return Err(V3Error::new(&rid, Kind::InvalidRequest)),
        },
    };
    let rows = state
        .overlays
        .list(owner, after_at, after_id, limit + 1)
        .await
        .map_err(|error| overlay_error(&rid, error))?;
    let more = rows.len() as i64 > limit;
    let page = &rows[..rows.len().min(limit as usize)];
    let next = match (more, page.last()) {
        (true, Some(last)) => Some(paging::encode(
            SCOPE,
            owner,
            &Position::Time(last.created_at, last.id),
        )),
        _ => None,
    };
    let items: Vec<Value> = page
        .iter()
        .map(|row| {
            json!({
                "id": row.id,
                "kind": document_kind(&row.document),
                "name": row.title,
                "revision": row.revision,
                "status": row.status,
                "createdAt": row.created_at.to_rfc3339(),
                "updatedAt": row.updated_at.to_rfc3339(),
                "hasScript": document_has_script(&row.document),
                "elementCount": element_count(&row.document),
            })
        })
        .collect();
    Ok(Json(json!({"items": items, "nextCursor": next})))
}

/// `GET /api/v3/overlays/{id}/revisions`: metadata of the retained revisions,
/// newest first, without document bodies. At most 100 revisions exist.
pub async fn revisions(
    Authenticated(user): Authenticated,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    Path(id): Path<String>,
    RawQuery(raw): RawQuery,
) -> Result<Json<Value>, V3Error> {
    let owner = &user.user.id;
    let overlay = parse_uuid(&rid, &id)?;
    let (limit, cursor) = paging::request(&rid, raw)?;
    let scope = format!("{SCOPE}:{overlay}");
    let before = match cursor {
        None => None,
        Some(raw) => match paging::decode(&rid, &raw, &scope, owner, true)? {
            Position::Number(n) => Some(n),
            Position::Time(..) => return Err(V3Error::new(&rid, Kind::InvalidRequest)),
        },
    };
    let result = state
        .overlays
        .revisions(owner, overlay, before, limit + 1)
        .await
        .map_err(|error| overlay_error(&rid, error))?;
    let rows = result.rows;
    let current = result.current;
    let more = rows.len() as i64 > limit;
    let page = &rows[..rows.len().min(limit as usize)];
    let next = match (more, page.last()) {
        (true, Some(last)) => Some(paging::encode(
            &scope,
            owner,
            &Position::Number(last.revision),
        )),
        _ => None,
    };
    let items: Vec<Value> = page
        .iter()
        .map(|row| {
            json!({
                "revision": row.revision,
                "status": row.status,
                "name": row.title,
                "sha256": row.sha256,
                "createdAt": row.created_at.to_rfc3339(),
                "current": row.revision == current,
            })
        })
        .collect();
    Ok(Json(
        json!({"id": overlay, "currentRevision": current, "items": items, "nextCursor": next}),
    ))
}

/// `GET /api/v3/overlays/{id}/revisions/{revision}`: one retained revision with
/// its document.
pub async fn revision(
    Authenticated(user): Authenticated,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    Path((id, revision)): Path<(String, String)>,
) -> Result<Json<Value>, V3Error> {
    let overlay = parse_uuid(&rid, &id)?;
    let number = revision
        .parse::<i64>()
        .ok()
        .filter(|n| *n >= 1)
        .ok_or(V3Error::new(&rid, Kind::InvalidRequest))?;
    let row = state
        .overlays
        .revision(&user.user.id, overlay, number)
        .await
        .map_err(|error| overlay_error(&rid, error))?;
    Ok(Json(json!({
        "id": overlay,
        "revision": number,
        "status": row.status,
        "schemaVersion": SCHEMA_VERSION,
        "sha256": row.sha256,
        "createdAt": row.created_at.to_rfc3339(),
        "current": row.current == number,
        "hasScript": document_has_script(&row.document),
        "document": row.document,
    })))
}

/// `DELETE /api/v3/overlays/{id}`: owner only. Refused with `conflict` while a
/// package pins the overlay at any revision; otherwise every revision is
/// deleted. A repeated delete is `notFound`.
pub async fn remove(
    Authenticated(user): Authenticated,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, V3Error> {
    let owner = &user.user.id;
    throttle(&state, &rid, owner, "overlay-write", 60).await?;
    let overlay = parse_uuid(&rid, &id)?;
    state
        .overlays
        .delete(owner, overlay)
        .await
        .map_err(|error| overlay_error(&rid, error))?;
    Ok(Json(json!({"id": overlay, "deleted": true})))
}

// ---------------------------------------------------------------------------
// Review workflow: private by default (no review needed to use your own
// scripted backups). Review gates only publication to the public catalog.
// ---------------------------------------------------------------------------

fn parse_revision_number(rid: &RequestId, raw: &str) -> Result<i64, V3Error> {
    raw.parse::<i64>()
        .ok()
        .filter(|n| *n >= 1)
        .ok_or_else(|| V3Error::new(rid, Kind::InvalidRequest))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct WithdrawOverlay {
    reason: String,
}

fn checked_reason(rid: &RequestId, reason: &str) -> Result<String, V3Error> {
    let reason = reason.trim().to_owned();
    if reason.is_empty() || reason.len() > 500 || reason.chars().any(char::is_control) {
        return Err(V3Error::new(rid, Kind::InvalidRequest));
    }
    Ok(reason)
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PruneOverlay {
    #[serde(rename = "keepRevisions")]
    keep_revisions: i64,
}

/// Deletes old draft/rejected/withdrawn revisions beyond the newest
/// `keepRevisions`, never the current, pending, or published revision.
pub async fn prune_revisions(
    Authenticated(user): Authenticated,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Json<Value>, V3Error> {
    let owner = &user.user.id;
    throttle(&state, &rid, owner, "overlay-write", 60).await?;
    let overlay = parse_uuid(&rid, &id)?;
    let request: PruneOverlay = parse_body(&rid, &body, 1024)?;
    if !(1..=100).contains(&request.keep_revisions) {
        return Err(V3Error::new(&rid, Kind::InvalidRequest));
    }
    let deleted = state
        .overlays
        .prune_revisions(owner, overlay, request.keep_revisions)
        .await
        .map_err(|error| overlay_error(&rid, error))?;
    Ok(Json(json!({"id": overlay, "deletedRevisions": deleted})))
}

/// Owner submits one draft revision for independent review.
pub async fn submit_review(
    Authenticated(user): Authenticated,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    Path((id, revision)): Path<(String, String)>,
) -> Result<Json<Value>, V3Error> {
    let owner = &user.user.id;
    throttle(&state, &rid, owner, "overlay-write", 60).await?;
    let overlay = parse_uuid(&rid, &id)?;
    let number = parse_revision_number(&rid, &revision)?;
    state
        .overlays
        .submit_review(owner, overlay, number)
        .await
        .map_err(|error| overlay_error(&rid, error))?;
    crate::notifications::notify_reviewers(
        &state,
        owner,
        "overlay.submitted",
        "Overlay submitted for review",
        &format!("Overlay {overlay} revision {number} is pending review."),
        Some(overlay),
    )
    .await;
    Ok(Json(
        json!({"id": overlay, "revision": number, "status": "pending"}),
    ))
}

/// Owner withdraws one of their revisions from review/publication.
pub async fn withdraw_review(
    Authenticated(user): Authenticated,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    Path((id, revision)): Path<(String, String)>,
    body: Bytes,
) -> Result<Json<Value>, V3Error> {
    let owner = &user.user.id;
    throttle(&state, &rid, owner, "overlay-write", 60).await?;
    let overlay = parse_uuid(&rid, &id)?;
    let number = parse_revision_number(&rid, &revision)?;
    let request: WithdrawOverlay = parse_body(&rid, &body, 1024)?;
    let reason = checked_reason(&rid, &request.reason)?;
    state
        .overlays
        .withdraw_review(owner, overlay, number, &reason, false)
        .await
        .map_err(|error| overlay_error(&rid, error))?;
    Ok(Json(
        json!({"id": overlay, "revision": number, "status": "withdrawn"}),
    ))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewQueueQuery {
    after: Option<Uuid>,
}

/// Reviewer queue: oldest pending revision per overlay, excluding the
/// reviewer's own. Items carry the full document as text for inspection.
pub async fn review_queue(
    AuthUser(principal): AuthUser,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    Query(query): Query<ReviewQueueQuery>,
) -> Result<Json<Value>, V3Error> {
    crate::workspace::limit(&state, &principal.user.id, "read", 300)
        .await
        .map_err(|status| {
            if status == StatusCode::TOO_MANY_REQUESTS {
                V3Error::new(&rid, Kind::RateLimited)
            } else {
                V3Error::new(&rid, Kind::TemporaryFailure)
            }
        })?;
    let rows = state
        .overlays
        .review_queue(&principal.user.id, query.after, 51)
        .await
        .map_err(|error| overlay_error(&rid, error))?;
    let more = rows.len() > 50;
    let items: Vec<Value> = rows
        .iter()
        .take(50)
        .map(|row| {
            json!({
                "id": row.id,
                "owner": row.owner_user_id,
                "title": row.title,
                "revision": row.revision,
                "sha256": row.sha256,
                "createdAt": row.created_at.to_rfc3339(),
                "hasScript": document_has_script(&row.document),
                "document": row.document,
            })
        })
        .collect();
    let next_cursor = if more {
        items
            .last()
            .and_then(|item| item["id"].clone().as_str().map(str::to_owned))
    } else {
        None
    };
    Ok(Json(json!({"items": items, "nextCursor": next_cursor})))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct DecideOverlay {
    decision: String,
    reason: String,
}

/// Independent approve/reject. Approving publishes the revision; the
/// reviewer never needs to execute anything to decide.
pub async fn decide_review(
    AuthUser(principal): AuthUser,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    Path((id, revision)): Path<(String, String)>,
    body: Bytes,
) -> Result<StatusCode, V3Error> {
    let overlay = parse_uuid(&rid, &id)?;
    let number = parse_revision_number(&rid, &revision)?;
    let request: DecideOverlay = parse_body(&rid, &body, 1024)?;
    if !matches!(request.decision.as_str(), "approve" | "reject") {
        return Err(V3Error::new(&rid, Kind::InvalidRequest));
    }
    let reason = checked_reason(&rid, &request.reason)?;
    crate::workspace::limit(&state, &principal.user.id, "library-review", 60)
        .await
        .map_err(|status| {
            if status == StatusCode::TOO_MANY_REQUESTS {
                V3Error::new(&rid, Kind::RateLimited)
            } else {
                V3Error::new(&rid, Kind::TemporaryFailure)
            }
        })?;
    let owner = state
        .overlays
        .decide_review(
            &principal.user.id,
            overlay,
            number,
            request.decision == "approve",
            &reason,
        )
        .await
        .map_err(|error| overlay_error(&rid, error))?;
    let (kind, title) = if request.decision == "approve" {
        ("overlay.approved", "Overlay approved and published")
    } else {
        ("overlay.rejected", "Overlay rejected")
    };
    crate::notifications::notify(&state, &owner, kind, title, &reason, Some(overlay)).await;
    Ok(StatusCode::NO_CONTENT)
}

/// Moderator withdrawal of a published/pending revision.
pub async fn moderate_withdraw(
    AuthUser(principal): AuthUser,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    Path((id, revision)): Path<(String, String)>,
    body: Bytes,
) -> Result<Json<Value>, V3Error> {
    let overlay = parse_uuid(&rid, &id)?;
    let number = parse_revision_number(&rid, &revision)?;
    let request: WithdrawOverlay = parse_body(&rid, &body, 1024)?;
    let reason = checked_reason(&rid, &request.reason)?;
    let owner = state
        .overlays
        .withdraw_review(&principal.user.id, overlay, number, &reason, true)
        .await
        .map_err(|error| overlay_error(&rid, error))?;
    crate::notifications::notify(
        &state,
        &owner,
        "overlay.withdrawn",
        "Overlay revision withdrawn by a moderator",
        &reason,
        Some(overlay),
    )
    .await;
    Ok(Json(
        json!({"id": overlay, "revision": number, "status": "withdrawn"}),
    ))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicCatalogQuery {
    after: Option<Uuid>,
}

/// Anonymous public catalog: published overlays only, summaries without
/// document bodies.
pub async fn public_catalog(
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    Query(query): Query<PublicCatalogQuery>,
) -> Result<Json<Value>, V3Error> {
    let rows = state
        .overlays
        .public_catalog(query.after, 51)
        .await
        .map_err(|error| overlay_error(&rid, error))?;
    let more = rows.len() > 50;
    let page = &rows[..rows.len().min(50)];
    let items: Vec<Value> = page
        .iter()
        .map(|row| {
            json!({
                "id": row.id,
                "title": row.title,
                "kind": document_kind(&row.document),
                "revision": row.revision,
                "status": row.status,
                "sha256": row.sha256,
                "createdAt": row.created_at.to_rfc3339(),
                "hasScript": document_has_script(&row.document),
            })
        })
        .collect();
    let next_cursor = if more {
        page.last().map(|row| row.id.to_string())
    } else {
        None
    };
    Ok(Json(json!({"items": items, "nextCursor": next_cursor})))
}

fn public_view(row: &cloud_persistence::OverlayPublishedRecord) -> Value {
    json!({
        "id": row.id,
        "title": row.title,
        "revision": row.revision,
        "status": row.status,
        "schemaVersion": SCHEMA_VERSION,
        "sha256": row.sha256,
        "createdAt": row.created_at.to_rfc3339(),
        "hasScript": document_has_script(&row.document),
        "document": row.document,
    })
}

/// Anonymous current public revision of one overlay.
pub async fn public_current(
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, V3Error> {
    let overlay = parse_uuid(&rid, &id)?;
    let row = state
        .overlays
        .published_current(overlay)
        .await
        .map_err(|error| overlay_error(&rid, error))?;
    Ok(Json(public_view(&row)))
}

/// Anonymous read of any published revision.
pub async fn public_version(
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    Path((id, revision)): Path<(String, String)>,
) -> Result<Json<Value>, V3Error> {
    let overlay = parse_uuid(&rid, &id)?;
    let number = parse_revision_number(&rid, &revision)?;
    let row = state
        .overlays
        .published_version(overlay, number)
        .await
        .map_err(|error| overlay_error(&rid, error))?;
    Ok(Json(public_view(&row)))
}

#[derive(serde::Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct ForkOverlay {
    revision: Option<i64>,
}

/// Copies a published overlay into the caller's private library as a new
/// draft revision 1. The copy is re-validated like any new backup.
pub async fn fork_published(
    Authenticated(user): Authenticated,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), V3Error> {
    let owner = &user.user.id;
    throttle(&state, &rid, owner, "overlay-write", 60).await?;
    let overlay = parse_uuid(&rid, &id)?;
    let request: ForkOverlay = if body.iter().all(|b| b.is_ascii_whitespace()) {
        ForkOverlay::default()
    } else {
        parse_body(&rid, &body, 1024)?
    };
    let source = match request.revision {
        Some(revision) if revision >= 1 => state
            .overlays
            .published_version(overlay, revision)
            .await
            .map_err(|error| overlay_error(&rid, error))?,
        Some(_) => return Err(V3Error::new(&rid, Kind::InvalidRequest)),
        None => state
            .overlays
            .published_current(overlay)
            .await
            .map_err(|error| overlay_error(&rid, error))?,
    };
    let checked = check(&source.document).map_err(|r| refusal(&rid, r))?;
    let new_id = Uuid::new_v4();
    let slug = format!("ov-{}", new_id.simple());
    let title = document_title(&source.document);
    let digest = binding_digest(&source.document);
    let limits = crate::plans::limits_for_repo(state.plans.as_ref(), owner).await;
    state
        .overlays
        .create(
            owner,
            new_id,
            &slug,
            &title,
            &source.document,
            &digest,
            checked.assets.iter().copied().collect(),
            limits.max_overlays,
            limits.max_overlay_bytes,
        )
        .await
        .map_err(|error| overlay_error(&rid, error))?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": new_id,
            "revision": 1,
            "status": "draft",
            "schemaVersion": SCHEMA_VERSION,
            "forkOf": {"documentId": overlay, "revision": source.revision},
        })),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn backup() -> Value {
        json!({
            "title": "Gift alert",
            "behavior": {"type": "gift-combo", "visibleMs": 4000, "comboTimeoutMs": 8000, "minDiamonds": 1},
            "template": "<template><p>{{ name }} sent {{ gift }}</p></template>"
        })
    }

    #[test]
    fn accepts_a_widget_backup() {
        let checked = check(&backup()).unwrap();
        assert!(checked.assets.is_empty());
        assert!(checked.capabilities.is_empty());
        assert_eq!(document_kind(&backup()), "gift");
    }

    #[test]
    fn refuses_unknown_keys_and_missing_fields() {
        let mut doc = backup();
        doc["script"] = json!("alert(1)");
        assert_eq!(check(&doc), Err("unknownKey"));
        let mut doc = backup();
        doc.as_object_mut().unwrap().remove("template");
        assert_eq!(check(&doc), Err("invalidDocument"));
    }

    #[test]
    fn refuses_bad_behaviors_and_script_templates() {
        let mut doc = backup();
        doc["behavior"]["type"] = json!("eval");
        assert_eq!(check(&doc), Err("invalidBehavior"));
        let mut doc = backup();
        doc["behavior"] = json!({"type": "alert", "event": "poke", "visibleMs": 10});
        assert_eq!(check(&doc), Err("invalidBehavior"));
        let mut doc = backup();
        doc["behavior"] = json!({"type": "chat-list", "limit": 9999});
        assert_eq!(check(&doc), Err("invalidBehavior"));
        let mut doc = backup();
        doc["template"] = json!("<template><p>x</p></template><script>alert(1)</script>");
        assert_eq!(check(&doc), Err("invalidTemplate"));
        // Plain <script>, external references and disallowed imports stay
        // refused by the shared compiler even though `<script setup>` over
        // allowlisted packages (`vue`, `animejs`) is a valid backup.
        let mut doc = backup();
        doc["template"] = json!(
            "<script setup>import fs from \"node:fs\";</script><template><p>{{ name }}</p></template>"
        );
        assert_eq!(check(&doc), Err("invalidTemplate"));
        let mut doc = backup();
        doc["template"] = json!("not a template");
        assert_eq!(check(&doc), Err("invalidTemplate"));
    }

    #[test]
    fn accepts_a_scripted_backup_and_labels_it() {
        // The shape of every built-in starter widget: script setup over
        // allowlisted imports, handlers/calls over script-defined names.
        let mut doc = backup();
        doc["template"] = json!(
            "<script setup lang=\"ts\">import { ref } from \"vue\"; const label = ref(\"hi\"); function inc(): void { label.value += \"!\"; }</script><template><button @click=\"inc()\">{{ label }} {{ name }}</button></template>"
        );
        check(&doc).unwrap();
        assert!(document_has_script(&doc));
        assert!(!document_has_script(&backup()));
    }

    #[test]
    fn titles_follow_the_same_rules_as_before() {
        let mut doc = backup();
        doc["title"] = json!("   ");
        assert_eq!(check(&doc), Err("invalidTitle"));
        let mut doc = backup();
        doc["title"] = json!("a\u{0}b");
        assert_eq!(check(&doc), Err("invalidTitle"));
    }
}
