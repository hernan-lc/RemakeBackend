//! Package documents: pinned references to plugins, templates, profiles and
//! overlays, plus a read-only preflight.
//!
//! A package is not an install script. It names what it needs at an exact
//! version or revision. Applying it stays in the client, which runs the existing
//! inspect/consent/job flow for plugins and the typed import flow for documents.
//! Imported automations always arrive disabled.

use crate::{
    api_error::{Authenticated, Kind, RequestId, V3Error},
    paging::{self, Position},
    remote::{binding_digest, parse_body, parse_uuid, throttle},
    AppState,
};
use axum::{
    body::Bytes,
    extract::{Path, RawQuery, State},
    http::StatusCode,
    routing::get,
    Extension, Json, Router,
};
use cloud_persistence::PackageStoreError;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashSet;
use uuid::Uuid;

pub const PACKAGE_VERSION: i64 = 1;
pub const MAX_ITEMS: usize = 50;
const MAX_DOCUMENT_BYTES: usize = 32 * 1024;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/v3/packages", get(list).post(create))
        .route(
            "/api/v3/packages/{id}",
            get(read).merge(
                axum::routing::delete(remove)
                    .layer(axum::middleware::map_response(crate::sync::no_store)),
            ),
        )
        .route("/api/v3/packages/{id}/preflight", get(preflight))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreatePackage {
    title: String,
    items: Vec<Item>,
}

#[derive(Deserialize, serde::Serialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Item {
    kind: String,
    id: String,
    /// Plugins pin a semantic version; documents and overlays pin a revision.
    version: Option<String>,
    revision: Option<i64>,
    required: bool,
}

/// Structural checks that need no database. Returns the first refusal reason.
pub fn check(title: &str, items: &[Item]) -> Result<(), &'static str> {
    if title.trim().is_empty() || title.chars().count() > 120 || title.chars().any(char::is_control)
    {
        return Err("invalidTitle");
    }
    if items.is_empty() || items.len() > MAX_ITEMS {
        return Err("invalidItems");
    }
    let mut seen = HashSet::new();
    for item in items {
        if !seen.insert((item.kind.clone(), item.id.clone())) {
            return Err("duplicateItem");
        }
        match item.kind.as_str() {
            "plugin" => {
                if !tiktools_plugin_api::manifest::is_valid_plugin_id(&item.id) {
                    return Err("invalidItem");
                }
                let version = item.version.as_deref().ok_or("missingVersion")?;
                if item.revision.is_some()
                    || tiktools_plugin_api::manifest::parse_version(version).is_none()
                {
                    return Err("invalidVersion");
                }
            }
            "template" | "profile" | "overlay" => {
                if Uuid::parse_str(&item.id).is_err() {
                    return Err("invalidItem");
                }
                if item.version.is_some() || item.revision.filter(|r| *r >= 1).is_none() {
                    return Err("missingRevision");
                }
            }
            _ => return Err("invalidItem"),
        }
    }
    Ok(())
}

fn package_error(rid: &RequestId, error: PackageStoreError) -> V3Error {
    match error {
        PackageStoreError::NotFound => V3Error::new(rid, Kind::NotFound),
        PackageStoreError::Database(error) => crate::api_error::database(rid, error),
    }
}

pub async fn create(
    Authenticated(user): Authenticated,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), V3Error> {
    let owner = &user.user.id;
    throttle(&state, &rid, owner, "package-write", 30).await?;
    let request: CreatePackage = parse_body(&rid, &body, MAX_DOCUMENT_BYTES)?;
    check(&request.title, &request.items).map_err(|_| V3Error::new(&rid, Kind::InvalidRequest))?;
    // Every pinned reference must exist at the pinned version now; drift later is a preflight result.
    for item in &request.items {
        let status = evaluate(&state, &rid, owner, item).await?;
        if status == "missing" || status == "noActiveGeneration" {
            return Err(V3Error::new(&rid, Kind::NotFound));
        }
        if status == "revisionChanged" {
            return Err(V3Error::new(&rid, Kind::Conflict));
        }
    }
    let id = Uuid::new_v4();
    let document = json!({
        "packageVersion": PACKAGE_VERSION,
        "title": request.title.trim(),
        "items": request.items,
    });
    let digest = binding_digest(&document);
    // The repository takes the same per-owner lock as overlay/asset deletion:
    // a pinned overlay cannot be deleted inside the creation transaction.
    let pinned: HashSet<Uuid> = request
        .items
        .iter()
        .filter(|item| item.kind == "overlay")
        .filter_map(|item| Uuid::parse_str(&item.id).ok())
        .collect();
    state
        .packages
        .create(
            owner,
            id,
            request.title.trim(),
            &document,
            &digest,
            pinned.iter().copied().collect(),
        )
        .await
        .map_err(|error| package_error(&rid, error))?;
    Ok((
        StatusCode::CREATED,
        Json(
            json!({"id": id, "revision": 1, "status": "draft", "packageVersion": PACKAGE_VERSION}),
        ),
    ))
}

/// `GET /api/v3/packages`: the caller's packages, newest first, as bounded
/// summaries (id, title, revision, item count — no document body).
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
        Some(raw) => match paging::decode(&rid, &raw, "packages", owner, false)? {
            Position::Time(at, id) => (Some(at), Some(id)),
            Position::Number(_) => return Err(V3Error::new(&rid, Kind::InvalidRequest)),
        },
    };
    let rows = state
        .packages
        .list(owner, after_at, after_id, limit + 1)
        .await
        .map_err(|error| package_error(&rid, error))?;
    let more = rows.len() as i64 > limit;
    let page = &rows[..rows.len().min(limit as usize)];
    let next = match (more, page.last()) {
        (true, Some(last)) => Some(paging::encode(
            "packages",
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
                "title": row.title,
                "revision": row.revision,
                "createdAt": row.created_at.to_rfc3339(),
                "itemCount": row.item_count,
            })
        })
        .collect();
    Ok(Json(json!({"items": items, "nextCursor": next})))
}

pub async fn read(
    Authenticated(user): Authenticated,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, V3Error> {
    let package = parse_uuid(&rid, &id)?;
    let row = state
        .packages
        .read(&user.user.id, package)
        .await
        .map_err(|error| package_error(&rid, error))?;
    Ok(Json(json!({
        "id": package,
        "revision": row.revision,
        "document": row.document,
    })))
}

/// `DELETE /api/v3/packages/{id}`: owner only; `notFound` for others and for a
/// repeated delete. A package is only a list of pins, so deleting it releases the
/// overlays it pinned. Shares the `package-write` limit.
pub async fn remove(
    Authenticated(user): Authenticated,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, V3Error> {
    let owner = &user.user.id;
    throttle(&state, &rid, owner, "package-write", 30).await?;
    let package = parse_uuid(&rid, &id)?;
    state
        .packages
        .delete(owner, package)
        .await
        .map_err(|error| package_error(&rid, error))?;
    Ok(Json(json!({"id": package, "deleted": true})))
}

/// Evaluates one pinned reference against current state.
async fn evaluate(
    state: &AppState,
    rid: &RequestId,
    owner: &str,
    item: &Item,
) -> Result<&'static str, V3Error> {
    let status = match item.kind.as_str() {
        "plugin" => {
            state
                .packages
                .evaluate_plugin(&item.id, item.version.as_deref().unwrap_or_default())
                .await
        }
        "template" | "profile" => {
            let uuid =
                Uuid::parse_str(&item.id).map_err(|_| V3Error::new(rid, Kind::InvalidRequest))?;
            state
                .packages
                .evaluate_public_document(uuid, &item.kind, item.revision)
                .await
        }
        _ => {
            // Overlays and packages are private: only the owner's own copy can satisfy them.
            let uuid =
                Uuid::parse_str(&item.id).map_err(|_| V3Error::new(rid, Kind::InvalidRequest))?;
            state
                .packages
                .evaluate_private_document(owner, uuid, &item.kind, item.revision)
                .await
        }
    }
    .map_err(|error| package_error(rid, error))?;
    Ok(status.as_str())
}

/// Whether the pinned overlay revision carries a `<script setup>` block.
/// Own revisions read owner-scoped; another user's public pin falls back
/// to the published revision read.
async fn overlay_has_script(state: &AppState, owner: &str, item: &Item) -> bool {
    let (Ok(uuid), Some(revision)) = (Uuid::parse_str(&item.id), item.revision) else {
        return false;
    };
    match state.overlays.revision(owner, uuid, revision).await {
        Ok(row) => crate::overlays::document_has_script(&row.document),
        Err(_) => state
            .overlays
            .published_version(uuid, revision)
            .await
            .map(|row| crate::overlays::document_has_script(&row.document))
            .unwrap_or(false),
    }
}

/// Read-only preflight: what the package needs, what is ready, and what blocks
/// application. Applying happens in the client and is never implied by this call.
pub async fn preflight(
    Authenticated(user): Authenticated,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, V3Error> {
    let owner = &user.user.id;
    let package = parse_uuid(&rid, &id)?;
    let row = state
        .packages
        .read(owner, package)
        .await
        .map_err(|error| package_error(&rid, error))?;
    let document: Value = row.document;
    let items: Vec<Item> = serde_json::from_value(document["items"].clone())
        .map_err(|_| V3Error::new(&rid, Kind::TemporaryFailure))?;
    let mut report = Vec::new();
    let mut blocking = Vec::new();
    let mut requires_script_review = false;
    for item in &items {
        let status = evaluate(&state, &rid, owner, item).await?;
        let ready = status == "ready";
        if item.required && !ready {
            blocking.push(json!({"kind": item.kind, "id": item.id, "status": status}));
        }
        // A scripted overlay is labeled so the applying client can require
        // an explicit review of its code before restoring it. Read failures
        // degrade to "not scripted" only when the item is not ready anyway.
        let has_script = if item.kind == "overlay" && ready {
            overlay_has_script(&state, owner, item).await
        } else {
            false
        };
        requires_script_review |= has_script;
        report.push(json!({
            "kind": item.kind,
            "id": item.id,
            "version": item.version,
            "revision": item.revision,
            "required": item.required,
            "status": status,
            "hasScript": has_script,
            // Plugin permissions are shown by the host's consent step; the backend does not store them.
            // A scripted overlay needs the same explicit host review; declarative overlays need none.
            "permissions": if item.kind == "plugin" {
                "reviewRequired"
            } else if has_script {
                "scriptReviewRequired"
            } else {
                "none"
            },
            "activation": if item.kind == "plugin" { "notApplicable" } else { "disabledUntilExplicit" },
        }));
    }
    Ok(Json(json!({
        "packageVersion": PACKAGE_VERSION,
        "items": report,
        "blocking": blocking,
        "canApply": blocking.is_empty(),
        "requiresScriptReview": requires_script_review,
        "applyMode": "clientJournal",
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plugin(id: &str, version: &str) -> Item {
        Item {
            kind: "plugin".into(),
            id: id.into(),
            version: Some(version.into()),
            revision: None,
            required: true,
        }
    }

    #[test]
    fn plugins_pin_versions_and_documents_pin_revisions() {
        assert_eq!(check("Pack", &[plugin("acme.alert", "1.0.0")]), Ok(()));
        assert_eq!(
            check(
                "Pack",
                &[Item {
                    kind: "plugin".into(),
                    id: "acme.alert".into(),
                    version: None,
                    revision: None,
                    required: true
                }]
            ),
            Err("missingVersion")
        );
        assert_eq!(
            check(
                "Pack",
                &[Item {
                    kind: "template".into(),
                    id: Uuid::new_v4().to_string(),
                    version: None,
                    revision: None,
                    required: true
                }]
            ),
            Err("missingRevision")
        );
    }

    #[test]
    fn duplicates_and_unknown_kinds_are_refused() {
        assert_eq!(
            check(
                "Pack",
                &[plugin("acme.alert", "1.0.0"), plugin("acme.alert", "2.0.0")]
            ),
            Err("duplicateItem")
        );
        assert_eq!(
            check(
                "Pack",
                &[Item {
                    kind: "script".into(),
                    id: "x".into(),
                    version: None,
                    revision: Some(1),
                    required: true
                }]
            ),
            Err("invalidItem")
        );
    }

    #[test]
    fn bounds_apply_to_titles_and_item_counts() {
        assert_eq!(
            check("   ", &[plugin("acme.alert", "1.0.0")]),
            Err("invalidTitle")
        );
        assert_eq!(check("Pack", &[]), Err("invalidItems"));
        let many: Vec<Item> = (0..=MAX_ITEMS)
            .map(|i| plugin(&format!("acme.p{i}"), "1.0.0"))
            .collect();
        assert_eq!(check("Pack", &many), Err("invalidItems"));
    }
}
