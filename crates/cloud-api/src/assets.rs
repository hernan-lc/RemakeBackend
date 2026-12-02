//! Managed media assets: validated raster uploads owned by one account.
//!
//! The owner can list (newest first, keyset pages), upload with an optional
//! label, rename and delete. An asset an overlay revision still references
//! cannot be deleted, so no stored overlay ever points at a missing image.

use crate::{
    api_error::{Authenticated, Kind, RequestId, V3Error},
    catalog_v3::query_map,
    media::{self, Rejection},
    paging::{self, Position},
    remote::{parse_body, parse_uuid, throttle},
    AppState,
};
use axum::{
    body::Bytes,
    extract::{Path, RawQuery, State},
    http::{header, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, patch},
    Extension, Json, Router,
};
use cloud_persistence::{AssetRecord, AssetStoreError, AssetUploadOutcome};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// Quotas per account. They bound storage in the shared database.
pub const MAX_ASSETS_PER_OWNER: i64 = 200;
pub const MAX_BYTES_PER_OWNER: i64 = 32 * 1024 * 1024;
pub const MAX_LABEL_CHARS: usize = 120;
const SCOPE: &str = "assets";

pub fn routes() -> Router<AppState> {
    let no_store = || axum::middleware::map_response(crate::sync::no_store);
    Router::new()
        .route("/api/v3/assets", get(list).layer(no_store()).post(upload))
        .route(
            "/api/v3/assets/{id}",
            get(read).merge(patch(rename).delete(remove).layer(no_store())),
        )
}

fn asset_error(rid: &RequestId, error: AssetStoreError) -> V3Error {
    match error {
        AssetStoreError::NotFound => V3Error::new(rid, Kind::NotFound),
        AssetStoreError::Conflict => V3Error::new(rid, Kind::Conflict),
        AssetStoreError::QuotaExceeded => V3Error::new(rid, Kind::QuotaExceeded),
        AssetStoreError::Database(error) => crate::api_error::database(rid, error),
    }
}

/// A label is 1..=120 characters with no control or line-separator
/// characters. It is trimmed; the stored value is the trimmed text.
pub fn check_label(label: &str) -> Option<String> {
    let label = label.trim();
    let valid = (1..=MAX_LABEL_CHARS).contains(&label.chars().count())
        && !label
            .chars()
            .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'));
    valid.then(|| label.to_owned())
}

fn view(row: &AssetRecord) -> Value {
    let mut item = json!({
        "id": row.id,
        "sha256": row.sha256,
        "mime": row.mime,
        "width": row.width,
        "height": row.height,
        "size": row.size,
        "createdAt": row.created_at.to_rfc3339(),
    });
    if let Some(label) = &row.label {
        item["label"] = json!(label);
    }
    item
}

pub async fn upload(
    Authenticated(user): Authenticated,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    RawQuery(raw): RawQuery,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), V3Error> {
    let owner = &user.user.id;
    throttle(&state, &rid, owner, "asset-upload", 30).await?;
    // The label travels in the query string (`?label=`, percent-encoded UTF-8)
    // because the body is the raw image. Unknown or repeated keys are refused.
    let params = query_map(&rid, raw, &["label"])?;
    let label = match params.get("label") {
        None => None,
        Some(raw) => Some(check_label(raw).ok_or(V3Error::new(&rid, Kind::InvalidRequest))?),
    };
    // Any refusal is a payload problem: too large, empty, unsupported or damaged.
    let image =
        media::inspect(&body).map_err(|_: Rejection| V3Error::new(&rid, Kind::InvalidRequest))?;
    let digest = hex::encode(Sha256::digest(&body));
    let limits = crate::plans::limits_for_repo(state.plans.as_ref(), owner).await;
    let outcome = state
        .assets
        .upload(
            owner,
            &digest,
            image.format.mime(),
            image.width as i32,
            image.height as i32,
            body.as_ref(),
            label,
            limits.max_assets,
            limits.max_assets_bytes,
        )
        .await
        .map_err(|error| asset_error(&rid, error))?;
    match outcome {
        AssetUploadOutcome::Existing(record) => Ok((StatusCode::OK, Json(view(&record)))),
        AssetUploadOutcome::Created(record) => Ok((StatusCode::CREATED, Json(view(&record)))),
    }
}

/// The caller's assets, newest first (`created_at`, then `id`), as keyset pages.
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
        .assets
        .list(owner, after_at, after_id, limit + 1)
        .await
        .map_err(|error| asset_error(&rid, error))?;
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
    let items: Vec<Value> = page.iter().map(view).collect();
    Ok(Json(json!({"items": items, "nextCursor": next})))
}

/// Serves the stored bytes to the owner only. The content type is the verified
/// one, and `nosniff` stops browsers from reinterpreting the bytes.
pub async fn read(
    Authenticated(user): Authenticated,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Response, V3Error> {
    let asset = parse_uuid(&rid, &id)?;
    let row = state
        .assets
        .read(&user.user.id, asset)
        .await
        .map_err(|error| asset_error(&rid, error))?;
    let mut response = (StatusCode::OK, row.content).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(&row.mime)
            .unwrap_or(HeaderValue::from_static("application/octet-stream")),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, max-age=300"),
    );
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    Ok(response)
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Rename {
    /// Required: a string sets the label, `null` clears it.
    label: Value,
}

/// `PATCH /api/v3/assets/{id}` `{"label": string | null}`. Idempotent.
pub async fn rename(
    Authenticated(user): Authenticated,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Json<Value>, V3Error> {
    let owner = &user.user.id;
    throttle(&state, &rid, owner, "asset-write", 60).await?;
    let asset = parse_uuid(&rid, &id)?;
    let request: Rename = parse_body(&rid, &body, 2048)?;
    let label = match &request.label {
        Value::Null => None,
        Value::String(text) => {
            Some(check_label(text).ok_or(V3Error::new(&rid, Kind::InvalidRequest))?)
        }
        _ => return Err(V3Error::new(&rid, Kind::InvalidRequest)),
    };
    let row = state
        .assets
        .rename(owner, asset, label)
        .await
        .map_err(|error| asset_error(&rid, error))?;
    Ok(Json(view(&row)))
}

/// `DELETE /api/v3/assets/{id}`. Owner only (`notFound` for anyone else, and for
/// an asset that is already gone, so a repeated delete is `notFound`). Refused
/// with `conflict` while any overlay revision of the owner references the asset.
/// Quota is computed from the rows, so deleting frees it immediately.
pub async fn remove(
    Authenticated(user): Authenticated,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, V3Error> {
    let owner = &user.user.id;
    throttle(&state, &rid, owner, "asset-write", 60).await?;
    let asset = parse_uuid(&rid, &id)?;
    state
        .assets
        .delete(owner, asset)
        .await
        .map_err(|error| asset_error(&rid, error))?;
    Ok(Json(json!({"id": asset, "deleted": true})))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_are_trimmed_bounded_and_free_of_control_characters() {
        assert_eq!(check_label("  Logo  ").as_deref(), Some("Logo"));
        assert_eq!(
            check_label("Logotipo ñ 🎉").as_deref(),
            Some("Logotipo ñ 🎉")
        );
        assert_eq!(check_label(&"a".repeat(120)).map(|l| l.len()), Some(120));
        for bad in [
            "",
            "   ",
            "a\nb",
            "tab\there",
            "nul\0",
            "esc\u{1b}",
            "c1\u{85}x",
            "se\u{2028}p",
            &"a".repeat(121),
        ] {
            assert_eq!(check_label(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn uuid_key_expression_strips_every_accepted_spelling() {
        let sql = cloud_persistence::assets::sql_uuid_key("x");
        assert!(sql.contains("'urn:uuid:'") && sql.contains("'{'") && sql.contains("'}'"));
        assert!(sql.starts_with("replace(") && sql.contains("lower(x)"));
    }
}
