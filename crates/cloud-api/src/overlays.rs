//! Versioned overlay documents.
//!
//! An overlay is a fixed-schema layout: a canvas, a bounded list of typed
//! elements and the assets they reference. Elements are chosen from the set the
//! renderer knows; there are no free-form nodes, scripts or URLs. Dynamic values
//! may come only from the allow-listed event fields.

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
use cloud_persistence::OverlayStoreError;
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashSet};
use uuid::Uuid;

pub const SCHEMA_VERSION: i64 = 1;
pub const OVERLAY_KINDS: &[&str] = &[
    "follow",
    "gift",
    "chat",
    "share",
    "subscribe",
    "likes",
    "ranking",
];
const ELEMENT_TYPES: &[&str] = &["text", "avatar", "art", "widget"];
const FIELDS: &[&str] = &[
    "viewer.name",
    "viewer.handle",
    "viewer.avatar",
    "gift.name",
    "gift.count",
    "gift.diamonds",
    "chat.message",
    "points.total",
];
const MAX_ELEMENTS: usize = 64;
const MAX_DOCUMENT_BYTES: usize = 64 * 1024;
/// Per-account limits. Every revision is retained as its own row, so both the
/// revision count per overlay and the total stored bytes are bounded.
pub const MAX_OVERLAYS_PER_OWNER: i64 = 50;
pub const MAX_REVISIONS_PER_OVERLAY: i64 = 100;
pub const MAX_BYTES_PER_OWNER: i64 = 16 * 1024 * 1024;
const SCOPE: &str = "overlays";
const TOP_KEYS: &[&str] = &[
    "overlayVersion",
    "kind",
    "title",
    "canvas",
    "elements",
    "capabilities",
];
const ELEMENT_KEYS: &[&str] = &[
    "id", "type", "x", "y", "width", "height", "opacity", "source", "assetId", "text", "widget", "style",
];
const STYLE_KEYS: &[&str] = &[
    "color", "background", "borderColor", "borderWidth", "radius", "fontSize", "fontWeight",
    "fontFamily", "textAlign", "lineHeight", "letterSpacing", "padding", "shadow",
];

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
}

/// Result of a successful structural check: the asset ids the overlay needs
/// and the capabilities it must declare.
#[derive(Debug, PartialEq, Eq)]
pub struct Checked {
    pub assets: BTreeSet<Uuid>,
    pub capabilities: BTreeSet<&'static str>,
}

fn int(value: &Value) -> Option<i64> {
    value.as_i64()
}


fn is_hex_color(value: &str) -> bool {
    let hex = value.strip_prefix('#').unwrap_or("");
    (hex.len() == 6 || hex.len() == 8) && hex.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Mirrors the app's closed element style: no free CSS, only bounded numbers,
/// enums and hex colors. Unknown keys are refused.
fn check_style(style: &Value) -> bool {
    let Some(object) = style.as_object() else {
        return false;
    };
    if object.keys().any(|key| !STYLE_KEYS.contains(&key.as_str())) {
        return false;
    }
    for key in ["color", "background", "borderColor"] {
        match object.get(key) {
            None => {}
            Some(value) => {
                if !value.as_str().is_some_and(is_hex_color) {
                    return false;
                }
            }
        }
    }
    for (key, min, max) in [
        ("borderWidth", 0.0, 8.0),
        ("radius", 0.0, 48.0),
        ("fontSize", 8.0, 96.0),
        ("fontWeight", 100.0, 900.0),
        ("lineHeight", 1.0, 3.0),
        ("letterSpacing", -2.0, 8.0),
        ("padding", 0.0, 48.0),
    ] {
        match object.get(key) {
            None => {}
            Some(value) => {
                if !value.as_f64().is_some_and(|number| (min..=max).contains(&number)) {
                    return false;
                }
            }
        }
    }
    match object.get("fontFamily") {
        None => {}
        Some(value) => {
            if !matches!(value.as_str(), Some("sans" | "serif" | "mono")) {
                return false;
            }
        }
    }
    match object.get("textAlign") {
        None => {}
        Some(value) => {
            if !matches!(value.as_str(), Some("left" | "center" | "right")) {
                return false;
            }
        }
    }
    match object.get("shadow") {
        None => {}
        Some(value) => {
            if !value.is_boolean() {
                return false;
            }
        }
    }
    true
}

/// Validates the document without touching the database. Ownership of the
/// referenced assets is checked separately.
pub fn check(document: &Value) -> Result<Checked, &'static str> {
    let text = serde_json::to_vec(document).map_err(|_| "invalidDocument")?;
    if text.len() > MAX_DOCUMENT_BYTES {
        return Err("documentTooLarge");
    }
    let object = document.as_object().ok_or("invalidDocument")?;
    if object.keys().any(|k| !TOP_KEYS.contains(&k.as_str())) {
        return Err("unknownKey");
    }
    if int(&document["overlayVersion"]) != Some(SCHEMA_VERSION) {
        return Err("unsupportedSchema");
    }
    let kind = document["kind"].as_str().ok_or("invalidKind")?;
    if !OVERLAY_KINDS.contains(&kind) {
        return Err("invalidKind");
    }
    let title = document["title"].as_str().ok_or("invalidTitle")?;
    if title.trim().is_empty() || title.chars().count() > 120 || title.chars().any(char::is_control)
    {
        return Err("invalidTitle");
    }
    let canvas = &document["canvas"];
    let (cw, ch) = match (int(&canvas["width"]), int(&canvas["height"])) {
        (Some(w), Some(h))
            if (320..=3840).contains(&w)
                && (180..=2160).contains(&h)
                && canvas.as_object().map(|o| o.len()) == Some(2) =>
        {
            (w, h)
        }
        _ => return Err("invalidCanvas"),
    };
    let elements = document["elements"].as_array().ok_or("invalidElements")?;
    if elements.len() > MAX_ELEMENTS {
        return Err("tooManyElements");
    }
    let mut ids = HashSet::new();
    let mut assets = BTreeSet::new();
    let mut capabilities = BTreeSet::new();
    for element in elements {
        let obj = element.as_object().ok_or("invalidElement")?;
        if obj.keys().any(|k| !ELEMENT_KEYS.contains(&k.as_str())) {
            return Err("unknownElementKey");
        }
        let id = element["id"].as_str().ok_or("invalidElement")?;
        if id.is_empty()
            || id.len() > 64
            || !id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        {
            return Err("invalidElementId");
        }
        if !ids.insert(id.to_owned()) {
            return Err("duplicateElementId");
        }
        let kind = element["type"].as_str().ok_or("invalidElementType")?;
        if !ELEMENT_TYPES.contains(&kind) {
            return Err("invalidElementType");
        }
        let fits = match (
            int(&element["x"]),
            int(&element["y"]),
            int(&element["width"]),
            int(&element["height"]),
        ) {
            (Some(x), Some(y), Some(w), Some(h)) => {
                x >= 0 && y >= 0 && w >= 1 && h >= 1 && x + w <= cw && y + h <= ch
            }
            _ => false,
        };
        if !fits {
            return Err("invalidGeometry");
        }
        if let Some(style) = element.get("style") {
            if !check_style(style) {
                return Err("invalidStyle");
            }
        }
        match element.get("opacity") {
            None => {}
            Some(value) => match value.as_f64() {
                Some(o) if (0.0..=1.0).contains(&o) => {}
                _ => return Err("invalidOpacity"),
            },
        }
        match kind {
            "text" => {
                if element.get("assetId").is_some() {
                    return Err("unexpectedAsset");
                }
                match element["source"]["kind"].as_str() {
                    Some("static") => {
                        if element["source"].as_object().map(|o| o.len()) != Some(2) {
                            return Err("invalidSource");
                        }
                        let text = element["source"]["text"].as_str().ok_or("invalidSource")?;
                        if text.chars().count() > 200
                            || text.chars().any(|c| c.is_control() && c != '\n')
                        {
                            return Err("invalidSource");
                        }
                    }
                    Some("field") => {
                        if element["source"].as_object().map(|o| o.len()) != Some(2) {
                            return Err("invalidSource");
                        }
                        let field = element["source"]["field"].as_str().ok_or("invalidSource")?;
                        if !FIELDS.contains(&field) || field == "viewer.avatar" {
                            return Err("invalidSource");
                        }
                        capabilities.insert("live.read");
                    }
                    _ => return Err("invalidSource"),
                }
                if element.get("text").is_some() {
                    return Err("unexpectedText");
                }
            }
            "avatar" => {
                let ok = element["source"] == json!({"kind": "field", "field": "viewer.avatar"});
                if !ok || element.get("assetId").is_some() || element.get("text").is_some() {
                    return Err("invalidSource");
                }
                capabilities.insert("live.read");
            }
            "art" => {
                let asset = element["assetId"].as_str().ok_or("missingAsset")?;
                let asset = Uuid::parse_str(asset).map_err(|_| "missingAsset")?;
                if element.get("text").is_some() {
                    return Err("unexpectedText");
                }
                if element.get("source").is_some() {
                    return Err("unexpectedSource");
                }
                assets.insert(asset);
            }
            "widget" => {
                if element.get("assetId").is_some()
                    || element.get("text").is_some()
                    || element.get("source").is_some()
                {
                    return Err("invalidWidget");
                }
                let widget = element["widget"].as_object().ok_or("invalidWidget")?;
                if widget.len() != 2
                    || !widget.contains_key("kind")
                    || !widget.contains_key("design")
                {
                    return Err("invalidWidget");
                }
                let kind = widget["kind"].as_str().ok_or("invalidWidget")?;
                if !OVERLAY_KINDS.contains(&kind) {
                    return Err("invalidWidget");
                }
                // A widget design is arbitrary editor JSON; the document byte
                // limit bounds its real size, this bounds its key count.
                let design = widget["design"].as_object().ok_or("invalidWidget")?;
                if design.len() > 256 {
                    return Err("invalidWidget");
                }
                // Widget designs may interpolate live event fields.
                capabilities.insert("live.read");
            }
            _ => return Err("invalidElementType"),
        }
    }
    let declared: BTreeSet<&str> = match document.get("capabilities") {
        None => BTreeSet::new(),
        Some(value) => value
            .as_array()
            .ok_or("invalidCapabilities")?
            .iter()
            .map(|c| {
                c.as_str()
                    .and_then(|c| ["live.read"].iter().find(|known| **known == c).copied())
                    .ok_or("invalidCapabilities")
            })
            .collect::<Result<_, _>>()?,
    };
    if !capabilities.iter().all(|c| declared.contains(c)) {
        return Err("missingCapability");
    }
    Ok(Checked {
        assets,
        capabilities,
    })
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
    document["elements"].as_array().map_or(0, Vec::len)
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
                "kind": row.document["kind"],
                "name": row.title,
                "revision": row.revision,
                "status": row.status,
                "createdAt": row.created_at.to_rfc3339(),
                "updatedAt": row.updated_at.to_rfc3339(),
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

#[cfg(test)]
mod tests {
    use super::*;

    fn overlay() -> Value {
        json!({
            "overlayVersion": 1,
            "kind": "chat",
            "title": "Chat",
            "canvas": {"width": 1920, "height": 1080},
            "elements": [
                {"id": "title", "type": "text", "x": 0, "y": 0, "width": 400, "height": 60, "source": {"kind": "static", "text": "Live chat"}},
                {"id": "who", "type": "text", "x": 0, "y": 60, "width": 400, "height": 40, "opacity": 0.8, "source": {"kind": "field", "field": "viewer.name"}},
                {"id": "avatar", "type": "avatar", "x": 0, "y": 100, "width": 64, "height": 64, "source": {"kind": "field", "field": "viewer.avatar"}}
            ],
            "capabilities": ["live.read"]
        })
    }

    #[test]
    fn accepts_a_typed_layout_and_reports_needed_capabilities() {
        let checked = check(&overlay()).unwrap();
        assert!(checked.capabilities.contains("live.read"));
        assert!(checked.assets.is_empty());
    }

    #[test]
    fn refuses_unknown_keys_types_and_out_of_canvas_geometry() {
        let mut doc = overlay();
        doc["script"] = json!("alert(1)");
        assert_eq!(check(&doc), Err("unknownKey"));
        let mut doc = overlay();
        doc["elements"][0]["type"] = json!("html");
        assert_eq!(check(&doc), Err("invalidElementType"));
        let mut doc = overlay();
        doc["elements"][0]["x"] = json!(1900);
        assert_eq!(check(&doc), Err("invalidGeometry"));
        let mut doc = overlay();
        doc["elements"][1]["source"] = json!({"kind": "field", "field": "secret.token"});
        assert_eq!(check(&doc), Err("invalidSource"));
    }

    #[test]
    fn avatar_and_field_sources_require_the_live_capability_to_be_declared() {
        let mut doc = overlay();
        doc.as_object_mut().unwrap().remove("capabilities");
        assert_eq!(check(&doc), Err("missingCapability"));
    }

    #[test]
    fn art_elements_name_an_asset_and_carry_no_free_text() {
        let mut doc = overlay();
        doc["elements"] = json!([
            {"id": "logo", "type": "art", "x": 0, "y": 0, "width": 128, "height": 128, "assetId": Uuid::new_v4().to_string()}
        ]);
        doc["capabilities"] = json!([]);
        let checked = check(&doc).unwrap();
        assert_eq!(checked.assets.len(), 1);
        doc["elements"][0]["text"] = json!("<img src=x>");
        assert_eq!(check(&doc), Err("unexpectedText"));
    }

    #[test]
    fn element_ids_are_unique_and_bounded() {
        let mut doc = overlay();
        doc["elements"][1]["id"] = json!("title");
        assert_eq!(check(&doc), Err("duplicateElementId"));
        let mut doc = overlay();
        doc["elements"] = json!((0..65).map(|i| json!({"id": format!("e{i}"), "type": "text", "x": 0, "y": 0, "width": 1, "height": 1, "source": {"kind": "static", "text": "x"}})).collect::<Vec<_>>());
        assert_eq!(check(&doc), Err("tooManyElements"));
    }

    #[test]
    fn widget_elements_carry_a_known_kind_and_a_bounded_design() {
        let mut doc = overlay();
        doc["elements"] = json!([
            {"id": "widget", "type": "widget", "x": 0, "y": 0, "width": 400, "height": 100,
             "widget": {"kind": "gift", "design": {"radius": 12}}}
        ]);
        doc["capabilities"] = json!(["live.read"]);
        let checked = check(&doc).unwrap();
        assert!(checked.capabilities.contains("live.read"));
        doc["elements"][0]["widget"]["kind"] = json!("unknown");
        assert_eq!(check(&doc), Err("invalidWidget"));
        doc["elements"][0]["widget"] = json!({"kind": "gift", "design": {}, "extra": true});
        assert_eq!(check(&doc), Err("invalidWidget"));
    }

    #[test]
    fn element_style_is_closed_and_bounded() {
        let mut doc = overlay();
        doc["elements"][0]["style"] = json!({"color": "#ff00aa", "fontSize": 20, "textAlign": "center"});
        assert!(check(&doc).is_ok());
        doc["elements"][0]["style"] = json!({"color": "red"});
        assert_eq!(check(&doc), Err("invalidStyle"));
        doc["elements"][0]["style"] = json!({"position": "absolute"});
        assert_eq!(check(&doc), Err("invalidStyle"));
        doc["elements"][0]["style"] = json!({"fontSize": 200});
        assert_eq!(check(&doc), Err("invalidStyle"));
    }

    #[test]
    fn schema_version_and_canvas_are_fixed() {
        let mut doc = overlay();
        doc["overlayVersion"] = json!(2);
        assert_eq!(check(&doc), Err("unsupportedSchema"));
        let mut doc = overlay();
        doc["canvas"] = json!({"width": 100, "height": 100});
        assert_eq!(check(&doc), Err("invalidCanvas"));
    }
}
