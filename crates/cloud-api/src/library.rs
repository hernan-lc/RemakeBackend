//! Private drafts and independently reviewed, immutable public templates/profiles.
//!
//! HTTP handlers in this module validate request shape, rate limits, ETag
//! preconditions, and response contracts. All database state transitions are
//! composed transactionally in `cloud-persistence`.
use crate::{dual_auth::DualUser, portable, workspace, AppState};
use axum::{
    body::Bytes,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use better_auth::axum_integration::AuthUser;
use cloud_persistence::library::{
    LibraryDocumentRecord, LibraryPage as StorePage, LibraryStoreError,
};
use cloud_persistence::LibraryRepository;
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Create {
    kind: String,
    document: Value,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Update {
    document: Value,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Page {
    after: Option<Uuid>,
    kind: Option<String>,
    q: Option<String>,
}

fn check_page(page: &Page) -> Result<(), StatusCode> {
    if page
        .kind
        .as_ref()
        .is_some_and(|k| !matches!(k.as_str(), "template" | "profile"))
        || page.q.as_ref().is_some_and(|q| q.len() > 100)
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(())
}

fn store_page(page: Page) -> StorePage {
    StorePage {
        after: page.after,
        kind: page.kind,
        q: page.q,
    }
}

pub(crate) fn digest(doc: &Value) -> String {
    cloud_persistence::library::portable_digest(doc)
}

fn store_error(error: LibraryStoreError) -> StatusCode {
    if let LibraryStoreError::Database { message } = &error {
        tracing::error!(error = %message, "cloud library database operation failed");
    }
    match error {
        LibraryStoreError::NotFound => StatusCode::NOT_FOUND,
        LibraryStoreError::Unauthorized => StatusCode::UNAUTHORIZED,
        LibraryStoreError::Forbidden => StatusCode::FORBIDDEN,
        LibraryStoreError::Conflict => StatusCode::CONFLICT,
        LibraryStoreError::BadRequest => StatusCode::BAD_REQUEST,
        LibraryStoreError::InsufficientStorage => StatusCode::INSUFFICIENT_STORAGE,
        LibraryStoreError::CorruptIdentity => StatusCode::SERVICE_UNAVAILABLE,
        LibraryStoreError::PayloadTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        LibraryStoreError::Database { .. } => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

fn check_identity(record: &LibraryDocumentRecord) -> Result<Value, StatusCode> {
    if !cloud_persistence::library::valid_identity(&record.kind, &record.sha256, &record.document) {
        // Legacy hashes made before JSONB normalization require an explicit,
        // audited repair. Never advertise a false identity or rewrite on GET.
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    Ok(record.document.clone())
}

fn view(record: &LibraryDocumentRecord, content: bool) -> Result<Value, StatusCode> {
    let document = check_identity(record)?;
    let mut result = json!({
        "id":record.id,
        "kind":record.kind,
        "slug":record.slug,
        "revision":record.revision,
        "title":record.title,
        "sha256":record.sha256,
        "status":record.status
    });
    // Provenance is owner-visible metadata; public catalog queries leave these
    // fields unset in persistence so it is not exposed there.
    if let (Some(source), Some(revision)) = (record.fork_of_document, record.fork_of_revision) {
        result["forkOf"] = json!({"documentId":source,"revision":revision});
    }
    if content {
        result["document"] = document;
    }
    Ok(result)
}

fn listing(rows: Vec<LibraryDocumentRecord>) -> Result<Value, StatusCode> {
    let more = rows.len() > 50;
    let items: Vec<_> = rows
        .iter()
        .take(50)
        .map(|r| view(r, false))
        .collect::<Result<_, _>>()?;
    let next = if more {
        items.last().map(|v| v["id"].clone())
    } else {
        None
    };
    Ok(json!({"items":items,"nextCursor":next}))
}

pub async fn create(
    DualUser(user): DualUser,
    State(state): State<AppState>,
    Json(input): Json<Create>,
) -> Result<(StatusCode, HeaderMap, Json<Value>), StatusCode> {
    if !portable::document(&input.kind, &input.document) {
        return Err(StatusCode::BAD_REQUEST);
    }
    workspace::limit(&state, &user.user.id, "library-write", 60).await?;
    let created = state
        .library
        .create(&user.user.id, &input.kind, input.document)
        .await
        .map_err(store_error)?;
    Ok((
        StatusCode::CREATED,
        workspace::etag(1),
        Json(json!({"id":created.id,"revision":1,"status":"draft"})),
    ))
}

pub async fn list(
    DualUser(user): DualUser,
    State(state): State<AppState>,
    Query(page): Query<Page>,
) -> Result<Json<Value>, StatusCode> {
    check_page(&page)?;
    workspace::limit(&state, &user.user.id, "read", 300).await?;
    let rows = state
        .library
        .list_owned(&user.user.id, store_page(page))
        .await
        .map_err(store_error)?;
    Ok(Json(listing(rows)?))
}

pub async fn get(
    DualUser(user): DualUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<(HeaderMap, Json<Value>), StatusCode> {
    workspace::limit(&state, &user.user.id, "read", 300).await?;
    let record = state
        .library
        .get_owned(&user.user.id, id)
        .await
        .map_err(store_error)?;
    let revision = record.revision;
    Ok((workspace::etag(revision), Json(view(&record, true)?)))
}

pub async fn update(
    DualUser(user): DualUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    Json(input): Json<Update>,
) -> Result<(HeaderMap, Json<Value>), StatusCode> {
    let expected = workspace::precondition(&headers)?.ok_or(StatusCode::BAD_REQUEST)?;
    workspace::limit(&state, &user.user.id, "library-write", 60).await?;
    let updated = state
        .library
        .update(&user.user.id, id, expected, input.document)
        .await
        .map_err(store_error)?;
    Ok((
        workspace::etag(updated.revision),
        Json(json!({"id":id,"revision":updated.revision,"status":"draft"})),
    ))
}

pub async fn delete(
    DualUser(user): DualUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<StatusCode, StatusCode> {
    let expected = workspace::precondition(&headers)?.ok_or(StatusCode::BAD_REQUEST)?;
    workspace::limit(&state, &user.user.id, "library-write", 60).await?;
    state
        .library
        .delete(&user.user.id, id, expected)
        .await
        .map_err(store_error)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VersionPage {
    after: Option<i64>,
}

pub async fn versions(
    DualUser(user): DualUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Query(page): Query<VersionPage>,
) -> Result<Json<Value>, StatusCode> {
    if page.after.is_some_and(|n| n < 0) {
        return Err(StatusCode::BAD_REQUEST);
    }
    workspace::limit(&state, &user.user.id, "read", 300).await?;
    if !state
        .library
        .owned(&user.user.id, id)
        .await
        .map_err(store_error)?
    {
        return Err(StatusCode::NOT_FOUND);
    }
    let rows = state
        .library
        .versions(&user.user.id, id, page.after.unwrap_or(0))
        .await
        .map_err(store_error)?;
    let more = rows.len() > 50;
    let items: Vec<_> = rows
        .iter()
        .take(50)
        .map(|r| view(r, false))
        .collect::<Result<_, _>>()?;
    let next = if more {
        items.last().map(|v| v["revision"].clone())
    } else {
        None
    };
    Ok(Json(json!({"items":items,"nextCursor":next})))
}

pub async fn version(
    DualUser(user): DualUser,
    State(state): State<AppState>,
    Path((id, revision)): Path<(Uuid, i64)>,
) -> Result<(HeaderMap, Json<Value>), StatusCode> {
    workspace::limit(&state, &user.user.id, "read", 300).await?;
    let record = state
        .library
        .version(&user.user.id, id, revision)
        .await
        .map_err(store_error)?;
    Ok((workspace::etag(revision), Json(view(&record, true)?)))
}

pub async fn submit(
    DualUser(user): DualUser,
    State(state): State<AppState>,
    Path((id, revision)): Path<(Uuid, i64)>,
) -> Result<StatusCode, StatusCode> {
    workspace::limit(&state, &user.user.id, "library-write", 60).await?;
    state
        .library
        .submit(&user.user.id, id, revision)
        .await
        .map_err(store_error)?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn catalog(
    State(state): State<AppState>,
    Query(page): Query<Page>,
) -> Result<Json<Value>, StatusCode> {
    check_page(&page)?;
    let rows = state
        .library
        .catalog(store_page(page))
        .await
        .map_err(store_error)?;
    Ok(Json(listing(rows)?))
}

pub async fn published(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<(HeaderMap, Json<Value>), StatusCode> {
    let record = state.library.published(id).await.map_err(store_error)?;
    let revision = record.revision;
    Ok((workspace::etag(revision), Json(view(&record, true)?)))
}

pub async fn published_version(
    State(state): State<AppState>,
    Path((id, revision)): Path<(Uuid, i64)>,
) -> Result<(HeaderMap, Json<Value>), StatusCode> {
    let record = state
        .library
        .published_version(id, revision)
        .await
        .map_err(store_error)?;
    Ok((workspace::etag(revision), Json(view(&record, true)?)))
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct ForkRequest {
    /// A specific publicly visible revision; defaults to the current published one.
    revision: Option<i64>,
}

/// Copies a template or profile revision that is visible in the public catalog
/// into the caller's own library as a new private draft (revision 1).
pub async fn fork(
    DualUser(user): DualUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    body: Bytes,
) -> Result<(StatusCode, HeaderMap, Json<Value>), StatusCode> {
    let input: ForkRequest = if body.is_empty() {
        ForkRequest::default()
    } else {
        // `null` and `{}` mean the same as no body.
        serde_json::from_slice::<Option<ForkRequest>>(&body)
            .map_err(|_| StatusCode::BAD_REQUEST)?
            .unwrap_or_default()
    };
    if input.revision.is_some_and(|n| n < 1) {
        return Err(StatusCode::BAD_REQUEST);
    }
    workspace::limit(&state, &user.user.id, "library-write", 60).await?;
    let fork = state
        .library
        .fork(&user.user.id, id, input.revision)
        .await
        .map_err(store_error)?;
    Ok((
        StatusCode::CREATED,
        workspace::etag(1),
        Json(json!({
            "id":fork.id,"revision":1,"status":"draft",
            "forkOf":{"documentId":id,"revision":fork.fork_of_revision}
        })),
    ))
}

pub async fn queue(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
    Query(page): Query<Page>,
) -> Result<Json<Value>, StatusCode> {
    check_page(&page)?;
    workspace::limit(&state, &user.user.id, "read", 300).await?;
    let rows = state
        .library
        .queue(&user.user.id, store_page(page))
        .await
        .map_err(store_error)?;
    let more = rows.len() > 50;
    let items: Vec<_> = rows
        .iter()
        .take(50)
        .map(|r| view(r, true))
        .collect::<Result<_, _>>()?;
    let next = if more {
        items.last().map(|v| v["id"].clone())
    } else {
        None
    };
    Ok(Json(json!({"items":items,"nextCursor":next})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    decision: String,
    reason: String,
}

pub async fn decide(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
    Path((id, revision)): Path<(Uuid, i64)>,
    Json(input): Json<Decision>,
) -> Result<StatusCode, StatusCode> {
    if !matches!(input.decision.as_str(), "approve" | "reject")
        || input.reason.trim().is_empty()
        || input.reason.len() > 500
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    workspace::limit(&state, &user.user.id, "library-review", 60).await?;
    state
        .library
        .decide(
            &user.user.id,
            id,
            revision,
            input.decision == "approve",
            &input.reason,
        )
        .await
        .map_err(store_error)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Withdrawal {
    reason: String,
}

pub async fn withdraw(
    DualUser(user): DualUser,
    State(state): State<AppState>,
    Path((id, revision)): Path<(Uuid, i64)>,
    Json(input): Json<Withdrawal>,
) -> Result<StatusCode, StatusCode> {
    if input.reason.trim().is_empty() || input.reason.len() > 500 {
        return Err(StatusCode::BAD_REQUEST);
    }
    workspace::limit(&state, &user.user.id, "library-write", 60).await?;
    state
        .library
        .withdraw(&user.user.id, id, revision, &input.reason, false)
        .await
        .map_err(store_error)?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn moderate_withdraw(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
    Path((id, revision)): Path<(Uuid, i64)>,
    Json(input): Json<Withdrawal>,
) -> Result<StatusCode, StatusCode> {
    if input.reason.trim().is_empty() || input.reason.len() > 500 {
        return Err(StatusCode::BAD_REQUEST);
    }
    workspace::limit(&state, &user.user.id, "library-review", 60).await?;
    state
        .library
        .withdraw(&user.user.id, id, revision, &input.reason, true)
        .await
        .map_err(store_error)?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn export_state(state: &AppState, user: &str) -> Result<Value, StatusCode> {
    export_with(state.library.as_ref(), user).await
}

pub(crate) async fn export_with(
    library: &dyn LibraryRepository,
    user: &str,
) -> Result<Value, StatusCode> {
    let rows = library.export(user).await.map_err(store_error)?;
    let items: Vec<_> = rows
        .iter()
        .map(|r| view(r, true))
        .collect::<Result<_, _>>()?;
    Ok(json!({"items":items}))
}
