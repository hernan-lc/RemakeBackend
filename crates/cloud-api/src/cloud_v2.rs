//! Product API for one operator-configured cloud instance.
use crate::{dual_auth::DualUser, library, portable, workspace, AppState};
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use serde::Deserialize;
use serde_json::{json, Value};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/v2/capabilities", get(capabilities))
        .route("/api/v2/catalog/plugins", get(plugins))
        .route("/api/v2/catalog/plugins/{id}", get(plugin))
        .route(
            "/api/v2/catalog/pagination-capabilities",
            get(crate::catalog_pages::capabilities),
        )
        .route(
            "/api/v2/catalog/plugin-summaries",
            get(crate::catalog_pages::summaries),
        )
        .route(
            "/api/v2/catalog/plugins/{id}/version-pages",
            get(crate::catalog_pages::versions),
        )
        .route("/api/v2/catalog/documents", get(library::catalog))
        .route("/api/v2/catalog/documents/{id}", get(library::published))
        .route(
            "/api/v2/catalog/documents/{id}/versions/{revision}",
            get(library::published_version),
        )
        .route("/api/v2/catalog/documents/{id}/fork", post(library::fork))
        .route(
            "/api/v2/library/documents",
            get(library::list).post(library::create),
        )
        .route(
            "/api/v2/library/documents/{id}",
            get(library::get)
                .put(library::update)
                .delete(library::delete),
        )
        .route(
            "/api/v2/library/documents/{id}/versions",
            get(library::versions),
        )
        .route(
            "/api/v2/library/documents/{id}/versions/{revision}",
            get(library::version),
        )
        .route(
            "/api/v2/library/documents/{id}/versions/{revision}/submit",
            post(library::submit),
        )
        .route(
            "/api/v2/library/documents/{id}/versions/{revision}/withdraw",
            post(library::withdraw),
        )
        .route("/api/v2/moderation/documents", get(library::queue))
        .route(
            "/api/v2/moderation/documents/{id}/versions/{revision}/decision",
            post(library::decide),
        )
        .route(
            "/api/v2/moderation/documents/{id}/versions/{revision}/withdraw",
            post(library::moderate_withdraw),
        )
        .route(
            "/api/v2/sync/collections/{collection}",
            get(workspace::list),
        )
        .route(
            "/api/v2/sync/collections/{collection}/{key}",
            get(workspace::get)
                .put(workspace::put)
                .delete(workspace::delete),
        )
        .route("/api/v2/sync/head", get(workspace::head))
        .route("/api/v2/sync/write-epoch", get(workspace::write_epoch))
        .route("/api/v2/sync/write-barrier", post(workspace::write_barrier))
        .route(
            "/api/v2/sync/require-write-epoch",
            post(workspace::require_write_epoch),
        )
        .route("/api/v2/sync/changes", get(workspace::changes))
        .route("/api/v2/sync/export", get(workspace::export))
        .route("/api/v2/me/export", get(export))
        .route("/api/v2/me/backup", get(crate::backup::backup))
        .route(
            "/api/v2/me/restore",
            post(crate::backup::restore)
                .layer(axum::extract::DefaultBodyLimit::max(64 * 1024 * 1024)),
        )
        .route(
            "/api/v2/me/backups",
            get(crate::backup::backup_list)
                .post(crate::backup::backup_create_named)
                .layer(axum::extract::DefaultBodyLimit::max(64 * 1024 * 1024)),
        )
        .route(
            "/api/v2/me/backups/{id}",
            get(crate::backup::backup_get).delete(crate::backup::backup_delete),
        )
        .route(
            "/api/v2/me/backups/{id}/restore",
            post(crate::backup::backup_restore_stored),
        )
        .layer(axum::extract::DefaultBodyLimit::max(
            portable::MAX_DOCUMENT_BYTES + 1024,
        ))
        .layer(axum::middleware::map_response(crate::sync::sync_response))
}
async fn capabilities(State(state): State<AppState>) -> Json<Value> {
    Json(json!({
        "apiVersion":2,"instanceMode":"single","userConfigurableRegistries":false,
        "catalog":{"plugins":"/api/v2/catalog/plugins","documents":"/api/v2/catalog/documents"},
        "library":{"documents":"/api/v2/library/documents","kinds":["template","profile"],"independentReview":true,
            // Additive: copy a published template/profile into the caller's private library.
            "fork":{"path":"/api/v2/catalog/documents/{id}/fork","method":"POST","provenance":"metadata","available":true}},
        "sync":{"basePath":"/api/v2/sync","schemaVersion":2,"collections":portable::COLLECTIONS,"optionalCollections":portable::OPTIONAL_COLLECTIONS,
            "maxRecords":workspace::MAX_RECORDS,"maxBytes":workspace::MAX_BYTES,"maxDocumentBytes":portable::MAX_DOCUMENT_BYTES,
            "conflictStatus":409,"expiredCursorStatus":410,"preconditionsRequired":true,
            "writeEpochBarrier":{"epochPath":"/api/v2/sync/write-epoch","barrierPath":"/api/v2/sync/write-barrier","header":"X-Workspace-Write-Epoch","staleStatus":412,
                "requireEpochPath":"/api/v2/sync/require-write-epoch","missingEpochStatus":428}},
        "registry":{"current":"/api/v1/registry/current","files":"/api/v1/registry/generations/{generation}/files/{path}","independentTrustPinsRequired":true},
        "authentication":{"providers":"/api/v1/auth/providers","nativeHandoff":"/api/v1/desktop/handoff","nativeRedeem":"/api/v1/native/handoff/redeem"},
        // v3 additions are additive: v2 clients ignore them and keep their semantics.
        "presentationCatalog":{"apiVersion":3,"itemsPath":"/api/v3/catalog/items","resolvePath":"/api/v3/catalog/items/resolve","kinds":["plugin","template","profile","overlay"],"available":true},
        "remoteControl":{"protocolVersion":crate::remote::PROTOCOL_VERSION,"supported":true,"available":true,"multiReplica":state.sqlite_pool.is_none(),"hostsPath":"/api/v3/remote/hosts","devicesPath":"/api/v3/remote/devices","challengesPath":"/api/v3/remote/challenges","invitationsRedeemPath":"/api/v3/remote/invitations/redeem","ticketPath":"/api/v3/remote/tickets","socketPath":"/api/v3/remote/socket","rtcSignaling":crate::remote::relay::signaling::capabilities()},
        "integrations":{"providersPath":"/api/v3/integrations/providers","providers":crate::integrations::published_providers().len()},
        "signer":{"connectPath":"/api/v3/signer/connect","snapshotPath":"/api/v3/signer/snapshot","discoveryPath":"/api/v3/signer/discovery/channels","livePath":"/api/v3/signer/live","apiKeysPath":"/api/v3/signer/api-keys","available":true,"identity":"cloud-account-or-api-key","tiktokSession":"guest","scopes":["signer.use"]},
        "media":{"assetsPath":"/api/v3/assets","formats":["image/png","image/jpeg","image/webp"],"maxBytes":crate::media::MAX_BYTES,"available":true,
            // Additive: keyset listing, labels, rename and guarded delete.
            "operations":["upload","list","read","rename","delete"],"pageLimit":50,"labelMaxChars":crate::assets::MAX_LABEL_CHARS,
            "maxAssets":crate::assets::MAX_ASSETS_PER_OWNER,"maxTotalBytes":crate::assets::MAX_BYTES_PER_OWNER},
        "overlays":{"apiVersion":3,"schemaVersion":crate::overlays::SCHEMA_VERSION,"kinds":crate::overlays::OVERLAY_KINDS,"path":"/api/v3/overlays","available":true,
            "operations":["create","list","read","revise","revisions","revision","delete"],"pageLimit":50,
            // Scripted (`<script setup>`) backups are accepted for the owner's
            // private library and for package pinning. The server compiles to
            // validate (allowlisted `vue`/`animejs` imports only) and discards
            // artifacts; reads and package preflight label them `hasScript` so
            // the applying client requires explicit review. They are never
            // published through the v2 review catalog and never executed here.
            "scripted":{"backups":true,"packages":true,"publishedCatalog":true,"reviewRequiredForPublish":true,"imports":["vue","animejs"]},
            "maxOverlays":crate::overlays::MAX_OVERLAYS_PER_OWNER,"maxRevisions":crate::overlays::MAX_REVISIONS_PER_OVERLAY,"maxTotalBytes":crate::overlays::MAX_BYTES_PER_OWNER},
        "packages":{"apiVersion":3,"packageVersion":crate::packages::PACKAGE_VERSION,"path":"/api/v3/packages","preflightSuffix":"/preflight","available":true,
            "operations":["create","list","read","preflight","delete"],"pageLimit":50},
        // Credential-free runtime variables, stored in the v2 sync write path.
        "variables":{"collection":"variables","path":"/api/v2/sync/collections/variables","schemaVersion":1,
            "types":portable::VARIABLE_TYPES,"secretsSync":false,"maxNameBytes":portable::MAX_VARIABLE_NAME_BYTES,
            "maxTextBytes":portable::MAX_VARIABLE_TEXT_BYTES,"maxListItems":portable::MAX_VARIABLE_LIST_ITEMS,
            "maxListItemChars":portable::MAX_VARIABLE_LIST_ITEM_CHARS,"available":true}
    }))
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogQuery {
    q: Option<String>,
    after: Option<String>,
    generation: Option<i64>,
    target: Option<String>,
}
fn validate_query(q: &CatalogQuery) -> Result<(), StatusCode> {
    if q.q.as_ref().is_some_and(|s| s.len() > 100)
        || q.after
            .as_ref()
            .is_some_and(|s| !tiktools_plugin_api::manifest::is_valid_plugin_id(s))
        || q.generation.is_some_and(|n| n < 1)
        || q.target.as_ref().is_some_and(|s| {
            s.is_empty()
                || s.len() > 128
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
        })
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(())
}
fn catalog_store_status(error: cloud_persistence::CatalogStoreError) -> StatusCode {
    match error {
        cloud_persistence::CatalogStoreError::Database { message } => {
            tracing::error!(error = %message, "catalog database operation failed");
            StatusCode::INTERNAL_SERVER_ERROR
        }
    }
}

async fn catalog_data(
    state: &AppState,
    query: CatalogQuery,
    id: Option<String>,
) -> Result<Value, StatusCode> {
    validate_query(&query)?;
    if id
        .as_ref()
        .is_some_and(|id| !tiktools_plugin_api::manifest::is_valid_plugin_id(id))
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let requested_generation = query.generation;
    let Some(page) = state
        .catalog
        .plugin_catalog_page(
            query.generation,
            id.as_deref(),
            query.after.as_deref(),
            query.q.as_deref(),
            query.target.as_deref(),
        )
        .await
        .map_err(catalog_store_status)?
    else {
        if id.is_some() || requested_generation.is_some() {
            return Err(StatusCode::NOT_FOUND);
        }
        return Ok(json!({"generation":null,"items":[],"nextCursor":null}));
    };
    if id.is_some() && page.ids.is_empty() {
        return Err(StatusCode::NOT_FOUND);
    }
    let generation = page.generation;
    let ids = page.ids;
    let mut items = Vec::new();
    for plugin_id in &ids {
        let mut versions: Vec<Value> = page
            .versions
            .iter()
            .filter(|row| row.plugin_id == *plugin_id)
            .map(|row| {
                json!({
                    "version":row.version,
                    "target":row.target,
                    "sha256":row.sha256,
                    "size":row.size,
                    "yanked":row.yanked,
                    "keyRevoked":row.key_status!="approved",
                    "publisherApproved":row.publisher_status=="approved",
                    "advisory":row.advisory_severity.as_ref().map(|severity|json!({
                        "severity":severity,
                        "message":row.advisory_message,
                        "url":row.advisory_url,
                    })),
                })
            })
            .collect();
        versions.sort_by(|a, b| {
            semver::Version::parse(b["version"].as_str().unwrap())
                .ok()
                .cmp(&semver::Version::parse(a["version"].as_str().unwrap()).ok())
        });
        let latest = versions
            .iter()
            .find(|v| {
                v["yanked"] == false
                    && v["keyRevoked"] == false
                    && v["publisherApproved"] == true
                    && semver::Version::parse(v["version"].as_str().unwrap())
                        .is_ok_and(|v| v.pre.is_empty())
            })
            .map(|v| v["version"].clone());
        items.push(json!({"id":plugin_id,"latestStableVersion":latest,"metadataPath":format!("/api/v1/registry/generations/{generation}/files/{}",tiktools_plugin_registry::shard_path(plugin_id)),"versions":versions}));
    }
    if id.is_some() {
        return Ok(
            json!({"generation":generation,"plugin":items.pop().ok_or(StatusCode::NOT_FOUND)?}),
        );
    }
    Ok(
        json!({"generation":generation,"items":items,"nextCursor":if page.more {ids.last()} else {None}}),
    )
}

async fn plugins(
    State(state): State<AppState>,
    Query(query): Query<CatalogQuery>,
) -> Result<Json<Value>, StatusCode> {
    Ok(Json(catalog_data(&state, query, None).await?))
}
async fn plugin(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(query): Query<CatalogQuery>,
) -> Result<Json<Value>, StatusCode> {
    Ok(Json(catalog_data(&state, query, Some(id)).await?))
}

async fn export(
    DualUser(user): DualUser,
    State(state): State<AppState>,
) -> Result<Json<Value>, StatusCode> {
    workspace::limit(&state, &user.user.id, "export", 10).await?;
    // Each section is transactionally consistent; sections may reflect different
    // instants. This is a privacy export, not a cross-domain restore transaction.
    let legacy = crate::account::export_inner(user.clone(), state.clone())
        .await?
        .0;
    let workspace = workspace::snapshot_state(&state, &user.user.id).await?;
    let library = library::export_state(&state, &user.user.id).await?;
    let value =
        json!({"schemaVersion":2,"account":legacy,"workspaceSync":workspace,"library":library});
    if serde_json::to_vec(&value)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .len()
        > 32 * 1024 * 1024
    {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    Ok(Json(value))
}
