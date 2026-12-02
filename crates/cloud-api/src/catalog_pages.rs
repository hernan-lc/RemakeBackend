//! Bounded catalog traversal. The existing catalog endpoints remain unchanged.
use crate::{workspace, AppState};
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use cloud_persistence::CatalogPageStoreError;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

const PAGE_ITEMS: usize = 50;
const PAGE_BYTES: usize = 512 * 1024;
const CURSOR_BYTES: usize = 2048;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SummaryQuery {
    q: Option<String>,
    target: Option<String>,
    generation: Option<i64>,
    cursor: Option<String>,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VersionQuery {
    target: Option<String>,
    generation: Option<i64>,
    cursor: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
enum Cursor {
    Summary {
        generation: i64,
        q: Option<String>,
        target: Option<String>,
        last: String,
    },
    Versions {
        generation: i64,
        id: String,
        target: Option<String>,
        version: String,
        last_target: String,
    },
}
fn encode(cursor: &Cursor) -> Result<String, StatusCode> {
    let bytes = serde_json::to_vec(cursor).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let value = URL_SAFE_NO_PAD.encode(bytes);
    if value.len() > CURSOR_BYTES {
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    }
    Ok(value)
}
fn decode(value: &str) -> Result<Cursor, StatusCode> {
    if value.len() > CURSOR_BYTES {
        return Err(StatusCode::BAD_REQUEST);
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    serde_json::from_slice(&bytes).map_err(|_| StatusCode::BAD_REQUEST)
}
fn valid_target(target: &str) -> bool {
    !target.is_empty()
        && target.len() <= 128
        && target
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
}
fn validate(generation: Option<i64>, target: Option<&str>) -> Result<(), StatusCode> {
    if generation.is_some_and(|n| n < 1) || target.is_some_and(|v| !valid_target(v)) {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(())
}

fn store_error(error: CatalogPageStoreError) -> StatusCode {
    match error {
        CatalogPageStoreError::NotFound => StatusCode::NOT_FOUND,
        CatalogPageStoreError::Database(error) => workspace::db(error),
    }
}

fn metadata_path(generation: i64, id: &str) -> Result<String, StatusCode> {
    if !tiktools_plugin_api::manifest::is_valid_plugin_id(id) {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    let path = tiktools_plugin_registry::shard_path(id);
    if path
        .split('/')
        .any(|part| part == ".." || part == "." || part.is_empty())
    {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    Ok(format!(
        "/api/v1/registry/generations/{generation}/files/{path}"
    ))
}
fn response_size(value: &Value) -> Result<usize, StatusCode> {
    serde_json::to_vec(value)
        .map(|v| v.len())
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}
pub async fn capabilities() -> Json<Value> {
    Json(
        json!({"schemaVersion":1,"summaryPath":"/api/v2/catalog/plugin-summaries","versionPagePath":"/api/v2/catalog/plugins/{id}/version-pages","maxItems":PAGE_ITEMS,"maxBytes":PAGE_BYTES,"versionOrder":"ascii-version-target"}),
    )
}

pub async fn summaries(
    State(state): State<AppState>,
    Query(query): Query<SummaryQuery>,
) -> Result<Json<Value>, StatusCode> {
    validate(query.generation, query.target.as_deref())?;
    if query.q.as_ref().is_some_and(|s| s.len() > 100) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let last = if let Some(raw) = &query.cursor {
        let Cursor::Summary {
            generation,
            q,
            target,
            last,
        } = decode(raw)?
        else {
            return Err(StatusCode::BAD_REQUEST);
        };
        if Some(generation) != query.generation
            || q != query.q
            || target != query.target
            || !tiktools_plugin_api::manifest::is_valid_plugin_id(&last)
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        Some(last)
    } else {
        None
    };
    let result = state
        .catalog_pages
        .summaries(
            query.generation,
            last,
            query.q.clone(),
            query.target.clone(),
            PAGE_ITEMS as i64 + 1,
        )
        .await
        .map_err(store_error)?;
    let Some(generation) = result.generation else {
        return Ok(Json(
            json!({"generation":null,"items":[],"nextCursor":null}),
        ));
    };
    let more = result.ids.len() > PAGE_ITEMS;
    let ids: Vec<_> = result.ids.into_iter().take(PAGE_ITEMS).collect();
    // Bound work even if a corrupt database violates the published inventory limit.
    if result.releases.len() > 10000 {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    let mut items = Vec::with_capacity(ids.len());
    for id in &ids {
        let mut latest: Option<semver::Version> = None;
        for row in result.releases.iter().filter(|row| row.plugin_id == *id) {
            if row.yanked || row.key_status != "approved" || row.publisher_status != "approved" {
                continue;
            }
            let version = semver::Version::parse(&row.version)
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
            if version.pre.is_empty() && latest.as_ref().is_none_or(|old| version > *old) {
                latest = Some(version);
            }
        }
        items.push(json!({"id":id,"metadataPath":metadata_path(generation,id)?,"latestStableVersion":latest.map(|v|v.to_string())}));
    }
    let next = if more {
        Some(encode(&Cursor::Summary {
            generation,
            q: query.q,
            target: query.target,
            last: ids.last().expect("nonempty page").clone(),
        })?)
    } else {
        None
    };
    let page = json!({"generation":generation.to_string(),"items":items,"nextCursor":next});
    if response_size(&page)? > PAGE_BYTES {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    Ok(Json(page))
}

pub async fn versions(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(query): Query<VersionQuery>,
) -> Result<Json<Value>, StatusCode> {
    validate(query.generation, query.target.as_deref())?;
    if !tiktools_plugin_api::manifest::is_valid_plugin_id(&id) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let (last_version, last_target) = if let Some(raw) = &query.cursor {
        let Cursor::Versions {
            generation,
            id: old_id,
            target,
            version,
            last_target,
        } = decode(raw)?
        else {
            return Err(StatusCode::BAD_REQUEST);
        };
        if Some(generation) != query.generation
            || old_id != id
            || target != query.target
            || version.len() > 128
            || semver::Version::parse(&version).is_err()
            || !valid_target(&last_target)
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        (Some(version), Some(last_target))
    } else {
        (None, None)
    };
    let result = state
        .catalog_pages
        .versions(
            query.generation,
            &id,
            query.target.clone(),
            last_version,
            last_target,
            PAGE_ITEMS as i64 + 1,
        )
        .await
        .map_err(store_error)?;
    let generation = result.generation;
    let path = metadata_path(generation, &id)?;
    let mut items = Vec::new();
    let mut last = None;
    let mut more = false;
    for row in &result.rows {
        if items.len() == PAGE_ITEMS {
            more = true;
            break;
        }
        if i64::from(row.message_bytes) + i64::from(row.url_bytes) > PAGE_BYTES as i64 {
            if items.is_empty() {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            more = true;
            break;
        }
        let version = row.version.clone();
        let target = row.target.clone();
        let item = json!({"version":version,"target":target,"sha256":row.sha256,"size":row.size.to_string(),"yanked":row.yanked,"keyRevoked":row.key_status != "approved","publisherApproved":row.publisher_status == "approved","advisory":row.severity.clone().map(|severity|json!({"severity":severity,"message":row.message,"url":row.url}))});
        let candidate_cursor = encode(&Cursor::Versions {
            generation,
            id: id.clone(),
            target: query.target.clone(),
            version: version.clone(),
            last_target: target.clone(),
        })?;
        items.push(item);
        let tentative = json!({"generation":generation.to_string(),"id":id,"metadataPath":path,"items":items,"nextCursor":candidate_cursor});
        if response_size(&tentative)? > PAGE_BYTES {
            items.pop();
            if items.is_empty() {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            more = true;
            break;
        }
        last = Some((version, target));
    }
    let next = if more {
        let (version, last_target) = last.ok_or(StatusCode::PAYLOAD_TOO_LARGE)?;
        Some(encode(&Cursor::Versions {
            generation,
            id: id.clone(),
            target: query.target,
            version,
            last_target,
        })?)
    } else {
        None
    };
    let page = json!({"generation":generation.to_string(),"id":id,"metadataPath":path,"items":items,"nextCursor":next});
    Ok(Json(page))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_roundtrips_with_its_filter_and_rejects_unbounded_or_unknown_fields() {
        let cursor = Cursor::Summary {
            generation: 9007199254740993,
            q: Some("a.b".into()),
            target: Some("any".into()),
            last: "hotkeys".into(),
        };
        let value = encode(&cursor).unwrap();
        let decoded = decode(&value).unwrap();
        match decoded {
            Cursor::Summary {
                generation,
                q,
                target,
                last,
            } => {
                assert_eq!(generation, 9007199254740993);
                assert_eq!(q.as_deref(), Some("a.b"));
                assert_eq!(target.as_deref(), Some("any"));
                assert_eq!(last, "hotkeys");
            }
            _ => panic!("unexpected cursor kind"),
        }
        assert!(decode(&"x".repeat(CURSOR_BYTES + 1)).is_err());
        let unknown = URL_SAFE_NO_PAD.encode(br#"{"kind":"summary","generation":1,"q":null,"target":null,"last":"hotkeys","extra":true}"#);
        assert!(decode(&unknown).is_err());
    }

    #[test]
    fn metadata_paths_use_canonical_dot_shard_and_preserve_safe_paths() {
        assert_eq!(
            metadata_path(5, "hotkeys").unwrap(),
            "/api/v1/registry/generations/5/files/index/ho/tk/hotkeys.json"
        );
        assert_eq!(
            metadata_path(5, "ab..foo").unwrap(),
            "/api/v1/registry/generations/5/files/index/ab..foo.json"
        );
        assert_eq!(
            metadata_path(5, "1bad"),
            Err(StatusCode::SERVICE_UNAVAILABLE)
        );
    }
}
