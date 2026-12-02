//! Explicit operator recovery of transient job failures. Never changes trust decisions.
use cloud_persistence::{SqlxWorkerRepository, WorkerRepository};
use sqlx::PgPool;
use std::error::Error;
use uuid::Uuid;

type Result<T> = std::result::Result<T, Box<dyn Error>>;
#[derive(Clone, Copy)]
pub enum Kind {
    Verification,
    Publication,
}

pub async fn retry_with_repository(
    repository: &dyn WorkerRepository,
    kind: Kind,
    id: Uuid,
    operator: &str,
) -> Result<bool> {
    if operator.is_empty()
        || operator.len() > 80
        || !operator
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.@".contains(&b))
    {
        return Err("invalid operator label".into());
    }
    Ok(match kind {
        Kind::Verification => repository.retry_verification(id, operator).await?,
        Kind::Publication => repository.retry_publication(id, operator).await?,
    })
}

/// PostgreSQL compatibility wrapper used by existing tests and operator commands.
#[allow(dead_code)]
pub async fn retry(pool: &PgPool, kind: Kind, id: Uuid, operator: &str) -> Result<bool> {
    let repository = SqlxWorkerRepository::new(pool.clone());
    retry_with_repository(&repository, kind, id, operator).await
}
