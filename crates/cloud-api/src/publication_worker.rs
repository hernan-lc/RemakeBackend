//! Prepare a private, version-pinned artifact. This does not sign or deploy a registry.
use crate::{
    scanner::ClamAv,
    worker::{self, Outcome},
};
use cloud_persistence::{
    PublicationClaimRecord, PublicationOutcome, SqlxWorkerRepository, WorkerRepository,
};
use cloud_storage::{ObjectVersion, QuarantineStore};
use sqlx::PgPool;
use std::error::Error;

type Result<T> = std::result::Result<T, Box<dyn Error>>;
type Claim = PublicationClaimRecord;

enum Prepared {
    Stored(String, ObjectVersion),
    Unauthorized,
    Invalid,
    Alert,
    Retry,
}

async fn prepare(claim: &Claim, store: &QuarantineStore, scanner: &ClamAv) -> Prepared {
    let verified = match Box::pin(worker::verify_artifact(&claim.job, store, scanner)).await {
        Ok(verified) => verified,
        Err(Outcome::Invalid) => return Prepared::Invalid,
        Err(Outcome::Detected) => return Prepared::Alert,
        Err(_) => return Prepared::Retry,
    };
    match store
        .stage_verified(
            claim.job.publisher,
            claim.job.lease,
            &verified.path(),
            claim.job.size,
            &claim.job.digest,
        )
        .await
    {
        Ok((key, version)) => Prepared::Stored(key, version),
        Err(_) => Prepared::Retry,
    }
}

fn publication_outcome(outcome: Prepared) -> PublicationOutcome {
    match outcome {
        Prepared::Stored(key, version) => PublicationOutcome::Stored {
            key,
            version_id: version.version_id,
        },
        Prepared::Unauthorized => PublicationOutcome::Unauthorized,
        Prepared::Invalid => PublicationOutcome::Invalid,
        Prepared::Alert => PublicationOutcome::Alert,
        Prepared::Retry => PublicationOutcome::Retry,
    }
}

pub async fn once_with_repository(
    repository: &dyn WorkerRepository,
    store: &QuarantineStore,
    scanner: &ClamAv,
) -> Result<bool> {
    let Some(claim) = repository.claim_publication().await? else {
        return Ok(false);
    };
    let outcome = if repository
        .publication_eligible(claim.id, &claim.requester)
        .await?
    {
        Box::pin(prepare(&claim, store, scanner)).await
    } else {
        Prepared::Unauthorized
    };
    repository
        .finish_publication(&claim, publication_outcome(outcome))
        .await?;
    Ok(true)
}

/// PostgreSQL compatibility wrapper used by existing tests and deployments.
#[allow(dead_code)]
pub async fn once(pool: &PgPool, store: &QuarantineStore, scanner: &ClamAv) -> Result<bool> {
    let repository = SqlxWorkerRepository::new(pool.clone());
    once_with_repository(&repository, store, scanner).await
}
