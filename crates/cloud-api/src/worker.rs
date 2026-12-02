//! One-shot integrity worker. Run as an externally sandboxed, resource-limited process.
use cloud_persistence::{
    ReleasePresentationRecord, SqlxWorkerRepository, WorkerJobRecord, WorkerRepository,
};
use cloud_storage::{ObjectVersion, QuarantineStore, StorageError};
use cloud_verifier::{ExpectedRelease, VerifyError};
use sqlx::PgPool;
use std::error::Error;
use tiktools_plugin_package::{KeyId, PublicKey};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

/// Shared release/publisher/key/upload row shape used by both workers. The
/// database mapping lives in `cloud-persistence`; this alias keeps worker code
/// focused on artifact processing.
pub(crate) type Job = WorkerJobRecord;
pub(crate) use cloud_persistence::VerificationOutcome as Outcome;

fn presentation_record(
    presentation: &cloud_verifier::presentation::Presentation,
) -> ReleasePresentationRecord {
    ReleasePresentationRecord {
        name: presentation.name.clone(),
        summary: presentation.summary.clone(),
        categories: presentation.categories.clone(),
        authors: presentation.authors.clone(),
        engine: presentation.engine.clone(),
        homepage: presentation.homepage.clone(),
        dependencies: presentation.dependencies.clone(),
    }
}

pub(crate) async fn verify_artifact(
    job: &Job,
    store: &QuarantineStore,
    scanner: &crate::scanner::ClamAv,
) -> std::result::Result<cloud_verifier::VerifiedArtifact, Outcome> {
    let directory = match tempfile::Builder::new().prefix("cloud-download-").tempdir() {
        Ok(d) => d,
        Err(_) => return Err(Outcome::Retry),
    };
    let path = directory.path().join("source.plugin");
    let mut file = match tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .await
    {
        Ok(f) => f,
        Err(_) => return Err(Outcome::Retry),
    };
    match store
        .download_version(
            &job.object_key,
            &ObjectVersion {
                version_id: job.version_id.clone(),
                size: job.size,
            },
            &job.digest,
            &mut file,
        )
        .await
    {
        Ok(()) => {}
        Err(StorageError::Unavailable) => return Err(Outcome::Retry),
        Err(_) => return Err(Outcome::Invalid),
    }
    drop(file);
    let (namespace, plugin_id, version, target, digest, key_id, public_key) = (
        job.namespace.clone(),
        job.plugin_id.clone(),
        job.version.clone(),
        job.target.clone(),
        job.digest.clone(),
        job.key_id.clone(),
        job.public_key.clone(),
    );
    match tokio::task::spawn_blocking(move || {
        let key_id = KeyId::parse(&key_id).map_err(|_| VerifyError::Untrusted)?;
        let key = PublicKey {
            key_id,
            algorithm: "ed25519".into(),
            public_key,
        };
        let trusted = cloud_verifier::approved_publisher_key(key, &namespace);
        cloud_verifier::verify(
            &path,
            ExpectedRelease {
                namespace: &namespace,
                plugin_id: &plugin_id,
                version: &version,
                target: &target,
                sha256: &digest,
            },
            &trusted,
        )
    })
    .await
    {
        Ok(Ok(verified)) => match scanner
            .scan(&verified.path(), verified.size, &verified.sha256)
            .await
        {
            crate::scanner::Scan::Clean => Ok(verified),
            crate::scanner::Scan::Detected => Err(Outcome::Detected),
            crate::scanner::Scan::Unavailable => Err(Outcome::Retry),
        },
        Ok(Err(VerifyError::Io(_))) | Err(_) => Err(Outcome::Retry),
        Ok(Err(_)) => Err(Outcome::Invalid),
    }
}

pub async fn once_with_repository(
    repository: &dyn WorkerRepository,
    store: &QuarantineStore,
    scanner: &crate::scanner::ClamAv,
) -> Result<bool> {
    let Some(job) = repository.claim_verification().await? else {
        return Ok(false);
    };
    let allowed = repository
        .verification_allowed(job.publisher, job.key_row)
        .await?;
    let mut presentation: Option<cloud_verifier::presentation::Presentation> = None;
    let outcome = if allowed {
        match Box::pin(verify_artifact(&job, store, scanner)).await {
            Ok(verified) => {
                presentation = Some(verified.presentation.clone());
                Outcome::Passed
            }
            Err(outcome) => outcome,
        }
    } else {
        Outcome::Retry
    };
    let presentation_record = presentation.as_ref().map(presentation_record);
    repository
        .finish_verification(&job, outcome, presentation_record.as_ref())
        .await?;
    Ok(true)
}

/// PostgreSQL compatibility wrapper used by the existing integration tests and
/// operator deployments. New backend-neutral callers use `once_with_repository`.
#[allow(dead_code)]
pub async fn once(
    pool: &PgPool,
    store: &QuarantineStore,
    scanner: &crate::scanner::ClamAv,
) -> Result<bool> {
    let repository = SqlxWorkerRepository::new(pool.clone());
    once_with_repository(&repository, store, scanner).await
}
