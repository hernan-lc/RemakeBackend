//! Local SQLite store assembly and migration runner.
//!
//! The local store starts with one serialized connection. SQLite permits one
//! writer at a time; serializing the initial backend keeps transaction-order
//! semantics explicit while repository implementations use `BEGIN IMMEDIATE`
//! for write-critical sections. The pool size can be relaxed later after
//! contention tests prove the desired read concurrency.
use crate::sqlite_driver::{SqliteConnectOptions, SqlitePool, SqlitePoolOptions};
use std::str::FromStr;

use crate::{
    migrate_account_support, migrate_assets, migrate_auth_users, migrate_backups,
    migrate_integrations, migrate_legacy_sync, migrate_library_documents, migrate_library_support,
    migrate_notifications, migrate_package_support, migrate_plans, migrate_publication_pipeline,
    migrate_publishers, migrate_remote_control, migrate_signer_keys, migrate_snapshot_pipeline,
    migrate_temporary_log_approvals, migrate_workspace, SqliteAccountRepository,
    SqliteAdminRepository, SqliteAssetRepository, SqliteBackupRepository,
    SqliteCatalogPageRepository, SqliteCatalogRepository, SqliteCatalogV3Repository,
    SqliteIntegrationRepository, SqliteLegacySyncRepository, SqliteLibraryRepository,
    SqliteModerationRepository, SqliteNotificationRepository, SqliteOverlayRepository,
    SqlitePackageRepository, SqlitePlanRepository, SqlitePublisherKeyRepository,
    SqlitePublisherRepository, SqliteRegistryRepository, SqliteReleaseRepository,
    SqliteSignerKeyRepository, SqliteStepUpRepository, SqliteTemporaryLogApprovalRepository,
    SqliteUploadRepository, SqliteWorkerRepository, SqliteWorkspaceRepository,
};

#[derive(Clone)]
pub struct SqliteLocalStore {
    pool: SqlitePool,
    workspace: SqliteWorkspaceRepository,
    legacy_sync: SqliteLegacySyncRepository,
    account: SqliteAccountRepository,
    assets: SqliteAssetRepository,
    overlays: SqliteOverlayRepository,
    packages: SqlitePackageRepository,
    backups: SqliteBackupRepository,
    library: SqliteLibraryRepository,
    plans: SqlitePlanRepository,
    catalog_v3: SqliteCatalogV3Repository,
    registry: SqliteRegistryRepository,
    catalog: SqliteCatalogRepository,
    catalog_pages: SqliteCatalogPageRepository,
    temporary_log_approvals: SqliteTemporaryLogApprovalRepository,
    publishers: SqlitePublisherRepository,
    publisher_keys: SqlitePublisherKeyRepository,
    step_up: SqliteStepUpRepository,
    integrations: SqliteIntegrationRepository,
    admin: SqliteAdminRepository,
    uploads: SqliteUploadRepository,
    releases: SqliteReleaseRepository,
    moderation: SqliteModerationRepository,
    workers: SqliteWorkerRepository,
    signer_keys: SqliteSignerKeyRepository,
    notifications: SqliteNotificationRepository,
}

impl SqliteLocalStore {
    pub fn new(pool: SqlitePool) -> Self {
        Self {
            workspace: SqliteWorkspaceRepository::new(pool.clone()),
            legacy_sync: SqliteLegacySyncRepository::new(pool.clone()),
            account: SqliteAccountRepository::new(pool.clone()),
            assets: SqliteAssetRepository::new(pool.clone()),
            overlays: SqliteOverlayRepository::new(pool.clone()),
            packages: SqlitePackageRepository::new(pool.clone()),
            backups: SqliteBackupRepository::new(pool.clone()),
            library: SqliteLibraryRepository::new(pool.clone()),
            plans: SqlitePlanRepository::new(pool.clone()),
            catalog_v3: SqliteCatalogV3Repository::new(pool.clone()),
            registry: SqliteRegistryRepository::new(pool.clone()),
            catalog: SqliteCatalogRepository::new(pool.clone()),
            catalog_pages: SqliteCatalogPageRepository::new(pool.clone()),
            temporary_log_approvals: SqliteTemporaryLogApprovalRepository::new(pool.clone()),
            publishers: SqlitePublisherRepository::new(pool.clone()),
            publisher_keys: SqlitePublisherKeyRepository::new(pool.clone()),
            step_up: SqliteStepUpRepository::new(pool.clone()),
            integrations: SqliteIntegrationRepository::new(pool.clone()),
            admin: SqliteAdminRepository::new(pool.clone()),
            uploads: SqliteUploadRepository::new(pool.clone()),
            releases: SqliteReleaseRepository::new(pool.clone()),
            moderation: SqliteModerationRepository::new(pool.clone()),
            workers: SqliteWorkerRepository::new(pool.clone()),
            signer_keys: SqliteSignerKeyRepository::new(pool.clone()),
            notifications: SqliteNotificationRepository::new(pool.clone()),
            pool,
        }
    }

    pub fn pool(&self) -> &SqlitePool {
        &self.pool
    }

    pub fn workspace(&self) -> SqliteWorkspaceRepository {
        self.workspace.clone()
    }

    pub fn legacy_sync(&self) -> SqliteLegacySyncRepository {
        self.legacy_sync.clone()
    }

    pub fn account(&self) -> SqliteAccountRepository {
        self.account.clone()
    }

    pub fn assets(&self) -> SqliteAssetRepository {
        self.assets.clone()
    }

    pub fn overlays(&self) -> SqliteOverlayRepository {
        self.overlays.clone()
    }

    pub fn packages(&self) -> SqlitePackageRepository {
        self.packages.clone()
    }

    pub fn backups(&self) -> SqliteBackupRepository {
        self.backups.clone()
    }

    pub fn library(&self) -> SqliteLibraryRepository {
        self.library.clone()
    }

    pub fn plans(&self) -> SqlitePlanRepository {
        self.plans.clone()
    }

    pub fn catalog_v3(&self) -> SqliteCatalogV3Repository {
        self.catalog_v3.clone()
    }

    pub fn registry(&self) -> SqliteRegistryRepository {
        self.registry.clone()
    }

    pub fn catalog(&self) -> SqliteCatalogRepository {
        self.catalog.clone()
    }

    pub fn catalog_pages(&self) -> SqliteCatalogPageRepository {
        self.catalog_pages.clone()
    }

    pub fn temporary_log_approvals(&self) -> SqliteTemporaryLogApprovalRepository {
        self.temporary_log_approvals.clone()
    }

    pub fn publishers(&self) -> SqlitePublisherRepository {
        self.publishers.clone()
    }

    pub fn publisher_keys(&self) -> SqlitePublisherKeyRepository {
        self.publisher_keys.clone()
    }

    pub fn step_up(&self) -> SqliteStepUpRepository {
        self.step_up.clone()
    }

    pub fn integrations(&self) -> SqliteIntegrationRepository {
        self.integrations.clone()
    }

    pub fn admin(&self) -> SqliteAdminRepository {
        self.admin.clone()
    }

    pub fn uploads(&self) -> SqliteUploadRepository {
        self.uploads.clone()
    }

    pub fn releases(&self) -> SqliteReleaseRepository {
        self.releases.clone()
    }

    pub fn moderation(&self) -> SqliteModerationRepository {
        self.moderation.clone()
    }

    pub fn workers(&self) -> SqliteWorkerRepository {
        self.workers.clone()
    }

    pub fn signer_keys(&self) -> SqliteSignerKeyRepository {
        self.signer_keys.clone()
    }

    pub fn notifications(&self) -> SqliteNotificationRepository {
        self.notifications.clone()
    }
}

async fn applied(pool: &SqlitePool, name: &str) -> Result<bool, sqlx::Error> {
    crate::sqlite_driver::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM cloud_sqlite_migrations WHERE name=?)",
    )
    .bind(name)
    .fetch_one(pool)
    .await
}

async fn mark_applied(pool: &SqlitePool, name: &str) -> Result<(), sqlx::Error> {
    crate::sqlite_driver::query("INSERT INTO cloud_sqlite_migrations(name) VALUES(?)")
        .bind(name)
        .execute(pool)
        .await?;
    Ok(())
}

/// Applies the local SQLite schema in dependency order. Each bounded-context
/// migration is idempotent; the ledger makes partially initialized databases
/// observable and gives future migrations a stable ordering point.
pub async fn migrate_local(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    crate::sqlite_driver::query(
        "CREATE TABLE IF NOT EXISTS cloud_sqlite_migrations(
            name TEXT PRIMARY KEY,
            applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )",
    )
    .execute(pool)
    .await?;
    if !applied(pool, "0001_legacy_sync").await? {
        migrate_legacy_sync(pool).await?;
        mark_applied(pool, "0001_legacy_sync").await?;
    }
    if !applied(pool, "0002_workspace").await? {
        migrate_workspace(pool).await?;
        mark_applied(pool, "0002_workspace").await?;
    }
    if !applied(pool, "0003_assets").await? {
        migrate_assets(pool).await?;
        mark_applied(pool, "0003_assets").await?;
    }
    if !applied(pool, "0004_library_documents").await? {
        migrate_library_documents(pool).await?;
        migrate_library_support(pool).await?;
        mark_applied(pool, "0004_library_documents").await?;
    }
    if !applied(pool, "0005_backups").await? {
        migrate_backups(pool).await?;
        mark_applied(pool, "0005_backups").await?;
    }
    if !applied(pool, "0006_package_support").await? {
        migrate_package_support(pool).await?;
        mark_applied(pool, "0006_package_support").await?;
    }
    if !applied(pool, "0007_plans").await? {
        migrate_plans(pool).await?;
        mark_applied(pool, "0007_plans").await?;
    }
    if !applied(pool, "0008_publishers").await? {
        migrate_publishers(pool).await?;
        mark_applied(pool, "0008_publishers").await?;
    }
    if !applied(pool, "0009_temporary_log_approvals").await? {
        migrate_temporary_log_approvals(pool).await?;
        mark_applied(pool, "0009_temporary_log_approvals").await?;
    }
    if !applied(pool, "0010_step_up_and_key_challenges").await? {
        // The step-up and signing-key challenge tables are created by the
        // idempotent publisher support migration. Re-running it under a new
        // ledger entry upgrades databases initialized before this slice.
        migrate_publishers(pool).await?;
        mark_applied(pool, "0010_step_up_and_key_challenges").await?;
    }
    if !applied(pool, "0011_account_support").await? {
        migrate_account_support(pool).await?;
        mark_applied(pool, "0011_account_support").await?;
    }
    if !applied(pool, "0012_auth_users").await? {
        migrate_auth_users(pool).await?;
        mark_applied(pool, "0012_auth_users").await?;
    }
    if !applied(pool, "0013_auth_user_role_projection").await? {
        // Better Auth owns an optional role column. Early local-only databases
        // could have the minimal projection before the runtime backend existed;
        // the additive migration converges them without rewriting user rows.
        migrate_auth_users(pool).await?;
        mark_applied(pool, "0013_auth_user_role_projection").await?;
    }
    if !applied(pool, "0014_integrations").await? {
        migrate_integrations(pool).await?;
        mark_applied(pool, "0014_integrations").await?;
    }
    if !applied(pool, "0015_publication_pipeline").await? {
        migrate_publication_pipeline(pool).await?;
        mark_applied(pool, "0015_publication_pipeline").await?;
    }
    if !applied(pool, "0016_snapshot_pipeline").await? {
        migrate_snapshot_pipeline(pool).await?;
        mark_applied(pool, "0016_snapshot_pipeline").await?;
    }
    if !applied(pool, "0017_registry_release_identity").await? {
        // Converge databases that applied the first snapshot migration before
        // operator publication added the canonical release-identity index.
        migrate_snapshot_pipeline(pool).await?;
        mark_applied(pool, "0017_registry_release_identity").await?;
    }
    if !applied(pool, "0018_remote_control").await? {
        migrate_remote_control(pool).await?;
        mark_applied(pool, "0018_remote_control").await?;
    }
    if !applied(pool, "0019_remote_rtc_created_at").await? {
        let rows = crate::sqlite_driver::query("PRAGMA table_info(cloud_remote_rtc_negotiations)")
            .fetch_all(pool)
            .await?;
        let columns: Vec<String> = rows
            .iter()
            .map(|row| row.get::<String, _>("name"))
            .collect();
        if !columns.iter().any(|column| column == "created_at") {
            crate::sqlite_driver::query("ALTER TABLE cloud_remote_rtc_negotiations ADD COLUMN created_at TEXT NOT NULL DEFAULT ''")
                .execute(pool)
                .await?;
        }
        mark_applied(pool, "0019_remote_rtc_created_at").await?;
    }
    if !applied(pool, "0020_library_digest_repairs").await? {
        crate::library_digest::migrate_sqlite_library_digest_repairs(pool).await?;
        mark_applied(pool, "0020_library_digest_repairs").await?;
    }
    if !applied(pool, "0021_user_api_keys").await? {
        migrate_signer_keys(pool).await?;
        mark_applied(pool, "0021_user_api_keys").await?;
    }
    if !applied(pool, "0022_notifications").await? {
        migrate_notifications(pool).await?;
        mark_applied(pool, "0022_notifications").await?;
    }
    Ok(())
}

/// Opens and migrates the SQLx-shaped SQLite/libSQL store. `sqlite::memory:`
/// is accepted for tests; file-backed embedded deployments should use
/// `sqlite:/path/to/cloud.db`, and direct Turso access uses `libsql://`.
pub async fn connect_local(database_url: &str) -> Result<SqliteLocalStore, sqlx::Error> {
    connect_local_with_auth(database_url, None).await
}

/// Same as [`connect_local`], with an explicit bearer token for a remote
/// libSQL/Turso endpoint. Keeping the token in the validated configuration
/// avoids hidden dependence on process-wide mutable environment state.
pub async fn connect_local_with_auth(
    database_url: &str,
    auth_token: Option<&str>,
) -> Result<SqliteLocalStore, sqlx::Error> {
    let mut options = SqliteConnectOptions::from_str(database_url)?
        .create_if_missing(true)
        .foreign_keys(true)
        .busy_timeout(std::time::Duration::from_secs(5));
    if let Some(token) = auth_token {
        options = options.auth_token(token);
    }
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await?;
    migrate_local(&pool).await?;
    Ok(SqliteLocalStore::new(pool))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::legacy_sync::LegacySyncRepository;
    use crate::workspace::WorkspaceRepository;

    #[tokio::test]
    async fn sqlite_local_runner_is_idempotent_and_exposes_repositories() {
        let store = connect_local("sqlite::memory:").await.unwrap();
        migrate_local(store.pool()).await.unwrap();
        assert_eq!(store.legacy_sync().head("missing").await.unwrap(), 0);
        assert_eq!(store.workspace().head("missing").await.unwrap(), 0);
    }

    #[tokio::test]
    async fn sqlite_local_connects_file_urls() {
        let path = std::env::temp_dir().join(format!(
            "cloud-persistence-file-url-{}.db",
            uuid::Uuid::new_v4()
        ));
        let url = format!("sqlite:{}", path.display());
        let store = connect_local(&url).await.unwrap();
        assert_eq!(store.workspace().head("file-user").await.unwrap(), 0);
        drop(store);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    #[ignore = "requires a loopback sqld URL in CLOUD_TEST_SQLD_URL"]
    async fn remote_sqld_runs_migrations_transactions_and_constraint_classification() {
        let Ok(url) = std::env::var("CLOUD_TEST_SQLD_URL") else {
            eprintln!("CLOUD_TEST_SQLD_URL is not set; skipping external sqld smoke test");
            return;
        };
        let store = connect_local_with_auth(&url, None).await.unwrap();
        let migrations: i64 =
            crate::sqlite_driver::query_scalar("SELECT count(*) FROM cloud_sqlite_migrations")
                .fetch_one(store.pool())
                .await
                .unwrap();
        assert!(migrations >= 20);

        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let parent = format!("cloud_sqld_parent_{suffix}");
        let child = format!("cloud_sqld_child_{suffix}");
        crate::sqlite_driver::query(crate::sqlite_driver::AssertSqlSafe(format!(
            "CREATE TABLE {parent}(id TEXT PRIMARY KEY)"
        )))
        .execute(store.pool())
        .await
        .unwrap();
        crate::sqlite_driver::query(crate::sqlite_driver::AssertSqlSafe(format!(
            "CREATE TABLE {child}(id TEXT PRIMARY KEY, parent_id TEXT NOT NULL REFERENCES {parent}(id))"
        )))
        .execute(store.pool())
        .await
        .unwrap();
        let mut tx = store.pool().begin_with("BEGIN IMMEDIATE").await.unwrap();
        let error = crate::sqlite_driver::query(crate::sqlite_driver::AssertSqlSafe(format!(
            "INSERT INTO {child}(id,parent_id) VALUES('child','missing')"
        )))
        .execute(&mut *tx)
        .await
        .expect_err("sqld must enforce foreign keys inside remote transactions");
        assert!(
            error
                .as_database_error()
                .is_some_and(|error| error.is_foreign_key_violation()),
            "{error:?}"
        );
        tx.rollback().await.unwrap();
        crate::sqlite_driver::query(crate::sqlite_driver::AssertSqlSafe(format!(
            "DROP TABLE {child}"
        )))
        .execute(store.pool())
        .await
        .unwrap();
        crate::sqlite_driver::query(crate::sqlite_driver::AssertSqlSafe(format!(
            "DROP TABLE {parent}"
        )))
        .execute(store.pool())
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn sqlite_publication_pipeline_repositories_enforce_the_release_state_machine() {
        use crate::{
            ModerationRepository, PublicationOutcome, ReleaseRepository, ReleaseSubmissionInput,
            ReleaseSubmissionOutcome, UploadRepository, VerificationOutcome, WorkerRepository,
        };

        let store = connect_local("sqlite::memory:").await.unwrap();
        let pool = store.pool();
        let publisher = uuid::Uuid::new_v4();
        let key = uuid::Uuid::new_v4();
        let owner = "owner-user";
        let moderator = "moderator-user";
        let now = "2026-01-01T00:00:00.000000Z";
        crate::sqlite_driver::query("INSERT INTO cloud_publishers(id,namespace,status,created_at) VALUES(?,?, 'approved', ?)")
            .bind(publisher.to_string())
            .bind("example")
            .bind(now)
            .execute(pool)
            .await
            .unwrap();
        crate::sqlite_driver::query("INSERT INTO cloud_publisher_memberships(publisher_id,user_id,role) VALUES(?,?,'owner')")
            .bind(publisher.to_string())
            .bind(owner)
            .execute(pool)
            .await
            .unwrap();
        crate::sqlite_driver::query("INSERT INTO cloud_publisher_keys(id,publisher_id,key_id,public_key,fingerprint,status,requested_by,created_at) VALUES(?,?,?,?,?,'approved',?,?)")
            .bind(key.to_string())
            .bind(publisher.to_string())
            .bind("ed25519:test")
            .bind("public-key")
            .bind("fingerprint")
            .bind("key-requester")
            .bind(now)
            .execute(pool)
            .await
            .unwrap();
        crate::sqlite_driver::query(
            "INSERT INTO cloud_account_roles(user_id,role) VALUES(?,'moderator')",
        )
        .bind(moderator)
        .execute(pool)
        .await
        .unwrap();

        let uploads = store.uploads();
        let reservation = uploads
            .reserve_upload(owner, publisher, "upload-1", 12, &"a".repeat(64))
            .await
            .unwrap();
        assert_eq!(
            uploads
                .reserve_upload(owner, publisher, "upload-1", 12, &"a".repeat(64))
                .await
                .unwrap()
                .id,
            reservation.id
        );
        assert!(matches!(
            uploads
                .prepare_completion(owner, reservation.id)
                .await
                .unwrap(),
            crate::UploadCompletionPreparation::Capture(_)
        ));
        uploads
            .finish_completion(owner, publisher, reservation.id, "version-1")
            .await
            .unwrap();

        let input = ReleaseSubmissionInput {
            upload_id: reservation.id,
            publisher_key_id: key,
            plugin_id: "example-plugin".into(),
            version: "1.0.0".into(),
            target: "any".into(),
        };
        let release = match store
            .releases()
            .submit_release(owner, input.clone(), |_, _| true)
            .await
            .unwrap()
        {
            ReleaseSubmissionOutcome::Created(record) => record,
            ReleaseSubmissionOutcome::Existing(_) => panic!("first submission must create"),
        };
        assert!(matches!(
            store
                .releases()
                .submit_release(owner, input, |_, _| true)
                .await
                .unwrap(),
            ReleaseSubmissionOutcome::Existing(_)
        ));

        let workers = store.workers();
        let job = workers.claim_verification().await.unwrap().unwrap();
        assert_eq!(job.release, release.id);
        workers
            .finish_verification(&job, VerificationOutcome::Passed, None)
            .await
            .unwrap();

        let moderation = store.moderation();
        let queue = moderation.queue(moderator, None).await.unwrap();
        assert!(queue.items.iter().any(|item| item.id == release.id));
        moderation
            .decide(moderator, release.id, "approve", "clean", true)
            .await
            .unwrap();
        let publication = moderation
            .request_publication(moderator, release.id)
            .await
            .unwrap();
        assert!(workers
            .publication_eligible(publication.job_id, moderator)
            .await
            .unwrap());
        let claim = workers.claim_publication().await.unwrap().unwrap();
        assert_eq!(claim.id, publication.job_id);
        workers
            .finish_publication(
                &claim,
                PublicationOutcome::Stored {
                    key: "prepared/key".into(),
                    version_id: "prepared-version".into(),
                },
            )
            .await
            .unwrap();

        let page = store
            .releases()
            .publisher_release_page(owner, publisher, None, 10)
            .await
            .unwrap();
        let item = page
            .items
            .iter()
            .find(|item| item.id == release.id)
            .unwrap();
        assert_eq!(item.status, "review_approved");
        assert_eq!(
            item.verification.as_ref().unwrap().status,
            "antivirus_passed"
        );
        assert_eq!(item.moderation.as_ref().unwrap().decision, "approve");
    }
}
