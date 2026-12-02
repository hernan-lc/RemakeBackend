//! Local SQLite store assembly and migration runner.
//!
//! The local store starts with one serialized connection. SQLite permits one
//! writer at a time; serializing the initial backend keeps transaction-order
//! semantics explicit while repository implementations use `BEGIN IMMEDIATE`
//! for write-critical sections. The pool size can be relaxed later after
//! contention tests prove the desired read concurrency.
use sqlx::sqlite::{SqliteConnectOptions, SqlitePool, SqlitePoolOptions};
use std::str::FromStr;

use crate::{
    migrate_account_support, migrate_assets, migrate_auth_users, migrate_backups,
    migrate_legacy_sync, migrate_library_documents, migrate_library_support,
    migrate_package_support, migrate_plans, migrate_publishers, migrate_temporary_log_approvals,
    migrate_workspace, SqliteAccountRepository, SqliteAssetRepository, SqliteBackupRepository,
    SqliteCatalogPageRepository, SqliteCatalogRepository, SqliteCatalogV3Repository,
    SqliteLegacySyncRepository, SqliteLibraryRepository, SqliteOverlayRepository,
    SqlitePackageRepository, SqlitePlanRepository, SqlitePublisherKeyRepository,
    SqlitePublisherRepository, SqliteRegistryRepository, SqliteStepUpRepository,
    SqliteTemporaryLogApprovalRepository, SqliteWorkspaceRepository,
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
}

async fn applied(pool: &SqlitePool, name: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM cloud_sqlite_migrations WHERE name=?)")
        .bind(name)
        .fetch_one(pool)
        .await
}

async fn mark_applied(pool: &SqlitePool, name: &str) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO cloud_sqlite_migrations(name) VALUES(?)")
        .bind(name)
        .execute(pool)
        .await?;
    Ok(())
}

/// Applies the local SQLite schema in dependency order. Each bounded-context
/// migration is idempotent; the ledger makes partially initialized databases
/// observable and gives future migrations a stable ordering point.
pub async fn migrate_local(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query(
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
    Ok(())
}

/// Opens and migrates a local SQLite store. `sqlite::memory:` is accepted for
/// tests; file-backed deployments should use `sqlite:/path/to/cloud.db`.
pub async fn connect_local(database_url: &str) -> Result<SqliteLocalStore, sqlx::Error> {
    let options = SqliteConnectOptions::from_str(database_url)?
        .create_if_missing(true)
        .foreign_keys(true)
        .busy_timeout(std::time::Duration::from_secs(5));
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
}
