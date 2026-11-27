//! Shared helpers for the database tests.
//!
//! `migrated_url()` is the connection URL of this test's private database, cloned
//! from a template that already holds every migration the fixtures apply.
//! Fixtures still run their own migrations afterwards; on a migrated clone those
//! are no-ops. `empty_url()` is for tests that must migrate a blank database
//! themselves.
use crate::{
    readiness,
    test_db::{self, Prepare, Template},
};
use better_auth::{
    context::AuthContext,
    database::{SqlxDbAdapter, SqlxSecondaryStorage},
};
use better_auth_core::{
    migration::SqlDialect,
    options::{AuthOptions, BaseUrl},
};
use sha2::{Digest, Sha256};
use sqlx::postgres::PgPoolOptions;
use std::{future::Future, pin::Pin, sync::Arc};

pub fn migrated_url() -> String {
    test_db::url(Some(template()))
}

pub fn empty_url() -> String {
    test_db::url(None)
}

fn template() -> Template {
    let mut hash = Sha256::new();
    for migration in readiness::MIGRATOR.iter() {
        hash.update(migration.version.to_be_bytes());
        hash.update(&*migration.checksum);
    }
    // The auth library's schema comes from the pinned dependency, and what the
    // template contains comes from this file: a change to either rebuilds it.
    hash.update(include_str!("../../../Cargo.lock"));
    hash.update(include_str!("test_support.rs"));
    let key: String = hash
        .finalize()
        .iter()
        .take(8)
        .map(|byte| format!("{byte:02x}"))
        .collect();
    Template {
        key,
        prepare: prepare as Prepare,
    }
}

fn prepare(url: String) -> Pin<Box<dyn Future<Output = ()> + Send>> {
    Box::pin(async move {
        let adapter = Arc::new(SqlxDbAdapter::postgres(&url).await.unwrap());
        let secondary = Arc::new(SqlxSecondaryStorage::postgres(&url).await.unwrap());
        let context = AuthContext::new(
            AuthOptions {
                password_hash: crate::test_support::password_hash(),
                secret: "test-only-secret-32-bytes-long!!".into(),
                base_url: Some(BaseUrl::Static("https://cloud.example.test".into())),
                trusted_origins: vec!["https://cloud.example.test".into()],
                ..Default::default()
            },
            adapter.clone(),
            Some(secondary.clone()),
            vec![Arc::new(better_auth::UsernamePlugin)],
        )
        .unwrap();
        adapter
            .apply_migrations(&context.migration_plan(), SqlDialect::Postgres)
            .await
            .unwrap();
        secondary.migrate().await.unwrap();
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&url)
            .await
            .unwrap();
        readiness::MIGRATOR.run(&pool).await.unwrap();
        pool.close().await;
    })
}

static INTEGRATION_ENV: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// `INTEGRATION_SECRET_KEY` is read from the process environment, which every
/// test thread shares. A test that sets it, or that asserts it is absent, holds
/// this guard for its whole body. The variable is cleared on entry, so a test
/// that panicked while holding it cannot leak it into the next one.
pub async fn integration_env() -> tokio::sync::MutexGuard<'static, ()> {
    let guard = INTEGRATION_ENV.lock().await;
    std::env::remove_var("INTEGRATION_SECRET_KEY");
    guard
}

/// Password-hashing cost for the auth contexts the tests build.
///
/// By default these are the production scrypt parameters. `CLOUD_TEST_FAST_HASH=1`
/// selects the negligible ones from better-auth's `test-utils` feature, which
/// roughly cuts the suite by a third. Hashes made either way verify under both,
/// and nothing outside the test build can reach this.
pub fn password_hash() -> better_auth_core::options::PasswordHashOptions {
    if std::env::var("CLOUD_TEST_FAST_HASH").is_ok_and(|value| value == "1") {
        better_auth_core::options::PasswordHashOptions::fast_for_tests()
    } else {
        better_auth_core::options::PasswordHashOptions::default()
    }
}

/// Canonical auth context for database tests: adapter, secondary storage and
/// context wired with the shared test options, migrations converged, and the
/// cloud schema applied to a small pool.
///
/// Tests share migrated template clones, so a concurrent first-time setup may
/// be halfway through the same migrations; both loops retry until convergence
/// instead of failing on a unique violation for an object the other setup is
/// creating.
pub async fn auth_context(database_url: &str, origin: &str) -> (AuthContext, sqlx::PgPool) {
    let adapter = Arc::new(SqlxDbAdapter::postgres(database_url).await.unwrap());
    let secondary = Arc::new(SqlxSecondaryStorage::postgres(database_url).await.unwrap());
    let context = AuthContext::new(
        AuthOptions {
            password_hash: password_hash(),
            secret: "test-only-secret-32-bytes-long!!".into(),
            base_url: Some(BaseUrl::Static(origin.into())),
            trusted_origins: vec![origin.into()],
            ..Default::default()
        },
        adapter.clone(),
        Some(secondary.clone()),
        vec![Arc::new(better_auth::UsernamePlugin)],
    )
    .unwrap();
    let mut attempts = 0;
    loop {
        attempts += 1;
        let auth_result = adapter
            .apply_migrations(&context.migration_plan(), SqlDialect::Postgres)
            .await;
        let secondary_result = match &auth_result {
            Ok(()) => secondary.migrate().await.map_err(|e| e.to_string()),
            Err(e) => Err(e.to_string()),
        };
        if secondary_result.is_ok() {
            break;
        }
        assert!(
            attempts < 20,
            "auth migrations did not converge: {}",
            secondary_result.unwrap_err()
        );
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(database_url)
        .await
        .unwrap();
    let mut attempts = 0;
    loop {
        attempts += 1;
        match readiness::MIGRATOR.run(&pool).await {
            Ok(()) => break,
            Err(e) if attempts < 20 => {
                let _ = e;
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            }
            Err(e) => panic!("cloud migrations did not converge: {e}"),
        }
    }
    (context, pool)
}

/// Sign up one user through the real email/password service, returning the
/// user id and a `name=value` cookie header fragment for authenticated
/// requests.
pub async fn sign_up_user(ctx: &AuthContext, name: &str) -> (String, String) {
    use better_auth::email_password::{EmailPasswordService, SignUpInput};
    let result = EmailPasswordService::new(ctx.clone())
        .unwrap()
        .sign_up(
            SignUpInput {
                email: format!("{}@example.test", uuid::Uuid::new_v4()),
                name: name.into(),
                password: "test password with enough characters".into(),
            },
            true,
        )
        .await
        .unwrap();
    (
        result.user.id,
        format!("{}={}", result.cookie.name, result.cookie.value),
    )
}
