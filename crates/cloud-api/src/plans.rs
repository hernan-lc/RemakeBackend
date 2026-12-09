//! Account plans and their quota ceilings.
//!
//! Every account is `free` unless an operator assigns a plan in
//! `cloud_account_plan`. The Free ceilings are exactly the historical constants
//! so deploying this module cannot tighten or loosen any existing account.
//! Plans are enforced in the backend only: a client cannot raise its own quota.

use axum::{extract::State, http::StatusCode, Json};
use better_auth::axum_integration::{AuthUser, NativeAuthUser};
use serde::{Deserialize, Serialize};

use crate::AppState;
use cloud_persistence::{PlanRepository, PlanStoreError};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Plan {
    #[default]
    Free,
    Pro,
    Max,
}

impl Plan {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Free => "free",
            Self::Pro => "pro",
            Self::Max => "max",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "free" => Some(Self::Free),
            "pro" => Some(Self::Pro),
            "max" => Some(Self::Max),
            _ => None,
        }
    }

    pub fn limits(self) -> PlanLimits {
        match self {
            // Historical values: workspace.rs, assets.rs, overlays.rs.
            Self::Free => PlanLimits {
                max_records: 1_000,
                max_bytes: 8 * 1024 * 1024,
                max_changes: 10_000,
                max_change_bytes: 16 * 1024 * 1024,
                max_assets: 200,
                max_assets_bytes: 32 * 1024 * 1024,
                max_overlays: 50,
                max_revisions_per_overlay: 100,
                max_overlay_bytes: 16 * 1024 * 1024,
                max_backups: 3,
                max_backup_bytes: 16 * 1024 * 1024,
            },
            Self::Pro => PlanLimits {
                max_records: 10_000,
                max_bytes: 64 * 1024 * 1024,
                max_changes: 100_000,
                max_change_bytes: 128 * 1024 * 1024,
                max_assets: 1_000,
                max_assets_bytes: 256 * 1024 * 1024,
                max_overlays: 250,
                max_revisions_per_overlay: 500,
                max_overlay_bytes: 64 * 1024 * 1024,
                max_backups: 20,
                max_backup_bytes: 128 * 1024 * 1024,
            },
            Self::Max => PlanLimits {
                max_records: 50_000,
                max_bytes: 256 * 1024 * 1024,
                max_changes: 500_000,
                max_change_bytes: 512 * 1024 * 1024,
                max_assets: 5_000,
                max_assets_bytes: 1_024 * 1024 * 1024,
                max_overlays: 1_000,
                max_revisions_per_overlay: 2_000,
                max_overlay_bytes: 256 * 1024 * 1024,
                max_backups: 100,
                max_backup_bytes: 1_024 * 1024 * 1024,
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanLimits {
    pub max_records: i64,
    pub max_bytes: i64,
    pub max_changes: i64,
    pub max_change_bytes: i64,
    pub max_assets: i64,
    pub max_assets_bytes: i64,
    pub max_overlays: i64,
    pub max_revisions_per_overlay: i64,
    pub max_overlay_bytes: i64,
    pub max_backups: i64,
    pub max_backup_bytes: i64,
}

/// Missing row or database failure falls back to Free: fail closed, and never
/// let a transient error temporarily grant a higher quota.
pub async fn plan_for_repo(plans: &dyn PlanRepository, user_id: &str) -> Plan {
    let row = plans.plan_for_user(user_id).await.ok().flatten();
    row.as_deref().and_then(Plan::parse).unwrap_or(Plan::Free)
}

pub async fn limits_for_repo(plans: &dyn PlanRepository, user_id: &str) -> PlanLimits {
    plan_for_repo(plans, user_id).await.limits()
}

/// What the caller currently stores, counted exactly as the quota checks count it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanUsage {
    pub records: i64,
    pub record_bytes: i64,
    pub assets: i64,
    pub asset_bytes: i64,
    pub overlays: i64,
    pub overlay_bytes: i64,
    pub backups: i64,
    pub backup_bytes: i64,
}

/// Current consumption of one account. A database failure is reported, never
/// shown as zero usage.
pub async fn usage_for_repo(
    plans: &dyn PlanRepository,
    user_id: &str,
) -> Result<PlanUsage, PlanStoreError> {
    let usage = plans.usage_for_user(user_id).await?;
    Ok(PlanUsage {
        records: usage.records,
        record_bytes: usage.record_bytes,
        assets: usage.assets,
        asset_bytes: usage.asset_bytes,
        overlays: usage.overlays,
        overlay_bytes: usage.overlay_bytes,
        backups: usage.backups,
        backup_bytes: usage.backup_bytes,
    })
}

#[cfg(test)]
pub async fn usage_for(pool: &sqlx::PgPool, user_id: &str) -> Result<PlanUsage, PlanStoreError> {
    usage_for_repo(
        &cloud_persistence::SqlxPlanRepository::new(pool.clone()),
        user_id,
    )
    .await
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanView {
    pub plan: &'static str,
    pub limits: PlanLimits,
    pub usage: PlanUsage,
}

async fn view_for(state: &AppState, user_id: &str) -> Result<Json<PlanView>, StatusCode> {
    let plan = plan_for_repo(state.plans.as_ref(), user_id).await;
    let usage = usage_for_repo(state.plans.as_ref(), user_id)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(PlanView {
        plan: plan.as_str(),
        limits: plan.limits(),
        usage,
    }))
}

/// Read-only view of the caller's effective plan, its limits and current usage.
pub async fn view(
    NativeAuthUser(user): NativeAuthUser,
    State(state): State<AppState>,
) -> Result<Json<PlanView>, StatusCode> {
    view_for(&state, &user.user.id).await
}

/// Browser-session twin of [`view`] (`GET /api/v1/me/plan`), so the web
/// dashboard can show the same plan and usage without a native bearer token.
pub async fn view_browser(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
) -> Result<Json<PlanView>, StatusCode> {
    view_for(&state, &user.user.id).await
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SetPlanInput {
    pub user_id: String,
    pub plan: String,
}

/// Operator-only plan assignment. The plan is never accepted from the client
/// being rate-limited.
pub async fn set_plan(
    AuthUser(principal): AuthUser,
    State(state): State<AppState>,
    Json(input): Json<SetPlanInput>,
) -> Result<StatusCode, StatusCode> {
    let plan = Plan::parse(&input.plan).ok_or(StatusCode::BAD_REQUEST)?;
    state
        .plans
        .set_plan_as_admin(&principal.user.id, &input.user_id, plan.as_str())
        .await
        .map_err(|error| match error {
            PlanStoreError::Forbidden => StatusCode::FORBIDDEN,
            PlanStoreError::Database { .. } => StatusCode::INTERNAL_SERVER_ERROR,
        })?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absent_plan_is_free_with_historical_limits() {
        let free = Plan::Free.limits();
        assert_eq!(free.max_records, 1_000);
        assert_eq!(free.max_bytes, 8 * 1024 * 1024);
        assert_eq!(free.max_changes, 10_000);
        assert_eq!(free.max_change_bytes, 16 * 1024 * 1024);
        assert_eq!(free.max_assets, 200);
        assert_eq!(free.max_assets_bytes, 32 * 1024 * 1024);
        assert_eq!(free.max_overlays, 50);
        assert_eq!(free.max_revisions_per_overlay, 100);
        assert_eq!(free.max_overlay_bytes, 16 * 1024 * 1024);
    }

    #[test]
    fn plans_parse_and_are_monotonically_more_permissive() {
        assert_eq!(Plan::parse("free"), Some(Plan::Free));
        assert_eq!(Plan::parse("pro"), Some(Plan::Pro));
        assert_eq!(Plan::parse("max"), Some(Plan::Max));
        assert_eq!(Plan::parse("team"), None);
        assert_eq!(Plan::parse("enterprise"), None);
        let free = Plan::Free.limits();
        let pro = Plan::Pro.limits();
        let max = Plan::Max.limits();
        assert!(free.max_records < pro.max_records);
        assert!(pro.max_records < max.max_records);
        assert!(free.max_bytes < pro.max_bytes);
        assert!(pro.max_bytes < max.max_bytes);
    }

    #[test]
    fn plan_view_never_exposes_admin_fields() {
        let view = PlanView {
            plan: Plan::Free.as_str(),
            limits: Plan::Free.limits(),
            usage: PlanUsage {
                records: 0,
                record_bytes: 0,
                assets: 0,
                asset_bytes: 0,
                overlays: 0,
                overlay_bytes: 0,
                backups: 0,
                backup_bytes: 0,
            },
        };
        let json = serde_json::to_value(&view).unwrap();
        assert!(json.get("usage").is_some());
        assert!(json.get("updatedAt").is_none());
        assert!(json.get("userId").is_none());
    }
}

#[cfg(test)]
mod usage_tests {
    use super::*;

    /// Usage counts only what the caller owns, and an unknown account reads as zero.
    #[tokio::test]
    #[ignore = "requires a dedicated PostgreSQL database in CLOUD_TEST_DATABASE_URL"]
    async fn usage_counts_the_owners_assets_and_ignores_other_accounts() {
        let _env = crate::test_support::integration_env().await;
        let database = crate::test_support::migrated_url();
        let pool = sqlx::PgPool::connect(&database).await.unwrap();
        let owner = format!("plan-usage-{}", uuid::Uuid::new_v4());
        let other = format!("plan-usage-other-{}", uuid::Uuid::new_v4());
        let zero = PlanUsage {
            records: 0,
            record_bytes: 0,
            assets: 0,
            asset_bytes: 0,
            overlays: 0,
            overlay_bytes: 0,
            backups: 0,
            backup_bytes: 0,
        };
        assert_eq!(usage_for(&pool, &owner).await.unwrap(), zero);

        for (user, size) in [(&owner, 5_i32), (&other, 7_i32)] {
            sqlx::query(
                "INSERT INTO cloud_assets (id, owner_user_id, sha256, mime, width, height, size, content) \
                 VALUES ($1, $2, $3, 'image/png', 1, 1, $4, $5)",
            )
            .bind(uuid::Uuid::new_v4())
            .bind(user)
            .bind(format!("{:064x}", uuid::Uuid::new_v4().as_u128()))
            .bind(size)
            .bind(vec![0_u8; size as usize])
            .execute(&pool)
            .await
            .unwrap();
        }

        let usage = usage_for(&pool, &owner).await.unwrap();
        assert_eq!(usage.assets, 1);
        assert_eq!(usage.asset_bytes, 5);
        assert_eq!(usage.records, 0);
        assert_eq!(usage.overlays, 0);
        assert_eq!(usage.backups, 0);
        assert_eq!(usage.backup_bytes, 0);
    }

    /// Plan assignment is atomic with the admin-role check and can be repeated
    /// to update the target account.
    #[tokio::test]
    #[ignore = "requires a dedicated PostgreSQL database in CLOUD_TEST_DATABASE_URL"]
    async fn admin_plan_assignment_checks_the_role_inside_the_unit_of_work() {
        use cloud_persistence::PlanRepository;

        let database = crate::test_support::migrated_url();
        let (ctx, pool) =
            crate::test_support::auth_context(&database, "https://cloud.example.test").await;
        let (member, _) = crate::test_support::sign_up_user(&ctx, "Plan member").await;
        let (admin, _) = crate::test_support::sign_up_user(&ctx, "Plan admin").await;
        let (target, _) = crate::test_support::sign_up_user(&ctx, "Plan target").await;
        sqlx::query("INSERT INTO cloud_account_roles (user_id, role) VALUES ($1, 'admin')")
            .bind(&admin)
            .execute(&pool)
            .await
            .unwrap();
        let repository = cloud_persistence::SqlxPlanRepository::new(pool.clone());

        let denied = repository
            .set_plan_as_admin(&member, &target, "pro")
            .await
            .unwrap_err();
        assert!(matches!(
            denied,
            cloud_persistence::PlanStoreError::Forbidden
        ));
        assert_eq!(repository.plan_for_user(&target).await.unwrap(), None);

        repository
            .set_plan_as_admin(&admin, &target, "pro")
            .await
            .unwrap();
        repository
            .set_plan_as_admin(&admin, &target, "max")
            .await
            .unwrap();
        assert_eq!(
            repository.plan_for_user(&target).await.unwrap(),
            Some("max".to_owned())
        );
    }
}
