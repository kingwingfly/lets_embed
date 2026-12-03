// Host-side SQLite exercises the same migrations, constraints, and statements used by D1.
use sqlx::{Connection, SqliteConnection};

pub(super) const ACCOUNT_MIGRATION: &str =
    include_str!("../migrations/0009_recoverable_account_merges.sql");
pub(super) const ACTIVATION_MIGRATION: &str =
    include_str!("../migrations/0010_settings_activation_time.sql");
pub(super) const POLICY_GENERATIONS_MIGRATION: &str =
    include_str!("../migrations/0011_policy_grant_generations.sql");
pub(super) const PLAN_PERIOD_END_MIGRATION: &str =
    include_str!("../migrations/0012_plan_period_end.sql");
pub(super) const MERGE_ABORTED_AT_MIGRATION: &str =
    include_str!("../migrations/0013_account_merges_aborted_at.sql");
pub(super) const BACKFILL_POLICY_GENERATIONS_MIGRATION: &str =
    include_str!("../migrations/0014_backfill_policy_grant_generations.sql");

pub(super) async fn existing_d1() -> SqliteConnection {
    let mut db = SqliteConnection::connect(":memory:").await.unwrap();
    for migration in [
        include_str!("../migrations/0001_users.sql"),
        include_str!("../migrations/0002_site_settings.sql"),
        include_str!("../migrations/0003_identities_safety.sql"),
        include_str!("../migrations/0004_policy_v3.sql"),
        include_str!("../migrations/0005_versioned_provider_secrets.sql"),
        include_str!("../migrations/0006_account_merges.sql"),
        include_str!("../migrations/0007_user_hidden_items.sql"),
        include_str!("../migrations/0008_pending_unlink_revocations.sql"),
    ] {
        sqlx::raw_sql(migration).execute(&mut db).await.unwrap();
    }
    db
}

pub(super) async fn migrated_d1() -> SqliteConnection {
    let mut db = existing_d1().await;
    for migration in [
        ACCOUNT_MIGRATION,
        ACTIVATION_MIGRATION,
        POLICY_GENERATIONS_MIGRATION,
        PLAN_PERIOD_END_MIGRATION,
        MERGE_ABORTED_AT_MIGRATION,
        BACKFILL_POLICY_GENERATIONS_MIGRATION,
    ] {
        sqlx::raw_sql(migration).execute(&mut db).await.unwrap();
    }
    db
}
