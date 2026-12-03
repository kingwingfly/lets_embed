use super::*;
use crate::{
    do_client::MergeDrainDoResp,
    payments::{FINALIZE_PAYMENT_SQL, RESERVE_PAYMENT_SQL},
    test_db::migrated_d1,
};
use sqlx::{Connection, Row, SqliteConnection, sqlite::SqliteRow};

async fn accounts() -> SqliteConnection {
    let mut db = migrated_d1().await;
    sqlx::raw_sql(
        "INSERT INTO users_v2(id,account_do_key,created_at,last_login) VALUES
            ('keep','usr:keep',0,0), ('source','usr:source',0,0), ('third','usr:third',0,0);
         INSERT INTO user_identities(provider_id,issuer,subject,user_id,purpose,created_at)
            VALUES ('siwe','eth','wallet','source','login',0), ('google','issuer','sub','keep','login',0);
         INSERT INTO likes VALUES ('source','post',1,10), ('keep','post',2,20);",
    ).execute(&mut db).await.unwrap();
    db
}

async fn issue_ticket(db: &mut SqliteConnection) -> String {
    let binding: String =
        sqlx::query_scalar("SELECT binding_id FROM user_identities WHERE subject='wallet'")
            .fetch_one(&mut *db)
            .await
            .unwrap();
    let written = sqlx::query(ISSUE_TICKET_SQL)
        .bind("merge")
        .bind("keep")
        .bind("source")
        .bind("siwe")
        .bind("eth")
        .bind("wallet")
        .bind(&binding)
        .bind("none")
        .bind(0)
        .bind(i64::MAX)
        .execute(&mut *db)
        .await
        .unwrap();
    assert_eq!(written.rows_affected(), 1);
    binding
}

async fn start(db: &mut SqliteConnection) -> sqlx::Result<Option<SqliteRow>> {
    let caller: String = sqlx::query_scalar(
        "SELECT binding_id FROM user_identities WHERE user_id='keep' AND subject='sub'",
    )
    .fetch_one(&mut *db)
    .await?;
    sqlx::query(START_MERGE_SQL)
        .bind("merge")
        .bind("keep")
        .bind("keep")
        .bind("source")
        .bind("keep_abandoned")
        .bind("google|issuer|sub")
        .bind(caller)
        .fetch_optional(db)
        .await
}

async fn operation(db: &mut SqliteConnection) -> MergeOperation {
    let row = sqlx::query("SELECT * FROM account_merges WHERE merge_id='merge'")
        .fetch_one(db)
        .await
        .unwrap();
    MergeOperation {
        merge_id: row.get("merge_id"),
        initiator_user_id: row.get("initiator_user_id"),
        preserved_user_id: row.get("preserved_user_id"),
        abandoned_user_id: row.get("abandoned_user_id"),
        preserved_do_key: row.get("preserved_do_key"),
        abandoned_do_key: row.get("abandoned_do_key"),
        favorites_mode: serde_json::from_value(row.get::<String, _>("favorites_mode").into())
            .unwrap(),
        legacy_paid_deposits: row.get("legacy_paid_deposits"),
        result_json: row.get("result_json"),
    }
}

async fn complete(
    db: &mut SqliteConnection,
    op: &MergeOperation,
    result: &ConfirmMergeResp,
) -> sqlx::Result<()> {
    let mut batch = db.begin().await?;
    sqlx::query(COMPLETE_MERGE_SQL)
        .bind(&op.merge_id)
        .bind(result.paid_balance_moved)
        .bind(result.plan_refund_moved)
        .bind(result.free_credits_forfeited)
        .execute(&mut *batch)
        .await?;
    for (sql, args) in phase3_transfers(
        op.favorites_mode,
        true,
        &op.preserved_user_id,
        &op.abandoned_user_id,
        &op.abandoned_do_key,
    ) {
        let mut stmt = sqlx::query(sql);
        for arg in args {
            stmt = stmt.bind(arg);
        }
        stmt.execute(&mut *batch).await?;
    }
    sqlx::query(SAVE_MERGE_RESULT_SQL)
        .bind(&op.merge_id)
        .bind(serde_json::to_string(result).unwrap())
        .execute(&mut *batch)
        .await?;
    batch.commit().await
}

#[tokio::test]
async fn failed_reservation_preserves_ticket_and_retry_inputs_precede_drain() {
    let mut db = accounts().await;
    issue_ticket(&mut db).await;
    sqlx::raw_sql(
        "CREATE TRIGGER unavailable BEFORE INSERT ON account_merges
                   BEGIN SELECT RAISE(ABORT,'D1 write failure'); END;",
    )
    .execute(&mut db)
    .await
    .unwrap();
    assert!(start(&mut db).await.is_err());
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM merge_tickets")
            .fetch_one(&mut db)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM account_merges")
            .fetch_one(&mut db)
            .await
            .unwrap(),
        0
    );
    sqlx::query("DROP TRIGGER unavailable")
        .execute(&mut db)
        .await
        .unwrap();
    assert!(start(&mut db).await.unwrap().is_some());
    let op = operation(&mut db).await;
    assert_eq!(op.abandoned_do_key, "usr:source");
    assert_eq!(op.preserved_do_key, "usr:keep");
    assert_eq!(op.favorites_mode, DbFavoritesMode::KeepAbandoned);
    assert!(start(&mut db).await.unwrap().is_none());
    assert!(
        sqlx::query("DELETE FROM user_identities WHERE subject='wallet'")
            .execute(&mut db)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn lost_drain_receive_and_batch_acknowledgements_replay_one_transfer() {
    let mut db = accounts().await;
    issue_ticket(&mut db).await;
    assert!(start(&mut db).await.unwrap().is_some());
    let mut source_balance = 76;
    let mut kept_balance = 5;
    let mut drain_receipt = None;
    let mut receive_id = None;
    for attempt in 1..=4 {
        // Re-open the persisted operation on every attempt, including after the source is frozen.
        let op = operation(&mut db).await;
        let transfer = transfer_credits(
            &op,
            async |key, req| {
                assert_eq!(key, "usr:source");
                assert_eq!(req.preserved_do_key, "usr:keep");
                let receipt = drain_receipt.get_or_insert_with(|| {
                    let paid = std::mem::take(&mut source_balance);
                    MergeDrainDoResp {
                        merge_id: req.merge_id.clone(),
                        credits: MergeCreditBreakdown {
                            paid_balance_transfer: paid,
                            total_transferable: paid,
                            ..Default::default()
                        },
                        total_views_transferred: 3,
                    }
                });
                assert_eq!(req.merge_id, receipt.merge_id);
                if attempt == 1 {
                    return Ok(MergeDrainOutcome::TransientErr("temporary".into()));
                }
                Ok(MergeDrainOutcome::Drained(receipt.clone()))
            },
            async |key, req| {
                assert_eq!(key, "usr:keep");
                assert_eq!(req.total_views, 3);
                let applied = receive_id.is_none();
                if applied {
                    kept_balance += req.paid_points;
                    receive_id = Some(req.merge_id.clone());
                }
                assert_eq!(receive_id.as_ref(), Some(&req.merge_id));
                if attempt == 2 {
                    return Err(StatusCode::SERVICE_UNAVAILABLE.into_response());
                }
                Ok(MergeReceiveDoResp {
                    balance: kept_balance,
                    total_views: 3,
                    applied,
                })
            },
        )
        .await;
        if attempt <= 2 {
            assert!(transfer.is_err());
            continue;
        }
        let MergeTransferOutcome::Completed(result) = transfer.unwrap() else {
            panic!("expected completed transfer");
        };
        if attempt == 3 {
            sqlx::raw_sql(
                "CREATE TRIGGER unavailable BEFORE UPDATE OF result_json ON account_merges
                           BEGIN SELECT RAISE(ABORT,'lost D1 write'); END;",
            )
            .execute(&mut db)
            .await
            .unwrap();
            assert!(complete(&mut db, &op, &result).await.is_err());
            assert_eq!(
                sqlx::query_scalar::<_, String>(
                    "SELECT user_id FROM user_identities WHERE subject='wallet'"
                )
                .fetch_one(&mut db)
                .await
                .unwrap(),
                "source"
            );
            sqlx::query("DROP TRIGGER unavailable")
                .execute(&mut db)
                .await
                .unwrap();
        } else {
            complete(&mut db, &op, &result).await.unwrap();
            // A second worker that already read 'started' cannot remove the transferred favorites.
            assert!(complete(&mut db, &op, &result).await.is_err());
        }
    }
    assert_eq!((source_balance, kept_balance), (0, 81));
    let op = operation(&mut db).await;
    let result = decode_result(op.result_json.as_deref().unwrap()).unwrap();
    assert_eq!(
        (
            result.favorites_count,
            result.identities_count,
            result.new_balance
        ),
        (1, 2, 81)
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT target_id FROM likes WHERE address='keep'")
            .fetch_one(&mut db)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        sqlx::query_scalar::<_, String>("SELECT merged_into FROM users_v2 WHERE id='source'")
            .fetch_one(&mut db)
            .await
            .unwrap(),
        "keep"
    );
}

#[tokio::test]
async fn pending_credit_must_settle_once_at_original_do_before_merge() {
    let mut db = accounts().await;
    issue_ticket(&mut db).await;
    let reserve = |hash: &'static str, owner: &'static str, key: &'static str| {
        sqlx::query(RESERVE_PAYMENT_SQL)
            .bind(hash)
            .bind(owner)
            .bind("ethereum")
            .bind("eth")
            .bind("12")
            .bind("75")
            .bind(key)
    };
    reserve("tx", "source", "usr:source")
        .execute(&mut db)
        .await
        .unwrap();
    // The source DO accepted the 75 points but the D1 finalization failed.
    assert!(start(&mut db).await.unwrap().is_none());
    assert_eq!(
        reserve("tx", "keep", "usr:keep")
            .execute(&mut db)
            .await
            .unwrap()
            .rows_affected(),
        0
    );
    let key: String =
        sqlx::query_scalar("SELECT settlement_do_key FROM payments WHERE tx_hash='tx'")
            .fetch_one(&mut db)
            .await
            .unwrap();
    assert_eq!(key, "usr:source");
    assert_eq!(
        sqlx::query(FINALIZE_PAYMENT_SQL)
            .bind("tx")
            .bind("usr:keep")
            .execute(&mut db)
            .await
            .unwrap()
            .rows_affected(),
        0
    );
    sqlx::query(FINALIZE_PAYMENT_SQL)
        .bind("tx")
        .bind(key)
        .execute(&mut db)
        .await
        .unwrap();
    assert!(start(&mut db).await.unwrap().is_some());
    assert_eq!(operation(&mut db).await.legacy_paid_deposits, 75);
    assert_eq!(
        reserve("late", "source", "usr:source")
            .execute(&mut db)
            .await
            .unwrap()
            .rows_affected(),
        0
    );
    sqlx::query(MERGE_PAYMENTS_REASSIGN_SQL)
        .bind("keep")
        .bind("source")
        .bind("usr:source")
        .execute(&mut db)
        .await
        .unwrap();
    assert_eq!(
        reserve("tx", "keep", "usr:keep")
            .execute(&mut db)
            .await
            .unwrap()
            .rows_affected(),
        0
    );
    let receipt: (String, String, String) =
        sqlx::query_as("SELECT address,settlement_do_key,status FROM payments WHERE tx_hash='tx'")
            .fetch_one(&mut db)
            .await
            .unwrap();
    assert_eq!(
        receipt,
        ("keep".into(), "usr:source".into(), "credited".into())
    );
}

#[tokio::test]
async fn unlink_relink_transfer_and_payment_only_bindings_invalidate_merge_authority() {
    for mutation in [
        "DELETE FROM user_identities WHERE subject='wallet';
         INSERT INTO user_identities(provider_id,issuer,subject,user_id,purpose,created_at)
         VALUES('siwe','eth','wallet','source','login',0)",
        "UPDATE user_identities SET user_id='third' WHERE subject='wallet'",
        "UPDATE user_identities SET purpose='payment' WHERE subject='wallet'",
    ] {
        let mut db = accounts().await;
        let old = issue_ticket(&mut db).await;
        sqlx::raw_sql(mutation).execute(&mut db).await.unwrap();
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM merge_tickets")
                .fetch_one(&mut db)
                .await
                .unwrap(),
            0
        );
        // Even a surviving/copied ticket must pass the live binding join in the commit.
        sqlx::query("INSERT INTO merge_tickets VALUES ('merge','keep','source','siwe','eth','wallet',?,'none',0,?)")
            .bind(old).bind(i64::MAX).execute(&mut db).await.unwrap();
        assert!(start(&mut db).await.unwrap().is_none());
    }
}

#[tokio::test]
async fn recover_legacy_audit_only_for_the_receipted_source_and_destination() {
    let mut db = accounts().await;
    sqlx::raw_sql(
        "INSERT INTO account_merges(merge_id,preserved_user_id,abandoned_user_id,
                   preserved_do_key,abandoned_do_key,favorites_mode,status,created_at)
                   VALUES('merge','keep','source','usr:keep','usr:source','both','started',10);
                   INSERT INTO payments(tx_hash,address,points,status,created_at)
                   VALUES('tx','source',20,'credited',1);",
    )
    .execute(&mut db)
    .await
    .unwrap();
    let recover = |id: &'static str, destination: &'static str| {
        sqlx::query(RECOVER_LEGACY_MERGE_SQL)
            .bind(id)
            .bind("usr:source")
            .bind(destination)
            .bind("source")
    };
    assert_eq!(
        recover("another", "usr:keep")
            .execute(&mut db)
            .await
            .unwrap()
            .rows_affected(),
        0
    );
    assert_eq!(
        recover("merge", "usr:third")
            .execute(&mut db)
            .await
            .unwrap()
            .rows_affected(),
        0
    );
    assert_eq!(
        recover("merge", "usr:keep")
            .execute(&mut db)
            .await
            .unwrap()
            .rows_affected(),
        1
    );
    let op = operation(&mut db).await;
    assert_eq!(op.legacy_paid_deposits, 20);
    assert_eq!(op.favorites_mode, DbFavoritesMode::Both);
    assert_eq!(
        recover("merge", "usr:keep")
            .execute(&mut db)
            .await
            .unwrap()
            .rows_affected(),
        0
    );
}

#[test]
fn ticket_proof_must_remain_eligible_under_the_policy_at_confirmation() {
    let ticket = MergeTicket {
        other_user_id: "other".into(),
        provider_id: "siwe".into(),
        issuer: "eth".into(),
        subject: "wallet".into(),
        binding_id: "binding".into(),
        assurance: "none".into(),
        strict_age_ok: 0,
        expires_at: 600,
    };
    let mut policy = PublicSitePolicy::default();
    assert!(ticket.verified_assurance(&policy).is_ok());
    policy.age_policy = AgeVerificationPolicy::StrictProviderVerified18;
    assert!(ticket.verified_assurance(&policy).is_err());
}

#[tokio::test]
async fn permanent_pre_drain_reject_aborts_merge_and_unbricks_preserved_account() {
    let mut db = accounts().await;
    issue_ticket(&mut db).await;
    assert!(start(&mut db).await.unwrap().is_some());
    let op = operation(&mut db).await;

    // While merge is open, identity unlink on `keep` is blocked and login sees the pending merge.
    assert!(
        sqlx::query("DELETE FROM user_identities WHERE user_id='keep'")
            .execute(&mut db)
            .await
            .is_err()
    );
    assert!(
        sqlx::query(RESUME_LOGIN_CANDIDATE_SQL)
            .bind("keep")
            .fetch_optional(&mut db)
            .await
            .unwrap()
            .is_some()
    );

    // 1. Transient drain failure (e.g. active live hold) returns Err and MUST NOT abort D1.
    let transient = transfer_credits(
        &op,
        async |_, _| Ok(MergeDrainOutcome::TransientErr("active holds".into())),
        async |_, _| unreachable!("receive must not run when drain fails"),
    )
    .await;
    assert!(transient.is_err());
    let still_open: (Option<i64>, Option<i64>) = sqlx::query_as(
        "SELECT legacy_paid_deposits, aborted_at FROM account_merges WHERE merge_id='merge'",
    )
    .fetch_one(&mut db)
    .await
    .unwrap();
    assert_eq!(still_open, (Some(0), None));

    // 2. Permanent pre-drain refusal (e.g. `source` DO was banned) returns PermanentReject,
    //    allowing `resume_merge` to execute `ABORT_UNDRAINED_MERGE_SQL`.
    let perm = transfer_credits(
        &op,
        async |_, _| {
            Ok(MergeDrainOutcome::PermanentReject(
                "banned account cannot be merged".into(),
            ))
        },
        async |_, _| unreachable!("receive must not run when drain is permanently rejected"),
    )
    .await
    .unwrap();
    assert!(matches!(perm, MergeTransferOutcome::PermanentReject(_)));

    let aborted = sqlx::query(ABORT_UNDRAINED_MERGE_SQL)
        .bind(&op.merge_id)
        .execute(&mut db)
        .await
        .unwrap();
    assert_eq!(aborted.rows_affected(), 1);

    // Row retains `status='started'` (satisfying 0006 CHECK), clears `legacy_paid_deposits`,
    // and records non-NULL `aborted_at`.
    let row: (String, Option<i64>, Option<i64>) = sqlx::query_as(
        "SELECT status, legacy_paid_deposits, aborted_at FROM account_merges WHERE merge_id='merge'",
    )
    .fetch_one(&mut db)
    .await
    .unwrap();
    assert_eq!(row.0, "started");
    assert_eq!(row.1, None);
    assert!(row.2.is_some());

    // Login candidate query ignores aborted row for BOTH `keep` and `source`.
    for uid in ["keep", "source"] {
        assert!(
            sqlx::query(RESUME_LOGIN_CANDIDATE_SQL)
                .bind(uid)
                .fetch_optional(&mut db)
                .await
                .unwrap()
                .is_none(),
            "aborted merge must not match resume_for_login for {uid}"
        );
    }

    // Legacy recovery query ALSO ignores aborted row (never treats it as pre-0009 interrupted merge).
    let recovered = sqlx::query(RECOVER_LEGACY_MERGE_SQL)
        .bind("merge")
        .bind("usr:source")
        .bind("usr:keep")
        .bind("source")
        .execute(&mut db)
        .await
        .unwrap();
    assert_eq!(recovered.rows_affected(), 0);

    // Healthy `keep` account is completely unbricked: future merge tickets and identity changes work!
    sqlx::query("INSERT INTO user_identities(provider_id,issuer,subject,user_id,purpose,created_at) VALUES ('github','gh','gh-1','keep','login',0)")
        .execute(&mut db)
        .await
        .unwrap();
    sqlx::query("DELETE FROM user_identities WHERE subject='gh-1'")
        .execute(&mut db)
        .await
        .unwrap();
    let second_binding: String =
        sqlx::query_scalar("SELECT binding_id FROM user_identities WHERE subject='wallet'")
            .fetch_one(&mut db)
            .await
            .unwrap();
    let reissue = sqlx::query(ISSUE_TICKET_SQL)
        .bind("merge-2")
        .bind("keep")
        .bind("source")
        .bind("siwe")
        .bind("eth")
        .bind("wallet")
        .bind(&second_binding)
        .bind("none")
        .bind(0)
        .bind(i64::MAX)
        .execute(&mut db)
        .await
        .unwrap();
    assert_eq!(reissue.rows_affected(), 1);
}

#[tokio::test]
async fn migration_0014_backfills_policy_grant_generations_with_numeric_max() {
    use crate::test_db::{
        ACCOUNT_MIGRATION, ACTIVATION_MIGRATION, BACKFILL_POLICY_GENERATIONS_MIGRATION,
        MERGE_ABORTED_AT_MIGRATION, PLAN_PERIOD_END_MIGRATION, POLICY_GENERATIONS_MIGRATION,
        existing_d1,
    };

    let mut db = existing_d1().await;
    for m in [
        ACCOUNT_MIGRATION,
        ACTIVATION_MIGRATION,
        POLICY_GENERATIONS_MIGRATION,
        PLAN_PERIOD_END_MIGRATION,
        MERGE_ABORTED_AT_MIGRATION,
    ] {
        sqlx::raw_sql(m).execute(&mut db).await.unwrap();
    }

    // Seed diverse historical `site_settings` rows BEFORE migration 0014 runs:
    // - rev 0 already exists with `{}`
    // - rev 1: legacy pre-v3 schema (no `policies` array)
    // - rev 2: non-array `policies` field and malformed entries (must be skipped safely)
    // - rev 3: numeric `'50'` vs rev 4 `'9'` (lexical MAX would pick `'9'` wrongly!)
    // - rev 4: deleted slug `deleted_slug` with gen 12, uppercase/spaced ` NSFW `, zero & missing gen
    // - rev 5: `deleted_slug` removed completely
    for (rev, doc) in [
        (1_i64, r#"{"login_required":false,"rules":[{"id":"old"}]}"#),
        (2_i64, r#"{"schema_version":3,"policies":"not-an-array"}"#),
        (
            3_i64,
            r#"{"schema_version":3,"policies":[123,{"id":456},{"id":" NSFW ","grant_generation":50},{"id":"deleted_slug","grant_generation":12},{"id":"pre_high","grant_generation":7}]}"#,
        ),
        (
            4_i64,
            r#"{"schema_version":3,"policies":[{"id":"nsfw","grant_generation":9},{"id":"zero_gen","grant_generation":0},{"id":"missing_gen"},{"id":"   ","grant_generation":99},{"id":"text_gen","grant_generation":"120"}]}"#,
        ),
        (5_i64, r#"{"schema_version":3,"policies":[]}"#),
    ] {
        sqlx::query("INSERT INTO site_settings(revision, document, updated_at) VALUES (?1, ?2, 100)")
            .bind(rev)
            .bind(doc)
            .execute(&mut db)
            .await
            .unwrap();
    }
    // Pre-existing HWM row with higher value (`pre_high` = 99 > 7) must be preserved,
    // while lower pre-existing value (`nsfw` = 10 < 50) must be upgraded to 50.
    sqlx::query(
        "INSERT INTO policy_grant_generations(policy_id, max_generation, updated_at) VALUES ('pre_high','99',50), ('nsfw','10',50)",
    )
    .execute(&mut db)
    .await
    .unwrap();

    sqlx::raw_sql(BACKFILL_POLICY_GENERATIONS_MIGRATION)
        .execute(&mut db)
        .await
        .unwrap();

    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT policy_id, max_generation FROM policy_grant_generations ORDER BY policy_id ASC",
    )
    .fetch_all(&mut db)
    .await
    .unwrap();
    assert_eq!(
        rows,
        vec![
            ("deleted_slug".into(), "12".into()),
            ("missing_gen".into(), "1".into()),
            ("nsfw".into(), "50".into()),
            ("pre_high".into(), "99".into()),
            ("text_gen".into(), "120".into()),
            ("zero_gen".into(), "1".into()),
        ]
    );
}
