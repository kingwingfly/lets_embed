use super::*;
use crate::{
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
                    return Err(StatusCode::SERVICE_UNAVAILABLE.into_response());
                }
                Ok(receipt.clone())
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
        let result = transfer.unwrap();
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
