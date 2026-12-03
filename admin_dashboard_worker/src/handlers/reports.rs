//! Content Reports Moderation Queue endpoints (H13).
//!
//! - `GET  /admin/api/reports?status=open|reviewing|resolved|dismissed|all`
//! - `POST /admin/api/reports/{id}/resolve` (`status = resolved|dismissed|reviewing`)

use axum::{
    Extension, Json,
    extract::{Path, Query, State},
    http::HeaderMap,
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use worker::{D1Database, wasm_bindgen::JsValue};

use crate::{
    AppState, D1_BINDING,
    api::{
        ContentReportItem, ReportCounts, ReportsListResp, ResolveReportReq, ResolveReportResp,
    },
    handlers::{bad_request, guard_mutation, guard_read, internal_error, not_found, query_rows},
    security::AdminIdentity,
};

#[derive(Debug, Default, Deserialize)]
pub struct ReportsQuery {
    pub status: Option<String>,
    pub limit: Option<usize>,
    pub offset: Option<usize>,
}

#[derive(Deserialize)]
struct StatusCountRow {
    status: String,
    n: i64,
}

#[derive(Deserialize)]
struct ReportRow {
    id: String,
    reporter_key: String,
    reporter_user_id: Option<String>,
    target_kind: String,
    target_id: String,
    reason: String,
    note: Option<String>,
    status: String,
    created_at: i64,
    resolved_at: Option<i64>,
    resolved_by: Option<String>,
}

fn decode_reports(rows: Vec<ReportRow>) -> worker::Result<Vec<ContentReportItem>> {
    rows.into_iter()
        .map(|row| {
            let target_id = row
                .target_id
                .parse::<i64>()
                .map_err(|e| worker::Error::RustError(format!("invalid report target_id: {e}")))?;
            Ok(ContentReportItem {
                id: row.id,
                reporter_key: row.reporter_key,
                reporter_user_id: row.reporter_user_id,
                target_kind: row.target_kind,
                target_id,
                reason: row.reason,
                note: row.note,
                status: row.status,
                created_at: row.created_at,
                resolved_at: row.resolved_at,
                resolved_by: row.resolved_by,
            })
        })
        .collect()
}

pub(super) enum ReportFilter<'a> {
    All,
    Status(&'a str),
    Reporter { user_id: &'a str, do_key: &'a str },
}

pub(super) async fn load_reports(
    db: &D1Database,
    filter: ReportFilter<'_>,
    limit: usize,
    offset: usize,
) -> worker::Result<Vec<ContentReportItem>> {
    let (condition, mut bindings) = match filter {
        ReportFilter::All => ("", vec![]),
        ReportFilter::Status(status) => ("WHERE status = ?", vec![JsValue::from(status)]),
        ReportFilter::Reporter { user_id, do_key } => (
            "WHERE reporter_user_id = ? OR reporter_user_id = ?",
            vec![user_id.into(), do_key.into()],
        ),
    };
    bindings.push((limit as f64).into());
    bindings.push((offset as f64).into());
    let sql = format!(
        "SELECT id, reporter_key, reporter_user_id, target_kind, CAST(target_id AS TEXT) AS target_id, \
                reason, note, status, created_at, resolved_at, resolved_by \
         FROM content_reports {condition} ORDER BY created_at DESC LIMIT ? OFFSET ?"
    );
    decode_reports(query_rows(db, &sql, &bindings).await?)
}

#[worker::send]
pub async fn list_reports(
    State(st): State<AppState>,
    Extension(admin): Extension<AdminIdentity>,
    Query(q): Query<ReportsQuery>,
) -> Response {
    if let Err(resp) = guard_read(&st, &admin) {
        return resp;
    }

    let status_param = match q.status.as_deref().unwrap_or("open") {
        "open" | "reviewing" | "resolved" | "dismissed" | "all" => {
            q.status.as_deref().unwrap_or("open")
        }
        _ => return bad_request("Invalid status filter (expected open|reviewing|resolved|dismissed|all)"),
    };
    let limit = q.limit.unwrap_or(50).clamp(1, 200);
    let offset = q.offset.unwrap_or(0);

    let db = match st.env.d1(D1_BINDING) {
        Ok(db) => db,
        Err(e) => {
            worker::console_error!("d1 binding failed: {e:?}");
            return internal_error();
        }
    };

    let count_rows = match db
        .prepare("SELECT status, COUNT(*) AS n FROM content_reports GROUP BY status")
        .all()
        .await
        .and_then(|r| r.results::<StatusCountRow>())
    {
        Ok(rows) => rows,
        Err(e) => {
            worker::console_error!("reports status counts failed: {e:?}");
            return internal_error();
        }
    };

    let mut counts = ReportCounts::default();
    for row in count_rows {
        match row.status.as_str() {
            "open" => counts.open = row.n,
            "reviewing" => counts.reviewing = row.n,
            "resolved" => counts.resolved = row.n,
            "dismissed" => counts.dismissed = row.n,
            _ => {}
        }
    }

    let filter = if status_param == "all" {
        ReportFilter::All
    } else {
        ReportFilter::Status(status_param)
    };
    let reports = match load_reports(&db, filter, limit, offset).await {
        Ok(reports) => reports,
        Err(e) => {
            worker::console_error!("list reports failed: {e:?}");
            return internal_error();
        }
    };

    Json(ReportsListResp {
        status: status_param.to_string(),
        counts,
        reports,
    })
    .into_response()
}

#[worker::send]
pub async fn resolve_report(
    State(st): State<AppState>,
    Extension(admin): Extension<AdminIdentity>,
    headers: HeaderMap,
    Path(report_id): Path<String>,
    Json(req): Json<ResolveReportReq>,
) -> Response {
    let editor = match guard_mutation(&st, &admin, &headers) {
        Ok(a) => a,
        Err(resp) => return resp,
    };

    let id = report_id.trim();
    if id.is_empty() || id.len() > 128 || id.chars().any(char::is_control) {
        return bad_request("Invalid report id");
    }

    let next_status = match req.status.trim() {
        "resolved" => "resolved",
        "dismissed" => "dismissed",
        "reviewing" => "reviewing",
        _ => return bad_request("Invalid resolution status (expected 'resolved', 'dismissed', or 'reviewing')"),
    };

    let db = match st.env.d1(D1_BINDING) {
        Ok(db) => db,
        Err(e) => {
            worker::console_error!("d1 binding failed: {e:?}");
            return internal_error();
        }
    };

    let now = (worker::Date::now().as_millis() / 1000) as i64;
    let is_reviewing = next_status == "reviewing";
    let resolved_at = (!is_reviewing).then_some(now);
    let resolved_by = (!is_reviewing).then(|| editor.to_string());
    let resolved_at_val: JsValue = resolved_at
        .map(|ts| (ts as f64).into())
        .unwrap_or(JsValue::NULL);
    let resolved_by_val: JsValue = resolved_by
        .as_deref()
        .map(Into::into)
        .unwrap_or(JsValue::NULL);

    let updated = match db
        .prepare(
            "UPDATE content_reports \
             SET status = ?, resolved_at = ?, resolved_by = ? \
             WHERE id = ?",
        )
        .bind(&[
            next_status.into(),
            resolved_at_val,
            resolved_by_val,
            id.into(),
        ])
    {
        Ok(stmt) => match stmt.run().await {
            Ok(out) => out.meta().ok().flatten().and_then(|m| m.changes) == Some(1),
            Err(e) => {
                worker::console_error!("resolve report update failed: {e:?}");
                return internal_error();
            }
        },
        Err(e) => {
            worker::console_error!("resolve report bind failed: {e:?}");
            return internal_error();
        }
    };

    if !updated {
        return not_found("Report not found");
    }

    worker::console_log!("Admin {editor} marked content_report {id} as {next_status}");

    Json(ResolveReportResp {
        id: id.to_string(),
        status: next_status.to_string(),
        resolved_at,
        resolved_by,
    })
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report_row(target_id: &str) -> ReportRow {
        serde_json::from_value(serde_json::json!({
            "id": "r1", "reporter_key": "u1", "target_kind": "image", "target_id": target_id,
            "reason": "spam", "status": "open", "created_at": 1
        }))
        .unwrap()
    }

    #[test]
    fn large_target_ids_survive_report_reads_and_json_serialization() {
        let ids = [9_007_199_254_740_993_i64, i64::MAX];
        let rows = ids.iter().map(|id| report_row(&id.to_string())).collect();
        let reports = decode_reports(rows).unwrap();
        let json = serde_json::to_value(&reports).unwrap();
        for (index, id) in ids.into_iter().enumerate() {
            assert_eq!(reports[index].target_id, id);
            assert_eq!(json[index]["target_id"].as_i64(), Some(id));
        }
    }

    #[test]
    fn invalid_target_id_fails_the_whole_report_read() {
        for invalid in ["not-an-id", "9223372036854775808"] {
            let err = decode_reports(vec![report_row("7"), report_row(invalid)]).unwrap_err();
            assert!(err.to_string().contains("invalid report target_id"));
        }
    }
}
