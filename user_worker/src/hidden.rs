//! Per-user Dislike / Hide (Blur) API over D1 (`user_hidden_items` table),
//! authenticated via revocable `v2` sessions.
//!
//! Mutations enforce both same-origin verification (`Origin` / `Sec-Fetch-Site`)
//! and `site_access::USER_CSRF_HEADER` (`x-csrf-token`) to block CSRF.

use std::collections::{BTreeMap, HashSet};

use axum::{
    Json,
    extract::{Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use tower_cookies::Cookies;
use wasm_bindgen::JsValue;

use crate::{
    AppState, auth, identity, session,
    types::{
        ApiError, BulkUnhideItem, BulkUnhideReq, BulkUnhideResp, HideReq, HiddenListResp,
        HiddenResp, HiddenRow, UnhideReq, valid_like_kind,
    },
};

pub const MAX_STATUS_ITEMS: usize = 100;
pub const MAX_RAW_STATUS_SEGMENTS: usize = 200;
pub const MAX_BULK_REMOVE_ITEMS: usize = 100;
pub const MAX_REASON_CHARS: usize = 200;
const DEFAULT_LIST_LIMIT: u32 = 48;
const MAX_LIST_LIMIT: u32 = 100;
const D1_IN_CHUNK_SIZE: usize = 45;

/// Idempotent upsert that preserves original `created_at` and existing `reason` when `reason` is omitted.
pub(crate) const HIDE_UPSERT_SQL: &str = "INSERT INTO user_hidden_items \
     (user_id, kind, target_id, reason, created_at) \
     VALUES (?, ?, CAST(? AS INTEGER), ?, ?) \
     ON CONFLICT(user_id, kind, target_id) DO UPDATE SET \
         reason = COALESCE(excluded.reason, user_hidden_items.reason)";

/// List query aliasing `CAST(target_id AS TEXT)` to `target_id_text` so `ORDER BY ... target_id DESC`
/// sorts the integer `target_id` column numerically rather than lexically.
pub(crate) const LIST_HIDDEN_SELECT_PREFIX: &str =
    "SELECT kind, CAST(target_id AS TEXT) AS target_id_text, reason, created_at \
     FROM user_hidden_items WHERE user_id = ?";

/// Composite `(created_at, kind, target_id)` keyset predicate matching
/// `ORDER BY created_at DESC, kind ASC, target_id DESC`.
pub(crate) const COMPOSITE_CURSOR_WHERE_SQL: &str =
    " AND (created_at < ? OR (created_at = ? AND (kind > ? OR (kind = ? AND target_id < CAST(? AS INTEGER)))))";

#[derive(Debug, Deserialize)]
pub struct HiddenStatusQuery {
    #[serde(default)]
    pub items: String,
}

#[derive(Debug, Serialize)]
struct HiddenStatusResp {
    hidden: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct HiddenListQuery {
    #[serde(default, deserialize_with = "empty_as_none")]
    pub kind: Option<String>,
    #[serde(default, deserialize_with = "empty_as_none")]
    pub limit: Option<u32>,
    #[serde(default, deserialize_with = "empty_as_none")]
    pub cursor: Option<String>,
}

/// Decoded pagination cursor for `GET /user/api/hidden`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HiddenCursor {
    /// Composite cursor `"<created_at>:<kind>:<target_id>"`.
    Composite {
        created_at: i64,
        kind: &'static str,
        target_id: i64,
    },
    /// Backwards-compatible legacy cursor containing only a plain integer `created_at`.
    LegacyCreatedAt(i64),
}

pub(crate) fn format_hidden_cursor(row: &HiddenRow) -> String {
    format!("{}:{}:{}", row.created_at, row.kind, row.target_id)
}

pub(crate) fn parse_hidden_cursor(raw: &str) -> Result<HiddenCursor, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("invalid cursor");
    }
    if trimmed.contains(':') {
        let mut parts = trimmed.split(':');
        let (Some(ts_raw), Some(kind_raw), Some(id_raw), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err("invalid cursor");
        };
        let created_at = ts_raw.parse::<i64>().map_err(|_| "invalid cursor")?;
        let kind = match kind_raw {
            "post" => "post",
            "image" => "image",
            "video" => "video",
            _ => return Err("invalid cursor"),
        };
        let target_id = id_raw.parse::<i64>().map_err(|_| "invalid cursor")?;
        Ok(HiddenCursor::Composite {
            created_at,
            kind,
            target_id,
        })
    } else {
        let created_at = trimmed.parse::<i64>().map_err(|_| "invalid cursor")?;
        Ok(HiddenCursor::LegacyCreatedAt(created_at))
    }
}

pub(crate) fn validate_target_id(target_id: i64) -> Result<(), &'static str> {
    if target_id <= 0 {
        return Err("invalid target_id");
    }
    Ok(())
}

fn empty_as_none<'de, D, T>(de: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: std::str::FromStr,
    T::Err: std::fmt::Display,
{
    match Option::<String>::deserialize(de)?.as_deref() {
        None | Some("") => Ok(None),
        Some(s) => s.parse().map(Some).map_err(serde::de::Error::custom),
    }
}

fn err(status: StatusCode, msg: &str) -> Response {
    (
        status,
        [(header::CACHE_CONTROL, "private, no-store")],
        Json(ApiError { error: msg.into() }),
    )
        .into_response()
}

fn ok_json<T: Serialize>(body: T) -> Response {
    ([(header::CACHE_CONTROL, "private, no-store")], Json(body)).into_response()
}

fn db_err(e: worker::Error) -> Response {
    worker::console_error!("hidden: db error: {e:?}");
    err(StatusCode::INTERNAL_SERVER_ERROR, "database error")
}

fn check_kind(kind: &str) -> Result<(), Response> {
    valid_like_kind(kind)
        .then_some(())
        .ok_or_else(|| err(StatusCode::BAD_REQUEST, "invalid kind"))
}

/// Validates a single non-empty `USER_CSRF_HEADER` (`x-csrf-token`) header value.
/// Rejects missing, empty, or duplicated headers fail-closed.
pub(crate) fn has_valid_csrf_header(headers: &HeaderMap) -> bool {
    let mut vals = headers.get_all(site_access::USER_CSRF_HEADER).iter();
    let Some(first) = vals.next() else {
        return false;
    };
    if vals.next().is_some() {
        return false;
    }
    first
        .to_str()
        .ok()
        .map(str::trim)
        .is_some_and(|v| !v.is_empty())
}

/// Pure, host-testable mutation CSRF guard checking both same-origin (`Origin` /
/// `Sec-Fetch-Site`) and `site_access::USER_CSRF_HEADER`.
pub(crate) fn check_mutation_csrf(
    headers: &HeaderMap,
    domain: &str,
    public_origin: Option<&str>,
) -> Result<(), &'static str> {
    if !auth::same_origin(headers, domain, public_origin) {
        return Err("cross-origin request rejected");
    }
    if !has_valid_csrf_header(headers) {
        return Err("missing csrf header");
    }
    Ok(())
}

fn require_mutation_csrf(st: &AppState, headers: &HeaderMap) -> Result<(), Response> {
    check_mutation_csrf(headers, &st.siwe_domain, Some(st.public_origin()))
        .map_err(|msg| err(StatusCode::FORBIDDEN, msg))
}

/// Trim and validate an optional user-supplied hide reason/note.
pub(crate) fn normalize_reason(raw: Option<&str>) -> Result<Option<String>, &'static str> {
    let Some(text) = raw else {
        return Ok(None);
    };
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().any(|c| c.is_control() && c != '\n' && c != '\t') {
        return Err("invalid characters in reason");
    }
    if trimmed.chars().count() > MAX_REASON_CHARS {
        return Err("reason too long (max 200 characters)");
    }
    Ok(Some(trimmed.to_string()))
}

/// Parse, filter, and deduplicate comma-separated `kind:id` pairs for batch status lookup.
/// Mirrors `likes::parse_status_items` (capped at 100 unique pairs / 200 raw segments).
pub(crate) fn parse_status_items(
    raw: &str,
) -> Result<BTreeMap<&'static str, Vec<i64>>, &'static str> {
    let mut seen: HashSet<(&'static str, i64)> = HashSet::new();
    let mut grouped: BTreeMap<&'static str, Vec<i64>> = BTreeMap::new();
    let mut segments = 0usize;
    for pair in raw.split(',') {
        segments += 1;
        if segments > MAX_RAW_STATUS_SEGMENTS {
            return Err("too many items (max 100)");
        }
        let Some((kind_raw, id_raw)) = pair.split_once(':') else {
            continue;
        };
        let kind = match kind_raw.trim() {
            "post" => "post",
            "image" => "image",
            "video" => "video",
            _ => continue,
        };
        let Ok(id) = id_raw.trim().parse::<i64>() else {
            continue;
        };
        if seen.insert((kind, id)) {
            if seen.len() > MAX_STATUS_ITEMS {
                return Err("too many items (max 100)");
            }
            grouped.entry(kind).or_default().push(id);
        }
    }
    Ok(grouped)
}

/// Validate, cap (`<= 100`), deduplicate, and group items for `POST /user/api/hidden/bulk-remove`.
pub(crate) fn parse_bulk_remove_items(
    items: &[BulkUnhideItem],
) -> Result<(BTreeMap<&'static str, Vec<i64>>, usize), &'static str> {
    if items.len() > MAX_BULK_REMOVE_ITEMS {
        return Err("too many items (max 100)");
    }
    let mut seen: HashSet<(&'static str, i64)> = HashSet::new();
    let mut grouped: BTreeMap<&'static str, Vec<i64>> = BTreeMap::new();
    for item in items {
        let kind = match item.kind.trim() {
            "post" => "post",
            "image" => "image",
            "video" => "video",
            _ => return Err("invalid kind"),
        };
        if seen.insert((kind, item.target_id)) {
            grouped.entry(kind).or_default().push(item.target_id);
        }
    }
    Ok((grouped, seen.len()))
}

/// Given `limit + 1` rows fetched from D1 ordered by `created_at DESC, kind ASC, target_id DESC`,
/// truncate to `limit` and emit composite `next_cursor = Some("<created_at>:<kind>:<target_id>")`
/// strictly when another page exists.
pub(crate) fn paginate_hidden_rows(
    mut rows: Vec<HiddenRow>,
    limit: usize,
) -> (Vec<HiddenRow>, Option<String>) {
    if rows.len() > limit {
        rows.truncate(limit);
        let next = rows.last().map(format_hidden_cursor);
        (rows, next)
    } else {
        (rows, None)
    }
}

#[worker::send]
pub async fn hide(
    State(st): State<AppState>,
    headers: HeaderMap,
    cookies: Cookies,
    Json(req): Json<HideReq>,
) -> Response {
    if let Err(r) = require_mutation_csrf(&st, &headers) {
        return r;
    }
    let active = match identity::require_revocable_v2_session(&st, &cookies).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    if let Err(r) = check_kind(&req.kind) {
        return r;
    }
    if let Err(msg) = validate_target_id(req.target_id) {
        return err(StatusCode::BAD_REQUEST, msg);
    }
    let reason = match normalize_reason(req.reason.as_deref()) {
        Ok(r) => r,
        Err(msg) => return err(StatusCode::BAD_REQUEST, msg),
    };
    let reason_js: JsValue = reason.as_deref().map_or(JsValue::NULL, Into::into);
    let now = session::now_secs();

    let res = async {
        st.env
            .d1(crate::D1_BINDING)?
            .prepare(HIDE_UPSERT_SQL)
            .bind(&[
                active.user_id.into(),
                req.kind.into(),
                req.target_id.to_string().into(),
                reason_js,
                (now as f64).into(),
            ])?
            .run()
            .await
    }
    .await;

    match res {
        Ok(_) => ok_json(HiddenResp { hidden: true }),
        Err(e) => db_err(e),
    }
}

#[worker::send]
pub async fn unhide(
    State(st): State<AppState>,
    headers: HeaderMap,
    cookies: Cookies,
    Json(req): Json<UnhideReq>,
) -> Response {
    if let Err(r) = require_mutation_csrf(&st, &headers) {
        return r;
    }
    let active = match identity::require_revocable_v2_session(&st, &cookies).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    if let Err(r) = check_kind(&req.kind) {
        return r;
    }

    let res = async {
        st.env
            .d1(crate::D1_BINDING)?
            .prepare(
                "DELETE FROM user_hidden_items \
                 WHERE user_id = ? AND kind = ? AND target_id = CAST(? AS INTEGER)",
            )
            .bind(&[
                active.user_id.into(),
                req.kind.into(),
                req.target_id.to_string().into(),
            ])?
            .run()
            .await
    }
    .await;

    match res {
        Ok(_) => ok_json(HiddenResp { hidden: false }),
        Err(e) => db_err(e),
    }
}

#[worker::send]
pub async fn status_batch(
    State(st): State<AppState>,
    cookies: Cookies,
    Query(q): Query<HiddenStatusQuery>,
) -> Response {
    let active = match identity::require_revocable_v2_session(&st, &cookies).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let grouped = match parse_status_items(&q.items) {
        Ok(g) => g,
        Err(msg) => return err(StatusCode::BAD_REQUEST, msg),
    };
    if grouped.is_empty() {
        return ok_json(HiddenStatusResp { hidden: Vec::new() });
    }

    #[derive(Deserialize)]
    struct Row {
        kind: String,
        target_id: String,
    }

    let res = async {
        let db = st.env.d1(crate::D1_BINDING)?;
        let mut stmts = Vec::new();
        for (kind, ids) in grouped {
            for chunk in ids.chunks(D1_IN_CHUNK_SIZE) {
                let placeholders = vec!["CAST(? AS INTEGER)"; chunk.len()].join(",");
                let sql = format!(
                    "SELECT kind, CAST(target_id AS TEXT) AS target_id FROM user_hidden_items \
                     WHERE user_id = ? AND kind = ? AND target_id IN ({placeholders})"
                );
                let mut binds: Vec<JsValue> = Vec::with_capacity(2 + chunk.len());
                binds.push(active.user_id.as_str().into());
                binds.push(kind.into());
                for &id in chunk {
                    binds.push(id.to_string().into());
                }
                stmts.push(db.prepare(sql).bind(&binds)?);
            }
        }
        let mut hidden = Vec::new();
        for result in db.batch(stmts).await? {
            for row in result.results::<Row>()? {
                hidden.push(format!("{}:{}", row.kind, row.target_id));
            }
        }
        Ok::<Vec<String>, worker::Error>(hidden)
    }
    .await;

    match res {
        Ok(hidden) => ok_json(HiddenStatusResp { hidden }),
        Err(e) => db_err(e),
    }
}

#[worker::send]
pub async fn list(
    State(st): State<AppState>,
    cookies: Cookies,
    Query(q): Query<HiddenListQuery>,
) -> Response {
    let active = match identity::require_revocable_v2_session(&st, &cookies).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    if let Some(kind) = &q.kind
        && let Err(r) = check_kind(kind)
    {
        return r;
    }
    let cursor = match q.cursor.as_deref() {
        Some(raw) => match parse_hidden_cursor(raw) {
            Ok(c) => Some(c),
            Err(msg) => return err(StatusCode::BAD_REQUEST, msg),
        },
        None => None,
    };
    let limit = q
        .limit
        .unwrap_or(DEFAULT_LIST_LIMIT)
        .clamp(1, MAX_LIST_LIMIT);
    let fetch_limit = limit.saturating_add(1);

    #[derive(Deserialize)]
    struct CountRow {
        total: i64,
    }

    #[derive(Deserialize)]
    struct ListRow {
        kind: String,
        target_id_text: String,
        #[serde(default)]
        reason: Option<String>,
        created_at: i64,
    }

    let mut count_sql = String::from(
        "SELECT COUNT(*) AS total FROM user_hidden_items WHERE user_id = ?",
    );
    let mut count_binds: Vec<JsValue> = vec![active.user_id.as_str().into()];

    let mut list_sql = String::from(LIST_HIDDEN_SELECT_PREFIX);
    let mut list_binds: Vec<JsValue> = vec![active.user_id.as_str().into()];

    if let Some(kind) = q.kind {
        count_sql.push_str(" AND kind = ?");
        count_binds.push(kind.as_str().into());
        list_sql.push_str(" AND kind = ?");
        list_binds.push(kind.into());
    }
    if let Some(cursor) = cursor {
        match cursor {
            HiddenCursor::Composite {
                created_at,
                kind,
                target_id,
            } => {
                list_sql.push_str(COMPOSITE_CURSOR_WHERE_SQL);
                list_binds.push((created_at as f64).into());
                list_binds.push((created_at as f64).into());
                list_binds.push(kind.into());
                list_binds.push(kind.into());
                list_binds.push(target_id.to_string().into());
            }
            HiddenCursor::LegacyCreatedAt(ts) => {
                list_sql.push_str(" AND created_at < ?");
                list_binds.push((ts as f64).into());
            }
        }
    }
    list_sql.push_str(" ORDER BY created_at DESC, kind ASC, target_id DESC LIMIT ?");
    list_binds.push((fetch_limit as f64).into());

    let res = async {
        let db = st.env.d1(crate::D1_BINDING)?;
        let count_stmt = db.prepare(count_sql).bind(&count_binds)?;
        let list_stmt = db.prepare(list_sql).bind(&list_binds)?;
        let mut results = db.batch(vec![count_stmt, list_stmt]).await?;
        let mut iter = results.drain(..);
        let total = iter
            .next()
            .map(|r| r.results::<CountRow>())
            .transpose()?
            .and_then(|rows| rows.into_iter().next())
            .map_or(0, |r| r.total.max(0));
        let raw_rows = iter
            .next()
            .map(|r| r.results::<ListRow>())
            .transpose()?
            .unwrap_or_default();

        let mut items = Vec::with_capacity(raw_rows.len());
        for r in raw_rows {
            let target_id = r
                .target_id_text
                .parse::<i64>()
                .map_err(|e| worker::Error::RustError(format!("invalid target_id: {e}")))?;
            items.push(HiddenRow {
                kind: r.kind,
                target_id,
                reason: r.reason.filter(|s| !s.trim().is_empty()),
                created_at: r.created_at,
            });
        }
        Ok::<(Vec<HiddenRow>, i64), worker::Error>((items, total))
    }
    .await;

    match res {
        Ok((rows, total)) => {
            let (items, next_cursor) = paginate_hidden_rows(rows, limit as usize);
            ok_json(HiddenListResp {
                items,
                next_cursor,
                total,
            })
        }
        Err(e) => db_err(e),
    }
}

#[worker::send]
pub async fn bulk_remove(
    State(st): State<AppState>,
    headers: HeaderMap,
    cookies: Cookies,
    Json(req): Json<BulkUnhideReq>,
) -> Response {
    if let Err(r) = require_mutation_csrf(&st, &headers) {
        return r;
    }
    let active = match identity::require_revocable_v2_session(&st, &cookies).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let (grouped, unique_count) = match parse_bulk_remove_items(&req.items) {
        Ok(v) => v,
        Err(msg) => return err(StatusCode::BAD_REQUEST, msg),
    };
    if grouped.is_empty() {
        return ok_json(BulkUnhideResp { removed: 0 });
    }

    let res = async {
        let db = st.env.d1(crate::D1_BINDING)?;
        let mut stmts = Vec::new();
        for (kind, ids) in grouped {
            for chunk in ids.chunks(D1_IN_CHUNK_SIZE) {
                let placeholders = vec!["CAST(? AS INTEGER)"; chunk.len()].join(",");
                let sql = format!(
                    "DELETE FROM user_hidden_items \
                     WHERE user_id = ? AND kind = ? AND target_id IN ({placeholders})"
                );
                let mut binds: Vec<JsValue> = Vec::with_capacity(2 + chunk.len());
                binds.push(active.user_id.as_str().into());
                binds.push(kind.into());
                for &id in chunk {
                    binds.push(id.to_string().into());
                }
                stmts.push(db.prepare(sql).bind(&binds)?);
            }
        }
        let batch_results = db.batch(stmts).await?;
        let mut changed_total = 0usize;
        let mut any_meta_changes = false;
        for result in batch_results {
            if let Ok(Some(meta)) = result.meta()
                && let Some(changes) = meta.changes
            {
                any_meta_changes = true;
                changed_total = changed_total.saturating_add(changes.max(0) as usize);
            }
        }
        Ok::<usize, worker::Error>(if any_meta_changes {
            changed_total
        } else {
            unique_count
        })
    }
    .await;

    match res {
        Ok(removed) => ok_json(BulkUnhideResp { removed }),
        Err(e) => db_err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn row_kind(kind: &str, id: i64, created_at: i64) -> HiddenRow {
        HiddenRow {
            kind: kind.into(),
            target_id: id,
            reason: None,
            created_at,
        }
    }

    fn row(id: i64, created_at: i64) -> HiddenRow {
        row_kind("image", id, created_at)
    }

    fn matches_cursor(r: &HiddenRow, cursor: &HiddenCursor) -> bool {
        match *cursor {
            HiddenCursor::Composite {
                created_at,
                kind,
                target_id,
            } => {
                r.created_at < created_at
                    || (r.created_at == created_at
                        && (r.kind.as_str() > kind
                            || (r.kind.as_str() == kind && r.target_id < target_id)))
            }
            HiddenCursor::LegacyCreatedAt(ts) => r.created_at < ts,
        }
    }

    #[test]
    fn empty_list_query_params_decode_as_none() {
        let q: HiddenListQuery =
            serde_json::from_str(r#"{"kind":"","limit":"","cursor":""}"#).unwrap();
        assert!(q.kind.is_none() && q.limit.is_none() && q.cursor.is_none());

        let q: HiddenListQuery = serde_json::from_str(
            r#"{"kind":"post","limit":"24","cursor":"1700000100:post:42"}"#,
        )
        .unwrap();
        assert_eq!(q.kind.as_deref(), Some("post"));
        assert_eq!(q.limit, Some(24));
        assert_eq!(q.cursor.as_deref(), Some("1700000100:post:42"));

        let legacy_q: HiddenListQuery =
            serde_json::from_str(r#"{"cursor":"1700000100"}"#).unwrap();
        assert_eq!(legacy_q.cursor.as_deref(), Some("1700000100"));
    }

    #[test]
    fn parse_hidden_cursor_accepts_composite_and_legacy_and_rejects_malformed() {
        assert_eq!(
            parse_hidden_cursor("1700000100:image:42").unwrap(),
            HiddenCursor::Composite {
                created_at: 1_700_000_100,
                kind: "image",
                target_id: 42,
            }
        );
        assert_eq!(
            parse_hidden_cursor("1700000100:post:9").unwrap(),
            HiddenCursor::Composite {
                created_at: 1_700_000_100,
                kind: "post",
                target_id: 9,
            }
        );
        assert_eq!(
            parse_hidden_cursor("1700000100").unwrap(),
            HiddenCursor::LegacyCreatedAt(1_700_000_100)
        );

        assert!(parse_hidden_cursor("").is_err());
        assert!(parse_hidden_cursor("   ").is_err());
        assert!(parse_hidden_cursor("not-a-cursor").is_err());
        assert!(parse_hidden_cursor("1700000100:album:42").is_err());
        assert!(parse_hidden_cursor("1700000100:image").is_err());
        assert!(parse_hidden_cursor("1700000100:image:42:extra").is_err());
        assert!(parse_hidden_cursor("1700000100:image:nan").is_err());
    }

    #[test]
    fn parse_status_items_dedupes_filters_and_enforces_caps() {
        let grouped = parse_status_items(
            "post:12, image:34, post:12, bad:1, image:nan, video:9, video:9, post: 18",
        )
        .unwrap();
        assert_eq!(grouped.get("post").map(Vec::as_slice), Some(&[12, 18][..]));
        assert_eq!(grouped.get("image").map(Vec::as_slice), Some(&[34][..]));
        assert_eq!(grouped.get("video").map(Vec::as_slice), Some(&[9][..]));

        let exact_cap: String = (0..100)
            .map(|i| format!("image:{i}"))
            .collect::<Vec<_>>()
            .join(",");
        assert_eq!(
            parse_status_items(&exact_cap)
                .unwrap()
                .get("image")
                .map(Vec::len),
            Some(100)
        );

        // Duplicates beyond 100 raw entries stay allowed when <= 100 unique and <= 200 segments
        let deduped_ok = format!("{exact_cap},image:0,image:1");
        assert_eq!(
            parse_status_items(&deduped_ok)
                .unwrap()
                .get("image")
                .map(Vec::len),
            Some(100)
        );

        let over_cap: String = (0..101)
            .map(|i| format!("image:{i}"))
            .collect::<Vec<_>>()
            .join(",");
        assert!(parse_status_items(&over_cap).is_err());

        let too_many_segments = vec!["bad"; 201].join(",");
        assert!(parse_status_items(&too_many_segments).is_err());
    }

    #[test]
    fn parse_bulk_remove_items_validates_dedupes_and_caps_at_100() {
        let items = vec![
            BulkUnhideItem {
                kind: "post".into(),
                target_id: 10,
            },
            BulkUnhideItem {
                kind: "post".into(),
                target_id: 10,
            },
            BulkUnhideItem {
                kind: "video".into(),
                target_id: 7,
            },
            BulkUnhideItem {
                kind: "image".into(),
                target_id: 42,
            },
        ];
        let (grouped, unique) = parse_bulk_remove_items(&items).unwrap();
        assert_eq!(unique, 3);
        assert_eq!(grouped.get("post").map(Vec::as_slice), Some(&[10][..]));
        assert_eq!(grouped.get("video").map(Vec::as_slice), Some(&[7][..]));
        assert_eq!(grouped.get("image").map(Vec::as_slice), Some(&[42][..]));

        let bad = vec![BulkUnhideItem {
            kind: "album".into(),
            target_id: 1,
        }];
        assert!(parse_bulk_remove_items(&bad).is_err());

        let over: Vec<BulkUnhideItem> = (0..101)
            .map(|i| BulkUnhideItem {
                kind: "image".into(),
                target_id: i,
            })
            .collect();
        assert!(parse_bulk_remove_items(&over).is_err());
    }

    #[test]
    fn paginate_hidden_rows_emits_cursor_only_when_more_rows_exist() {
        // Exact page size (no lookahead extra row) -> no next_cursor
        let (items, next) = paginate_hidden_rows(vec![row(1, 30), row(2, 20), row(3, 10)], 3);
        assert_eq!(items.len(), 3);
        assert_eq!(next, None);

        // Lookahead returned limit + 1 -> truncates to limit and returns composite cursor
        let (items, next) =
            paginate_hidden_rows(vec![row(1, 40), row(2, 30), row(3, 20), row(4, 10)], 3);
        assert_eq!(items.len(), 3);
        assert_eq!(items[2].target_id, 3);
        assert_eq!(next.as_deref(), Some("20:image:3"));

        // Empty list
        let (items, next) = paginate_hidden_rows(vec![], 48);
        assert!(items.is_empty());
        assert_eq!(next, None);
    }

    #[test]
    fn composite_keyset_pagination_preserves_same_second_rows_and_numeric_id_order() {
        // Guard SQL against aliasing `CAST(target_id AS TEXT) AS target_id` (lexical sort bug).
        assert!(LIST_HIDDEN_SELECT_PREFIX.contains("CAST(target_id AS TEXT) AS target_id_text"));
        assert!(COMPOSITE_CURSOR_WHERE_SQL.contains("created_at = ?"));
        assert!(COMPOSITE_CURSOR_WHERE_SQL.contains("target_id < CAST(? AS INTEGER)"));

        // Build a dataset with multiple rows sharing the exact same Unix second (`1000`)
        // AND numeric target_ids that diverge under lexical sorting (`100`, `10`, `9`, `2`).
        let mut all = vec![
            row_kind("image", 2, 1000),
            row_kind("image", 9, 1000),
            row_kind("image", 10, 1000),
            row_kind("image", 100, 1000),
            row_kind("post", 10, 1000),
            row_kind("post", 9, 1000),
            row_kind("video", 5, 1000),
            row_kind("image", 50, 999),
        ];
        // Canonical SQL order: `ORDER BY created_at DESC, kind ASC, target_id DESC` (numeric!).
        all.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| a.kind.cmp(&b.kind))
                .then_with(|| b.target_id.cmp(&a.target_id))
        });
        assert_eq!(
            all.iter().map(|r| (r.kind.as_str(), r.target_id)).collect::<Vec<_>>(),
            vec![
                ("image", 100),
                ("image", 10),
                ("image", 9),
                ("image", 2),
                ("post", 10),
                ("post", 9),
                ("video", 5),
                ("image", 50),
            ]
        );

        // Walk 2 items per page across the entire dataset using composite cursors:
        // zero rows skipped, zero duplicates, exact order preserved!
        let mut collected = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..10 {
            let parsed = cursor.as_deref().map(|c| parse_hidden_cursor(c).unwrap());
            let page_raw: Vec<HiddenRow> = all
                .iter()
                .filter(|r| parsed.as_ref().is_none_or(|c| matches_cursor(r, c)))
                .take(3) // limit + 1 lookahead
                .cloned()
                .collect();
            let (page, next) = paginate_hidden_rows(page_raw, 2);
            collected.extend(page);
            cursor = next;
            if cursor.is_none() {
                break;
            }
        }
        assert_eq!(collected, all);
    }

    #[test]
    fn hide_upsert_sql_preserves_created_at_and_existing_reason_and_rejects_nonpositive_ids() {
        assert!(!HIDE_UPSERT_SQL.contains("INSERT OR REPLACE"));
        assert!(HIDE_UPSERT_SQL.contains("ON CONFLICT(user_id, kind, target_id) DO UPDATE"));
        assert!(HIDE_UPSERT_SQL.contains("COALESCE(excluded.reason, user_hidden_items.reason)"));
        assert!(!HIDE_UPSERT_SQL.contains("created_at = excluded.created_at"));

        assert!(validate_target_id(1).is_ok());
        assert!(validate_target_id(i64::MAX).is_ok());
        assert!(validate_target_id(0).is_err());
        assert!(validate_target_id(-42).is_err());
    }

    #[test]
    fn mutation_csrf_requires_both_same_origin_and_user_csrf_header() {
        // Valid same-origin + x-csrf-token passes
        let mut ok = HeaderMap::new();
        ok.insert("origin", HeaderValue::from_static("https://gallery.example.com"));
        ok.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
        ok.insert(site_access::USER_CSRF_HEADER, HeaderValue::from_static("1"));
        assert!(check_mutation_csrf(&ok, "gallery.example.com", Some("https://gallery.example.com")).is_ok());

        // Same-origin WITHOUT x-csrf-token is rejected fail-closed
        let mut no_csrf = HeaderMap::new();
        no_csrf.insert("origin", HeaderValue::from_static("https://gallery.example.com"));
        no_csrf.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
        assert!(check_mutation_csrf(&no_csrf, "gallery.example.com", None).is_err());

        // Blank x-csrf-token is rejected
        let mut blank_csrf = no_csrf.clone();
        blank_csrf.insert(site_access::USER_CSRF_HEADER, HeaderValue::from_static("   "));
        assert!(check_mutation_csrf(&blank_csrf, "gallery.example.com", None).is_err());

        // Duplicate x-csrf-token is rejected fail-closed
        let mut dup_csrf = ok.clone();
        dup_csrf.append(site_access::USER_CSRF_HEADER, HeaderValue::from_static("2"));
        assert!(check_mutation_csrf(&dup_csrf, "gallery.example.com", None).is_err());

        // Cross-origin WITH x-csrf-token is rejected
        let mut cross = HeaderMap::new();
        cross.insert("origin", HeaderValue::from_static("https://evil.example.com"));
        cross.insert(site_access::USER_CSRF_HEADER, HeaderValue::from_static("1"));
        assert!(check_mutation_csrf(&cross, "gallery.example.com", None).is_err());
    }

    #[test]
    fn normalize_reason_trims_validates_and_caps() {
        assert_eq!(normalize_reason(None).unwrap(), None);
        assert_eq!(normalize_reason(Some("   ")).unwrap(), None);
        assert_eq!(
            normalize_reason(Some("  Not my style  ")).unwrap(),
            Some("Not my style".to_string())
        );
        assert!(normalize_reason(Some(&"x".repeat(MAX_REASON_CHARS))).is_ok());
        assert!(normalize_reason(Some(&"x".repeat(MAX_REASON_CHARS + 1))).is_err());
        assert!(normalize_reason(Some("bad\0control")).is_err());
    }
}
