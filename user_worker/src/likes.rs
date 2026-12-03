//! Like/Favorite API over D1 (`likes` table), authenticated via revocable `v2` sessions.
//!
//! Migrated legacy wallet users keep `user_id == legacy_address`, preserving 100% of
//! existing `likes` rows without losing a single favorite!

use std::collections::{BTreeMap, HashSet};

use axum::{
    Json,
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use tower_cookies::Cookies;
use wasm_bindgen::JsValue;

use crate::{
    AppState, auth, identity, session,
    types::{ApiError, LikeReq, LikeRow, LikedResp, LikesResp, valid_like_kind},
};

const MAX_STATUS_ITEMS: usize = 100;
const MAX_RAW_STATUS_SEGMENTS: usize = 200;

#[derive(Debug, Deserialize)]
pub struct LikesStatusQuery {
    #[serde(default)]
    pub items: String,
}

#[derive(Debug, Serialize)]
struct LikesStatusResp {
    liked: Vec<String>,
}

fn parse_status_items(raw: &str) -> Result<BTreeMap<&'static str, Vec<i64>>, &'static str> {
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

/// List query aliasing `CAST(target_id AS TEXT)` to `target_id_text` so
/// `ORDER BY created_at DESC, kind ASC, target_id DESC` sorts the integer
/// `target_id` column numerically rather than lexically.
pub(crate) const LIST_LIKES_SELECT_PREFIX: &str =
    "SELECT kind, CAST(target_id AS TEXT) AS target_id_text, created_at \
     FROM likes WHERE address = ?";

/// Composite `(created_at, kind, target_id)` keyset predicate matching
/// `ORDER BY created_at DESC, kind ASC, target_id DESC`.
pub(crate) const COMPOSITE_CURSOR_WHERE_SQL: &str =
    " AND (created_at < ? OR (created_at = ? AND (kind > ? OR (kind = ? AND target_id < CAST(? AS INTEGER)))))";

#[derive(Debug, Deserialize)]
pub struct LikeQuery {
    pub kind: String,
    pub target_id: i64,
}

#[derive(Debug, Deserialize)]
pub struct LikesQuery {
    #[serde(default, deserialize_with = "empty_as_none")]
    pub kind: Option<String>,
    #[serde(default, deserialize_with = "empty_as_none")]
    pub limit: Option<u32>,
    #[serde(default, deserialize_with = "empty_as_none")]
    pub cursor: Option<String>,
}

/// Decoded pagination cursor for `GET /user/api/likes`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LikesCursor {
    /// Composite cursor `"<created_at>:<kind>:<target_id>"`.
    Composite {
        created_at: i64,
        kind: &'static str,
        target_id: i64,
    },
    /// Backwards-compatible legacy cursor containing only a plain integer `created_at`.
    LegacyCreatedAt(i64),
}

pub(crate) fn format_likes_cursor(row: &LikeRow) -> String {
    format!("{}:{}:{}", row.created_at, row.kind, row.target_id)
}

pub(crate) fn parse_likes_cursor(raw: &str) -> Result<LikesCursor, &'static str> {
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
        Ok(LikesCursor::Composite {
            created_at,
            kind,
            target_id,
        })
    } else {
        let created_at = trimmed.parse::<i64>().map_err(|_| "invalid cursor")?;
        Ok(LikesCursor::LegacyCreatedAt(created_at))
    }
}

/// Given `rows` fetched with `LIMIT (limit + 1)`, truncates to `limit` and emits
/// a composite `next_cursor` only when at least one more row exists.
pub(crate) fn paginate_likes_rows(
    mut rows: Vec<LikeRow>,
    limit: usize,
) -> (Vec<LikeRow>, Option<String>) {
    let has_more = rows.len() > limit;
    if has_more {
        rows.truncate(limit);
    }
    let next_cursor = if has_more {
        rows.last().map(format_likes_cursor)
    } else {
        None
    };
    (rows, next_cursor)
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
    (status, Json(ApiError { error: msg.into() })).into_response()
}

fn db_err(e: worker::Error) -> Response {
    worker::console_error!("likes: db error: {e:?}");
    err(StatusCode::INTERNAL_SERVER_ERROR, "database error")
}

fn check_kind(kind: &str) -> Result<(), Response> {
    valid_like_kind(kind)
        .then_some(())
        .ok_or_else(|| err(StatusCode::BAD_REQUEST, "invalid kind"))
}

#[worker::send]
pub async fn like(
    State(st): State<AppState>,
    headers: HeaderMap,
    cookies: Cookies,
    Json(req): Json<LikeReq>,
) -> Response {
    if let Err(r) = auth::require_same_origin(&st, &headers) {
        return r;
    }
    let active = match identity::require_active_session(&st, &cookies).await {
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
                "INSERT OR IGNORE INTO likes (address, kind, target_id, created_at) \
                 VALUES (?, ?, CAST(? AS INTEGER), ?)",
            )
            .bind(&[
                active.user_id.into(),
                req.kind.into(),
                req.target_id.to_string().into(),
                (session::now_secs() as f64).into(),
            ])?
            .run()
            .await
    }
    .await;
    match res {
        Ok(_) => Json(LikedResp { liked: true }).into_response(),
        Err(e) => db_err(e),
    }
}

#[worker::send]
pub async fn unlike(
    State(st): State<AppState>,
    headers: HeaderMap,
    cookies: Cookies,
    Json(req): Json<LikeReq>,
) -> Response {
    if let Err(r) = auth::require_same_origin(&st, &headers) {
        return r;
    }
    let active = match identity::require_active_session(&st, &cookies).await {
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
                "DELETE FROM likes WHERE address = ? AND kind = ? AND target_id = CAST(? AS INTEGER)",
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
        Ok(_) => Json(LikedResp { liked: false }).into_response(),
        Err(e) => db_err(e),
    }
}

#[worker::send]
pub async fn liked(
    State(st): State<AppState>,
    cookies: Cookies,
    Query(q): Query<LikeQuery>,
) -> Response {
    let active = match identity::require_active_session(&st, &cookies).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    if let Err(r) = check_kind(&q.kind) {
        return r;
    }

    let res = async {
        st.env
            .d1(crate::D1_BINDING)?
            .prepare(
                "SELECT 1 AS x FROM likes WHERE address = ? AND kind = ? AND target_id = CAST(? AS INTEGER)",
            )
            .bind(&[
                active.user_id.into(),
                q.kind.into(),
                q.target_id.to_string().into(),
            ])?
            .first::<i64>(Some("x"))
            .await
    }
    .await;
    match res {
        Ok(row) => Json(LikedResp {
            liked: row.is_some(),
        })
        .into_response(),
        Err(e) => db_err(e),
    }
}

#[worker::send]
pub async fn list(
    State(st): State<AppState>,
    cookies: Cookies,
    Query(q): Query<LikesQuery>,
) -> Response {
    let active = match identity::require_active_session(&st, &cookies).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    if let Some(kind) = &q.kind
        && let Err(r) = check_kind(kind)
    {
        return r;
    }
    let cursor = match q.cursor.as_deref() {
        Some(raw) => match parse_likes_cursor(raw) {
            Ok(c) => Some(c),
            Err(msg) => return err(StatusCode::BAD_REQUEST, msg),
        },
        None => None,
    };
    let limit = q.limit.unwrap_or(50).clamp(1, 100);
    let fetch_limit = limit.saturating_add(1);

    #[derive(Deserialize)]
    struct ListRow {
        kind: String,
        target_id_text: String,
        created_at: i64,
    }

    let mut sql = String::from(LIST_LIKES_SELECT_PREFIX);
    let mut binds: Vec<JsValue> = vec![active.user_id.into()];
    if let Some(kind) = q.kind {
        sql.push_str(" AND kind = ?");
        binds.push(kind.into());
    }
    if let Some(cursor) = cursor {
        match cursor {
            LikesCursor::Composite {
                created_at,
                kind,
                target_id,
            } => {
                sql.push_str(COMPOSITE_CURSOR_WHERE_SQL);
                binds.push((created_at as f64).into());
                binds.push((created_at as f64).into());
                binds.push(kind.into());
                binds.push(kind.into());
                binds.push(target_id.to_string().into());
            }
            LikesCursor::LegacyCreatedAt(ts) => {
                sql.push_str(" AND created_at < ?");
                binds.push((ts as f64).into());
            }
        }
    }
    sql.push_str(" ORDER BY created_at DESC, kind ASC, target_id DESC LIMIT ?");
    binds.push((fetch_limit as f64).into());

    let res = async {
        let rows = st
            .env
            .d1(crate::D1_BINDING)?
            .prepare(sql)
            .bind(&binds)?
            .all()
            .await?
            .results::<ListRow>()?;
        let mut items = Vec::with_capacity(rows.len());
        for r in rows {
            let target_id = r
                .target_id_text
                .parse::<i64>()
                .map_err(|e| worker::Error::RustError(format!("invalid target_id: {e}")))?;
            items.push(LikeRow {
                kind: r.kind,
                target_id,
                created_at: r.created_at,
            });
        }
        Ok::<Vec<LikeRow>, worker::Error>(items)
    }
    .await;
    match res {
        Ok(rows) => {
            let (items, next_cursor) = paginate_likes_rows(rows, limit as usize);
            Json(LikesResp { items, next_cursor }).into_response()
        }
        Err(e) => db_err(e),
    }
}

#[worker::send]
pub async fn status_batch(
    State(st): State<AppState>,
    cookies: Cookies,
    Query(q): Query<LikesStatusQuery>,
) -> Response {
    let active = match identity::require_active_session(&st, &cookies).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let grouped = match parse_status_items(&q.items) {
        Ok(g) => g,
        Err(msg) => return err(StatusCode::BAD_REQUEST, msg),
    };
    if grouped.is_empty() {
        return Json(LikesStatusResp { liked: Vec::new() }).into_response();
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
            for chunk in ids.chunks(45) {
                let placeholders = vec!["CAST(? AS INTEGER)"; chunk.len()].join(",");
                let sql = format!(
                    "SELECT kind, CAST(target_id AS TEXT) AS target_id FROM likes \
                     WHERE address = ? AND kind = ? AND target_id IN ({placeholders})"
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
        let mut liked = Vec::new();
        for result in db.batch(stmts).await? {
            for row in result.results::<Row>()? {
                liked.push(format!("{}:{}", row.kind, row.target_id));
            }
        }
        Ok::<Vec<String>, worker::Error>(liked)
    }
    .await;

    match res {
        Ok(liked) => Json(LikesStatusResp { liked }).into_response(),
        Err(e) => db_err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(kind: &str, target_id: i64, created_at: i64) -> LikeRow {
        LikeRow {
            kind: kind.into(),
            target_id,
            created_at,
        }
    }

    #[test]
    fn empty_query_params_are_none() {
        let q: LikesQuery = serde_json::from_str(r#"{"kind":"","limit":"","cursor":""}"#).unwrap();
        assert!(q.kind.is_none() && q.limit.is_none() && q.cursor.is_none());
        let q: LikesQuery =
            serde_json::from_str(r#"{"kind":"image","limit":"10","cursor":"99"}"#).unwrap();
        assert_eq!(q.kind.as_deref(), Some("image"));
        assert_eq!(q.limit, Some(10));
        assert_eq!(q.cursor.as_deref(), Some("99"));
        let q_comp: LikesQuery = serde_json::from_str(
            r#"{"kind":"post","limit":"2","cursor":"1700000000:image:42"}"#,
        )
        .unwrap();
        assert_eq!(q_comp.cursor.as_deref(), Some("1700000000:image:42"));
    }

    #[test]
    fn parse_likes_cursor_accepts_composite_and_legacy_and_rejects_malformed() {
        assert_eq!(
            parse_likes_cursor("1700000000:image:9007199254740993"),
            Ok(LikesCursor::Composite {
                created_at: 1_700_000_000,
                kind: "image",
                target_id: 9_007_199_254_740_993,
            })
        );
        assert_eq!(
            parse_likes_cursor("1700000000"),
            Ok(LikesCursor::LegacyCreatedAt(1_700_000_000))
        );
        for bad in ["", " ", "abc", "1700:bad:1", "1700:image:nan", "1700:image:1:extra"] {
            assert!(parse_likes_cursor(bad).is_err(), "expected error for {bad:?}");
        }
    }

    #[test]
    fn paginate_likes_rows_emits_composite_cursor_only_when_lookahead_exists() {
        let (items, cur) = paginate_likes_rows(vec![row("image", 10, 30), row("image", 9, 20)], 2);
        assert_eq!(items.len(), 2);
        assert_eq!(cur, None);

        let (items, cur) = paginate_likes_rows(
            vec![
                row("image", 10, 30),
                row("image", 9, 30),
                row("image", 8, 30),
            ],
            2,
        );
        assert_eq!(items.len(), 2);
        assert_eq!(cur.as_deref(), Some("30:image:9"));

        let (items, cur) = paginate_likes_rows(Vec::new(), 2);
        assert!(items.is_empty());
        assert_eq!(cur, None);
    }

    #[tokio::test]
    async fn composite_keyset_pagination_preserves_same_second_ties_and_numeric_ids() {
        use sqlx::Row as _;

        let mut db = crate::test_db::migrated_d1().await;
        let user = "usr:fav-user";
        let big_id = 9_007_199_254_740_993_i64;
        // 4 items liked within the exact same second (1000), plus 1 older item (999).
        for (kind, id, ts) in [
            ("image", 10_i64, 1000_i64),
            ("image", 2_i64, 1000_i64),
            ("image", big_id, 1000_i64),
            ("post", 5_i64, 1000_i64),
            ("video", 1_i64, 999_i64),
        ] {
            sqlx::query(
                "INSERT INTO likes (address, kind, target_id, created_at) VALUES (?1, ?2, ?3, ?4)",
            )
            .bind(user)
            .bind(kind)
            .bind(id)
            .bind(ts)
            .execute(&mut db)
            .await
            .unwrap();
        }

        let mut collected = Vec::new();
        let mut cursor: Option<String> = None;
        let page_size = 2usize;
        loop {
            let mut sql = String::from(LIST_LIKES_SELECT_PREFIX);
            let parsed = cursor.as_deref().map(|c| parse_likes_cursor(c).unwrap());
            if parsed.is_some() {
                sql.push_str(COMPOSITE_CURSOR_WHERE_SQL);
            }
            sql.push_str(" ORDER BY created_at DESC, kind ASC, target_id DESC LIMIT ?");

            let mut q = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(user);
            if let Some(LikesCursor::Composite {
                created_at,
                kind,
                target_id,
            }) = parsed
            {
                q = q
                    .bind(created_at)
                    .bind(created_at)
                    .bind(kind)
                    .bind(kind)
                    .bind(target_id.to_string());
            }
            let raw_rows = q
                .bind((page_size + 1) as i64)
                .fetch_all(&mut db)
                .await
                .unwrap();
            let rows: Vec<LikeRow> = raw_rows
                .into_iter()
                .map(|r| LikeRow {
                    kind: r.get("kind"),
                    target_id: r.get::<String, _>("target_id_text").parse().unwrap(),
                    created_at: r.get("created_at"),
                })
                .collect();
            let (page_items, next_cur) = paginate_likes_rows(rows, page_size);
            collected.extend(page_items);
            cursor = next_cur;
            if cursor.is_none() {
                break;
            }
        }

        assert_eq!(
            collected,
            vec![
                row("image", big_id, 1000),
                row("image", 10, 1000),
                row("image", 2, 1000),
                row("post", 5, 1000),
                row("video", 1, 999),
            ]
        );
    }

    #[test]
    fn parse_status_items_dedupes_filters_and_rejects_oversize() {
        let grouped =
            parse_status_items("post:12, image:34, post:12, bad:1, image:nan, video:9").unwrap();
        assert_eq!(grouped.get("post").map(Vec::as_slice), Some(&[12][..]));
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
        let over_cap: String = (0..101)
            .map(|i| format!("image:{i}"))
            .collect::<Vec<_>>()
            .join(",");
        assert!(parse_status_items(&over_cap).is_err());
        let garbage = vec!["bad"; 205].join(",");
        assert!(parse_status_items(&garbage).is_err());
    }
}
