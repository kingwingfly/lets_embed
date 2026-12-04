//! Public SEO endpoints: `/robots.txt`, `/sitemap.xml`, and chunked `/sitemap/{page}.xml`.
//!
//! - In Managed Mode, canonical origin is ALWAYS the pinned `PUBLIC_URL` (never `Host`/`X-Forwarded-Host`).
//! - Sitemaps ALWAYS run under the anonymous view (`sitemap_post_count_with_policy` /
//!   `sitemap_post_entries_with_policy`): non-bypassable hard-blocked (e.g. Extreme / Gore & Illegal)
//!   and unclassified covers are ALWAYS excluded when safety is enabled; bypassable covers (e.g.
//!   NSFW / Sensitive) stay indexed by title unless `policy.legal.noindex_restricted` is enabled.

use std::sync::Arc;

use app::{
    state::{AppState, RequestSafetyContext},
    util::resolve_origin_for_request,
};
use axum::{
    Extension,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};

/// Maximum post URLs per sitemap XML page (well below the 50,000 protocol limit).
pub const SITEMAP_PAGE_SIZE: i64 = 5_000;

fn resolve_origin(state: &AppState, headers: &HeaderMap) -> Option<String> {
    resolve_origin_for_request(state, headers)
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

fn parse_sitemap_page(raw: &str) -> Option<u32> {
    let num = raw.strip_suffix(".xml")?;
    if num.is_empty() || !num.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let page: u32 = num.parse().ok()?;
    (page >= 1).then_some(page)
}

fn render_urlset(
    origin: &str,
    include_home: bool,
    entries: &[search_engine::SitemapPostEntry],
) -> String {
    let base = xml_escape(origin);
    let mut xml = String::with_capacity(256 + entries.len() * 96);
    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    xml.push_str("<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n");
    if include_home {
        xml.push_str("  <url>\n");
        xml.push_str(&format!("    <loc>{base}/</loc>\n"));
        xml.push_str("    <changefreq>daily</changefreq>\n");
        xml.push_str("    <priority>1.0</priority>\n");
        xml.push_str("  </url>\n");
    }
    for entry in entries {
        xml.push_str("  <url>\n");
        xml.push_str(&format!(
            "    <loc>{base}/details/{}</loc>\n",
            entry.cover_image_id
        ));
        if let Some(lastmod) = entry.lastmod.as_deref()
            && !lastmod.is_empty()
        {
            xml.push_str(&format!("    <lastmod>{}</lastmod>\n", xml_escape(lastmod)));
        }
        xml.push_str("  </url>\n");
    }
    xml.push_str("</urlset>\n");
    xml
}

fn render_sitemap_index_for_buckets(origin: &str, buckets: &[u32]) -> String {
    let base = xml_escape(origin);
    let mut xml = String::with_capacity(256 + buckets.len() * 80);
    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    xml.push_str("<sitemapindex xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n");
    for &bucket in buckets {
        xml.push_str("  <sitemap>\n");
        xml.push_str(&format!("    <loc>{base}/sitemap/{bucket}.xml</loc>\n"));
        xml.push_str("  </sitemap>\n");
    }
    xml.push_str("</sitemapindex>\n");
    xml
}

/// `GET /robots.txt`
pub async fn robots_txt(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let mut body = String::from(
        "User-agent: *\n\
         Allow: /\n\
         Disallow: /user/\n\
         Disallow: /admin/\n\
         Disallow: /api/\n\
         Disallow: /media/\n",
    );
    if let Some(origin) = resolve_origin(&state, &headers) {
        body.push_str(&format!("\nSitemap: {origin}/sitemap.xml\n"));
    }
    (
        [
            (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=3600"),
        ],
        body,
    )
        .into_response()
}

/// `GET /sitemap.xml` — serves a single `<urlset>` when the catalog fits in one
/// `posts.id` bucket, or a `<sitemapindex>` referencing non-empty ID-range buckets
/// `/sitemap/{bucket}.xml` (newest first).
pub async fn sitemap_root(
    State(state): State<AppState>,
    ctx_ext: Option<Extension<RequestSafetyContext>>,
    headers: HeaderMap,
) -> Response {
    let policy = match ctx_ext {
        Some(Extension(c)) => c.policy,
        None if state.mode.is_managed() => {
            return (
                StatusCode::FORBIDDEN,
                [(header::CACHE_CONTROL, "private, no-store")],
                "Forbidden",
            )
                .into_response();
        }
        None => state.policy_store.current_standalone(),
    };
    let Some(origin) = resolve_origin(&state, &headers) else {
        return (StatusCode::BAD_REQUEST, "Unable to determine site origin").into_response();
    };
    let engine: Arc<search_engine::Engine> = state.engine.clone();
    // Discover non-empty `posts.id` buckets via an O(num_buckets) index-only jump-scan
    // on `posts_pkey` (zero `post_images`/`images`/`wd_tag_images` full-table scan).
    let mut buckets = match engine.sitemap_buckets(SITEMAP_PAGE_SIZE).await {
        Ok(list) => list,
        Err(e) => {
            tracing::error!("sitemap_buckets failed: {e}");
            return (StatusCode::INTERNAL_SERVER_ERROR, "Sitemap unavailable").into_response();
        }
    };

    let xml = if buckets.is_empty() {
        render_urlset(&origin, true, &[])
    } else if buckets.len() == 1 {
        let entries = match engine
            .sitemap_post_entries_for_bucket_with_policy(&policy, buckets[0], SITEMAP_PAGE_SIZE)
            .await
        {
            Ok(Some(list)) => list,
            Ok(None) => Vec::new(),
            Err(e) => {
                tracing::error!("sitemap_post_entries_for_bucket failed: {e}");
                return (StatusCode::INTERNAL_SERVER_ERROR, "Sitemap unavailable").into_response();
            }
        };
        render_urlset(&origin, true, &entries)
    } else {
        // Ensure `/sitemap/1.xml` (which carries the homepage `<loc>{origin}/</loc>`) is
        // always listed even if all rows in the first ID bucket were later deleted.
        if buckets.last() != Some(&1) {
            buckets.push(1);
        }
        render_sitemap_index_for_buckets(&origin, &buckets)
    };

    let etag = format!(
        "\"{}\"",
        &site_access::sha256_hex(xml.as_bytes())[..24]
    );
    if if_none_match_matches(&headers, &etag) {
        return (
            StatusCode::NOT_MODIFIED,
            [
                (header::ETAG, etag),
                (header::CACHE_CONTROL, "public, max-age=0, must-revalidate".to_string()),
            ],
        )
            .into_response();
    }

    (
        [
            (header::CONTENT_TYPE, "application/xml; charset=utf-8".to_string()),
            (header::ETAG, etag),
            (header::CACHE_CONTROL, "public, max-age=0, must-revalidate".to_string()),
        ],
        xml,
    )
        .into_response()
}

fn if_none_match_matches(headers: &HeaderMap, etag: &str) -> bool {
    headers
        .get_all(header::IF_NONE_MATCH)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|inm| {
            inm.split(',').any(|part| {
                let trimmed = part.trim();
                trimmed == "*" || trimmed.strip_prefix("W/").unwrap_or(trimmed) == etag
            })
        })
}
pub async fn sitemap_page(
    State(state): State<AppState>,
    ctx_ext: Option<Extension<RequestSafetyContext>>,
    Path(raw_page): Path<String>,
    headers: HeaderMap,
) -> Response {
    let policy = match ctx_ext {
        Some(Extension(c)) => c.policy,
        None if state.mode.is_managed() => {
            return (
                StatusCode::FORBIDDEN,
                [(header::CACHE_CONTROL, "private, no-store")],
                "Forbidden",
            )
                .into_response();
        }
        None => state.policy_store.current_standalone(),
    };
    let Some(page) = parse_sitemap_page(&raw_page) else {
        return (StatusCode::NOT_FOUND, "Not Found").into_response();
    };
    let Some(origin) = resolve_origin(&state, &headers) else {
        return (StatusCode::BAD_REQUEST, "Unable to determine site origin").into_response();
    };
    let engine: Arc<search_engine::Engine> = state.engine.clone();
    let entries = match engine
        .sitemap_post_entries_for_bucket_with_policy(&policy, page, SITEMAP_PAGE_SIZE)
        .await
    {
        Ok(Some(list)) => list,
        Ok(None) => return (StatusCode::NOT_FOUND, "Not Found").into_response(),
        Err(e) => {
            tracing::error!("sitemap_post_entries_for_bucket failed: {e}");
            return (StatusCode::INTERNAL_SERVER_ERROR, "Sitemap unavailable").into_response();
        }
    };
    let xml = render_urlset(&origin, page == 1, &entries);
    let etag = format!(
        "\"{}\"",
        &site_access::sha256_hex(xml.as_bytes())[..24]
    );
    if if_none_match_matches(&headers, &etag) {
        return (
            StatusCode::NOT_MODIFIED,
            [
                (header::ETAG, etag),
                (header::CACHE_CONTROL, "public, max-age=0, must-revalidate".to_string()),
            ],
        )
            .into_response();
    }
    (
        [
            (header::CONTENT_TYPE, "application/xml; charset=utf-8".to_string()),
            (header::ETAG, etag),
            (header::CACHE_CONTROL, "public, max-age=0, must-revalidate".to_string()),
        ],
        xml,
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::{
        if_none_match_matches, parse_sitemap_page, render_sitemap_index_for_buckets, render_urlset,
    };
    use axum::http::{HeaderMap, header};
    use search_engine::SitemapPostEntry;

    #[test]
    fn if_none_match_handles_multiple_headers_weak_tags_and_wildcard() {
        let mut h = HeaderMap::new();
        h.append(header::IF_NONE_MATCH, "\"other\"".parse().unwrap());
        h.append(header::IF_NONE_MATCH, "W/\"abc123\", \"def\"".parse().unwrap());
        assert!(if_none_match_matches(&h, "\"abc123\""));
        assert!(!if_none_match_matches(&h, "\"zzz\""));

        let mut star = HeaderMap::new();
        star.insert(header::IF_NONE_MATCH, "*".parse().unwrap());
        assert!(if_none_match_matches(&star, "\"anything\""));
    }

    #[test]
    fn parses_valid_sitemap_page_filenames_only() {
        assert_eq!(parse_sitemap_page("1.xml"), Some(1));
        assert_eq!(parse_sitemap_page("42.xml"), Some(42));
        assert_eq!(parse_sitemap_page("0.xml"), None);
        assert_eq!(parse_sitemap_page("-1.xml"), None);
        assert_eq!(parse_sitemap_page("1.txt"), None);
        assert_eq!(parse_sitemap_page("abc.xml"), None);
    }

    #[test]
    fn renders_valid_urlset_and_index_xml() {
        let entries = vec![SitemapPostEntry {
            cover_image_id: 42,
            lastmod: Some("2026-11-22".into()),
        }];
        let xml = render_urlset("https://lets-embed.louisfly.icu", true, &entries);
        assert!(xml.contains("<loc>https://lets-embed.louisfly.icu/</loc>"));
        assert!(xml.contains("<loc>https://lets-embed.louisfly.icu/details/42</loc>"));
        assert!(xml.contains("<lastmod>2026-11-22</lastmod>"));

        let index = render_sitemap_index_for_buckets("https://lets-embed.louisfly.icu", &[2, 1]);
        let pos2 = index
            .find("<loc>https://lets-embed.louisfly.icu/sitemap/2.xml</loc>")
            .expect("bucket 2");
        let pos1 = index
            .find("<loc>https://lets-embed.louisfly.icu/sitemap/1.xml</loc>")
            .expect("bucket 1");
        assert!(pos2 < pos1, "newest bucket should be listed first");
    }
}
