//! Host unit tests covering every security & Policy v3 invariant of `admin_dashboard_worker`:
//! - HKDF `SITE_SECRET` key derivation & explicit override precedence (`AdminAssertion`, `InternalApi`, `ProviderSecrets`)
//! - `AdminAssertion` v2 (`aa2.`) verification: valid, expired, wrong audience, mismatched email, wrong method,
//!   wrong path+query, wrong body hash, legacy `aa1.`, missing/duplicate headers
//! - Policy v3 validation: `Block + include_click` rejected, `require_age_18 + AgeVerificationPolicy::Off` rejected,
//!   unknown WD-Tagger tag rejected even inside `NOT` and `except_expr`, hundredths precision, limits
//! - Conservative `min_enforce_rev` & `grant_generation` bumps on scope edits vs cosmetic edits
//! - Catalog reference collection (`post_tag:` / `author:`) & per-field validation errors
//! - Two-phase `SitePolicyDO` exact `(revision, policy_digest)` ACK verification
//! - AES-256-GCM encryption/decryption, fresh nonces, AAD tampering rejection, key rotation, redacted Debug
//! - Strict Provider-Verified 18+, OIDC SSRF URL defense, CSRF verification, security headers, geo/access validation

use axum::http::{HeaderMap, HeaderValue, Uri, header};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use search_types::WD_VOCAB_DIGEST;
use site_access::{
    ADMIN_ASSERTION_AUDIENCE, ADMIN_ASSERTION_HEADER, ADMIN_ASSERTION_VERSION, ADMIN_CSRF_HEADER,
    ADMIN_HEADER, AdminAssertionClaims, AgeGateTrigger, AgeVerificationPolicy, AuthProviderId,
    AuthProviderPublicConfig, ContentPolicy, GeoPolicy, KeyDomain, LegalDocConfig,
    PlaceholderPreset, PolicyAction, PolicyBypass, PublicSitePolicy, SITE_POLICY_SCHEMA_VERSION,
    SimilarityDefaults, UnclassifiedMode, builtin_safety_presets, compute_next_min_enforce_rev,
    derive_domain_key_bytes, derive_domain_secret, sha256_hex, sign_admin_assertion,
};

use crate::{
    api::{
        AccountEntryResp, AccountsSummary, AdminBillingPrefsReq, AdminCreditMutationReq,
        AdminSessionRevokeReq, DoAdminInspectResp, DoStatusResp, PaymentRecordResp,
        ProviderUpdateItem, SaveAccessResp, SaveProvidersResp, SaveSafetyReq, SaveSafetyResp,
        format_token_amount, tx_explorer_url,
    },
    crypto::{CryptoError, KeyRing, SecretKey},
    do_client::verify_do_activation_ack,
    security::{
        ADMIN_CACHE_CONTROL, ADMIN_CSP, ADMIN_ROBOTS_TAG, AdminIdentity, apply_security_headers,
        canonical_request_target, map_admin_asset_path, require_admin_identity,
        resolve_admin_assertion_secret, resolve_internal_api_secret, validate_and_normalize_geo,
        validate_oidc_url, verify_admin_mutation, verify_admin_request,
    },
    settings::{
        AccessPolicy, ChainKind, LEGACY_UPGRADE_REQUIRED_MSG, SiteSettingsDocument,
        are_providers_unchanged, build_catalog_field_errors, compact_admin_safety_presets,
        decode_site_settings_document, ensure_v3_ready_for_non_safety_mutation,
        ensure_v3_ready_for_safety_mutation, is_access_unchanged, is_public_policy_unchanged,
        prepare_safety_update, valid_deposit_address, validate_provider_updates,
    },
};

fn sample_key_hex(byte: u8) -> String {
    hex::encode([byte; 32])
}

fn sample_key_b64(byte: u8) -> String {
    STANDARD.encode([byte; 32])
}

fn sample_policy(id: &str, action: PolicyAction, match_expr: &str, bypass: PolicyBypass) -> ContentPolicy {
    ContentPolicy {
        id: id.to_string(),
        grant_generation: 1,
        enabled: true,
        priority: 10,
        name: format!("Policy {id}"),
        preset: PlaceholderPreset::Custom,
        match_expr: match_expr.to_string(),
        except_expr: None,
        default_tag_min: 0.45,
        action,
        bypass,
    }
}

fn sample_safety_req(policies: Vec<ContentPolicy>) -> SaveSafetyReq {
    SaveSafetyReq {
        revision: 0,
        safety_enabled: true,
        policies,
        unclassified_mode: UnclassifiedMode::Placeholder,
        fixed_blur_enabled: false,
        age_policy: AgeVerificationPolicy::Off,
        age_gate_trigger: AgeGateTrigger::Off,
        similarity: SimilarityDefaults {
            dinov3_min: 0.0,
            siglip2_min: 0.0,
        },
        geo: GeoPolicy::default(),
        legal: LegalDocConfig::default(),
        confirm_policy_v3_migration: true,
    }
}

// ---------------------------------------------------------------------------
// 1. HKDF Master Secret (`SITE_SECRET`) Resolution & Explicit Overrides
// ---------------------------------------------------------------------------

#[test]
fn site_secret_hkdf_resolves_admin_internal_and_provider_keys_with_override_precedence() {
    let master = "super-high-entropy-site-secret-at-least-32-bytes-long!!";

    // AdminAssertion & InternalApi derive distinct 64-hex secrets from SITE_SECRET
    let admin_derived = resolve_admin_assertion_secret(None, Some(master)).expect("derive admin");
    let internal_derived = resolve_internal_api_secret(None, Some(master)).expect("derive internal");
    assert_eq!(
        admin_derived,
        derive_domain_secret(master, KeyDomain::AdminAssertion).into_bytes()
    );
    assert_eq!(
        internal_derived,
        derive_domain_secret(master, KeyDomain::InternalApi)
    );
    assert_ne!(admin_derived, internal_derived.as_bytes());

    // Explicit overrides take precedence over SITE_SECRET
    assert_eq!(
        resolve_admin_assertion_secret(Some(" explicit-admin-key "), Some(master)).unwrap(),
        b"explicit-admin-key"
    );
    assert_eq!(
        resolve_internal_api_secret(Some(" explicit-internal-key "), Some(master)).unwrap(),
        "explicit-internal-key"
    );

    // Missing both fails closed
    assert!(resolve_admin_assertion_secret(None, None).is_err());
    assert!(resolve_admin_assertion_secret(Some("  "), Some("")).is_err());
    assert!(resolve_internal_api_secret(None, None).is_err());

    // ProviderSecrets AES-256-GCM keyring derives from SITE_SECRET and honors overrides
    let ring_hkdf =
        KeyRing::from_resolved_env(None, None, Some(master), None, None, None).expect("hkdf ring");
    let expected_aes = derive_domain_key_bytes(master.as_bytes(), KeyDomain::ProviderSecrets);
    let direct_key = SecretKey::from_bytes(expected_aes);
    assert_eq!(ring_hkdf.current.kid(), direct_key.kid());
    assert!(!ring_hkdf.has_previous());

    // Explicit PROVIDER_SECRETS_KEY beats legacy SETTINGS_ENCRYPTION_KEY and SITE_SECRET
    let explicit_hex = sample_key_hex(0x66);
    let legacy_hex = sample_key_hex(0x55);
    let ring_override = KeyRing::from_resolved_env(
        Some(&format!("prov-v2:{explicit_hex}")),
        Some(&format!("legacy-v1:{legacy_hex}")),
        Some(master),
        None,
        Some(&format!("legacy-v1:{legacy_hex}")),
        None,
    )
    .expect("override ring");
    assert_eq!(ring_override.current.kid(), "prov-v2");
    assert_eq!(ring_override.previous.as_ref().unwrap().kid(), "legacy-v1");

    // Legacy SETTINGS_ENCRYPTION_KEY beats SITE_SECRET when PROVIDER_SECRETS_KEY is absent
    let ring_legacy = KeyRing::from_resolved_env(
        None,
        Some(&format!("legacy-v1:{legacy_hex}")),
        Some(master),
        None,
        None,
        Some(master),
    )
    .expect("legacy override ring");
    assert_eq!(ring_legacy.current.kid(), "legacy-v1");
    assert!(ring_legacy.has_previous());
    assert_eq!(ring_legacy.previous.as_ref().unwrap().kid(), direct_key.kid());

    // Missing all fails closed
    assert!(KeyRing::from_resolved_env(None, None, None, None, None, None).is_err());
}

// ---------------------------------------------------------------------------
// 2. AdminAssertion v2 (`aa2.`) Verification (All Rejection Vectors)
// ---------------------------------------------------------------------------

#[test]
fn admin_assertion_v2_verifies_valid_and_rejects_all_tampered_or_malformed_cases() {
    let secret = resolve_admin_assertion_secret(
        None,
        Some("test-master-site-secret-32-bytes-minimum!!"),
    )
    .unwrap();
    let now = 1_700_000_000u64;
    let body = br#"{"revision":3,"safety_enabled":true}"#;
    let method = "POST";
    let target = "/admin/api/safety?dry_run=0";

    let claims = AdminAssertionClaims {
        v: ADMIN_ASSERTION_VERSION,
        aud: ADMIN_ASSERTION_AUDIENCE.to_string(),
        email: "staff@example.com".to_string(),
        m: method.to_string(),
        p: target.to_string(),
        bh: sha256_hex(body),
        jti: "nonce_abcdef0123456789".to_string(),
        exp: now + 25,
    };
    let signed = sign_admin_assertion(&claims, &secret).expect("sign aa2");
    assert!(signed.starts_with("aa2."));

    let make_headers = |email: &str, tok: &str| {
        let mut h = HeaderMap::new();
        h.insert(ADMIN_HEADER, HeaderValue::from_str(email).unwrap());
        h.insert(ADMIN_ASSERTION_HEADER, HeaderValue::from_str(tok).unwrap());
        h
    };

    // 1. Valid request succeeds even when ctx.props binding is false (Cloudflare [assets] hop)
    let ok = verify_admin_request(
        false,
        Some(&secret),
        &make_headers("staff@example.com", &signed),
        method,
        target,
        body,
        now,
    )
    .expect("valid aa2 assertion");
    assert_eq!(
        ok.identity,
        AdminIdentity {
            email: "staff@example.com".to_string()
        }
    );
    assert_eq!(ok.jti.as_deref(), Some("nonce_abcdef0123456789"));
    assert_eq!(ok.exp, Some(now + 25));

    // 2. Expired token rejected (beyond clock skew)
    assert!(
        verify_admin_request(
            true,
            Some(&secret),
            &make_headers("staff@example.com", &signed),
            method,
            target,
            body,
            now + 60,
        )
        .is_none()
    );

    // 3. Wrong audience rejected
    let wrong_aud_claims = AdminAssertionClaims {
        aud: "wrong-audience".to_string(),
        ..claims.clone()
    };
    let wrong_aud_tok = sign_admin_assertion(&wrong_aud_claims, &secret).unwrap();
    assert!(
        verify_admin_request(
            true,
            Some(&secret),
            &make_headers("staff@example.com", &wrong_aud_tok),
            method,
            target,
            body,
            now,
        )
        .is_none()
    );

    // 4. Mismatched email header vs signed claims rejected
    assert!(
        verify_admin_request(
            true,
            Some(&secret),
            &make_headers("other@example.com", &signed),
            method,
            target,
            body,
            now,
        )
        .is_none()
    );

    // 5. Wrong HTTP method rejected
    assert!(
        verify_admin_request(
            true,
            Some(&secret),
            &make_headers("staff@example.com", &signed),
            "PUT",
            target,
            body,
            now,
        )
        .is_none()
    );

    // 6. Wrong canonical path or query rejected
    assert!(
        verify_admin_request(
            true,
            Some(&secret),
            &make_headers("staff@example.com", &signed),
            method,
            "/admin/api/safety?dry_run=1",
            body,
            now,
        )
        .is_none()
    );
    assert!(
        verify_admin_request(
            true,
            Some(&secret),
            &make_headers("staff@example.com", &signed),
            method,
            "/admin/api/providers",
            body,
            now,
        )
        .is_none()
    );

    // 7. Tampered body hash rejected
    assert!(
        verify_admin_request(
            true,
            Some(&secret),
            &make_headers("staff@example.com", &signed),
            method,
            target,
            br#"{"revision":3,"safety_enabled":false}"#,
            now,
        )
        .is_none()
    );

    // 8. Missing assertion header rejected
    let mut missing_tok = HeaderMap::new();
    missing_tok.insert(ADMIN_HEADER, HeaderValue::from_static("staff@example.com"));
    assert!(
        verify_admin_request(true, Some(&secret), &missing_tok, method, target, body, now)
            .is_none()
    );

    // 9. Duplicate assertion header or duplicate admin email header rejected
    let mut dup_tok = make_headers("staff@example.com", &signed);
    dup_tok.append(ADMIN_ASSERTION_HEADER, HeaderValue::from_str(&signed).unwrap());
    assert!(
        verify_admin_request(true, Some(&secret), &dup_tok, method, target, body, now).is_none()
    );

    let mut dup_email = make_headers("staff@example.com", &signed);
    dup_email.append(ADMIN_HEADER, HeaderValue::from_static("evil@example.com"));
    assert!(
        verify_admin_request(true, Some(&secret), &dup_email, method, target, body, now).is_none()
    );

    // 10. Legacy `aa1.` assertion rejected
    assert!(
        verify_admin_request(
            true,
            Some(&secret),
            &make_headers("staff@example.com", "aa1.e30.sig"),
            method,
            target,
            body,
            now,
        )
        .is_none()
    );

    // Canonical request target helper preserves exact path+query
    let uri: Uri = "/admin/api/accounts?page=2&plan=pro".parse().unwrap();
    assert_eq!(canonical_request_target(&uri), "/admin/api/accounts?page=2&plan=pro");
}

// ---------------------------------------------------------------------------
// 3. Policy v3 Validation, Conservative min_enforce_rev & grant_generation
// ---------------------------------------------------------------------------

#[test]
fn policy_v3_validation_enforces_codex_invariants_and_wd_vocab() {
    let base = PublicSitePolicy::fresh_bootstrap();

    // Built-in presets require age verification when `require_age_18` is enabled on R18/Sensitive,
    // and validate cleanly once AgeVerificationPolicy is enabled.
    let mut preset_req = sample_safety_req(builtin_safety_presets());
    assert!(
        prepare_safety_update(&base, &preset_req, 1).is_err(),
        "builtin presets require age_policy != Off because r18 & sensitive enable require_age_18"
    );
    preset_req.age_policy = AgeVerificationPolicy::SelfAttestation;
    let ok = prepare_safety_update(&base, &preset_req, 1).expect("builtin presets valid");
    assert_eq!(ok.next_policy.schema_version, SITE_POLICY_SCHEMA_VERSION);
    assert_eq!(ok.next_policy.vocab_digest, WD_VOCAB_DIGEST);
    assert!(ok.next_policy.verify_policy_digest());

    // 1. Block + include_click MUST be rejected
    let bad_click = sample_safety_req(vec![sample_policy(
        "r18",
        PolicyAction::Block,
        "tag:explicit",
        PolicyBypass {
            include_click: true,
            ..PolicyBypass::default()
        },
    )]);
    assert!(
        prepare_safety_update(&base, &bad_click, 1).is_err(),
        "Block + include_click must be rejected"
    );

    // Blur + include_click succeeds
    let ok_blur_click = sample_safety_req(vec![sample_policy(
        "blur_ok",
        PolicyAction::Blur,
        "tag:sensitive >= 0.50",
        PolicyBypass {
            include_click: true,
            ..PolicyBypass::default()
        },
    )]);
    assert!(prepare_safety_update(&base, &ok_blur_click, 1).is_ok());

    // 2. require_age_18 while age_policy == Off MUST be rejected
    let mut bad_age = sample_safety_req(vec![sample_policy(
        "age_rule",
        PolicyAction::Block,
        "tag:explicit",
        PolicyBypass {
            include_switcher: true,
            require_age_18: true,
            ..PolicyBypass::default()
        },
    )]);
    bad_age.age_policy = AgeVerificationPolicy::Off;
    assert!(
        prepare_safety_update(&base, &bad_age, 1).is_err(),
        "require_age_18 with AgeVerificationPolicy::Off must be rejected"
    );
    bad_age.age_policy = AgeVerificationPolicy::SelfAttestation;
    assert!(prepare_safety_update(&base, &bad_age, 1).is_ok());

    // 3. Unknown WD-Tagger tag typo rejected in match_expr, under NOT, and in except_expr!
    for (expr, except) in [
        ("tag:not_a_real_wd_tag", None),
        ("tag:blood AND NOT tag:typo_under_not_tag", None),
        ("tag:blood", Some("tag:typo_in_except_expr")),
        ("tag:blood", Some("NOT tag:another_fake_wd_tag")),
    ] {
        let mut pol = sample_policy("typo_test", PolicyAction::Block, expr, PolicyBypass::default());
        pol.except_expr = except.map(str::to_string);
        assert!(
            prepare_safety_update(&base, &sample_safety_req(vec![pol]), 1).is_err(),
            "unknown WD tag must be rejected for match={expr:?}, except={except:?}"
        );
    }

    // 4. Vector operators, regexes, bare text, and non-hundredths thresholds rejected
    for bad_query in [
        r#"clip:"explicit""#,
        "dino:12345",
        "upload:0",
        "tag:blood OR clip:gore",
        "tag:/blood.*/",
        "blood",
        "tag:explicit>=1.5",
        "tag:explicit>=0.456",
        "",
    ] {
        let pol = sample_policy("bad_q", PolicyAction::Block, bad_query, PolicyBypass::default());
        assert!(
            prepare_safety_update(&base, &sample_safety_req(vec![pol]), 1).is_err(),
            "bad query must be rejected: {bad_query}"
        );
    }

    // 5. Invalid similarity thresholds rejected
    let mut bad_sim = sample_safety_req(vec![]);
    bad_sim.similarity.dinov3_min = -0.1;
    assert!(prepare_safety_update(&base, &bad_sim, 1).is_err());
    bad_sim.similarity.dinov3_min = 1.2;
    assert!(prepare_safety_update(&base, &bad_sim, 1).is_err());
    bad_sim.similarity.dinov3_min = f32::NAN;
    assert!(prepare_safety_update(&base, &bad_sim, 1).is_err());

    // 6. Catalog refs extracted across BOTH match_expr and except_expr with per-field errors
    let mut cat_pol = sample_policy(
        "custom_cat",
        PolicyAction::Block,
        "tag:blood OR post_tag:nsfw_custom",
        PolicyBypass::default(),
    );
    cat_pol.except_expr = Some("author:trusted_artist AND post_tag:safe_override".into());
    let prepared_cat = prepare_safety_update(&base, &sample_safety_req(vec![cat_pol]), 1)
        .expect("valid syntax with post_tag & author");
    assert_eq!(
        prepared_cat.all_post_tags,
        vec!["nsfw_custom".to_string(), "safe_override".to_string()]
    );
    assert_eq!(prepared_cat.all_authors, vec!["trusted_artist".to_string()]);

    let field_errs = build_catalog_field_errors(
        &prepared_cat.field_refs,
        &["nsfw_custom".to_string()],
        &["trusted_artist".to_string()],
    );
    assert_eq!(field_errs.len(), 2);
    assert_eq!(field_errs[0].policy_id.as_deref(), Some("custom_cat"));
    assert_eq!(field_errs[0].field, "match_expr");
    assert!(field_errs[0].message.contains("nsfw_custom"));
    assert_eq!(field_errs[1].policy_id.as_deref(), Some("custom_cat"));
    assert_eq!(field_errs[1].field, "except_expr");
    assert!(field_errs[1].message.contains("trusted_artist"));
}

#[test]
fn conservative_min_enforce_rev_and_grant_generation_bumps() {
    let mut base = PublicSitePolicy {
        schema_version: SITE_POLICY_SCHEMA_VERSION,
        revision: 4,
        min_enforce_rev: 2,
        safety_enabled: true,
        unclassified_mode: UnclassifiedMode::Continue,
        fixed_blur_enabled: false,
        policies: vec![ContentPolicy {
            id: "r18".into(),
            grant_generation: 1,
            enabled: true,
            priority: 10,
            name: "NSFW".into(),
            preset: PlaceholderPreset::R18,
            match_expr: "tag:explicit".into(),
            except_expr: None,
            default_tag_min: 0.45,
            action: PolicyAction::Blur,
            bypass: PolicyBypass {
                include_switcher: true,
                include_click: true,
                include_live_admin: false,
                require_gallery_login: false,
                require_age_18: false,
                require_current_terms: false,
                exclude_anonymous: false,
                exclude_countries: vec![],
            },
        }],
        age_policy: AgeVerificationPolicy::Off,
        age_gate_trigger: AgeGateTrigger::Off,
        geo: GeoPolicy {
            blocked_countries: vec!["KP".into()],
            block_unknown: false,
            block_tor: false,
        },
        ..PublicSitePolicy::fresh_bootstrap()
    };
    base.refresh_policy_digest();

    // Purely cosmetic edit (display name, preset icon, similarity defaults) keeps min_enforce_rev & grant_generation
    let mut cosmetic_req = SaveSafetyReq {
        revision: 4,
        safety_enabled: base.safety_enabled,
        policies: base.policies.clone(),
        unclassified_mode: base.unclassified_mode,
        fixed_blur_enabled: base.fixed_blur_enabled,
        age_policy: base.age_policy,
        age_gate_trigger: base.age_gate_trigger,
        similarity: SimilarityDefaults {
            dinov3_min: 0.35,
            siglip2_min: 0.25,
        },
        geo: base.geo.clone(),
        legal: base.legal.clone(),
        confirm_policy_v3_migration: true,
    };
    cosmetic_req.policies[0].name = "Adult Content".into();
    cosmetic_req.policies[0].preset = PlaceholderPreset::Custom;
    let cosmetic = prepare_safety_update(&base, &cosmetic_req, 5).expect("cosmetic update");
    assert!(!cosmetic.tightened);
    assert_eq!(cosmetic.next_policy.min_enforce_rev, 2);
    assert_eq!(cosmetic.next_policy.policies[0].grant_generation, 1);

    // Conservative Policy v3: RAISING default_tag_min ALSO bumps min_enforce_rev AND grant_generation
    // (because raising a threshold can widen `NOT tag:...` blocks!)
    let mut raise_min_req = cosmetic_req.clone();
    raise_min_req.policies[0].default_tag_min = 0.70;
    let raised = prepare_safety_update(&base, &raise_min_req, 5).expect("raise threshold");
    assert!(raised.tightened);
    assert_eq!(raised.next_policy.min_enforce_rev, 5);
    assert_eq!(raised.next_policy.policies[0].grant_generation, 2);

    // Adding except_expr bumps BOTH min_enforce_rev and grant_generation
    let mut except_req = cosmetic_req.clone();
    except_req.policies[0].except_expr = Some("tag:general".into());
    let with_except = prepare_safety_update(&base, &except_req, 5).expect("add except");
    assert!(with_except.tightened);
    assert_eq!(with_except.next_policy.min_enforce_rev, 5);
    assert_eq!(with_except.next_policy.policies[0].grant_generation, 2);

    // Promoting Blur -> Block bumps BOTH min_enforce_rev and grant_generation
    let mut block_req = cosmetic_req.clone();
    block_req.policies[0].action = PolicyAction::Block;
    block_req.policies[0].bypass.include_click = false;
    let promoted = prepare_safety_update(&base, &block_req, 5).expect("promote to block");
    assert!(promoted.tightened);
    assert_eq!(promoted.next_policy.min_enforce_rev, 5);
    assert_eq!(promoted.next_policy.policies[0].grant_generation, 2);

    // Updating Terms Markdown auto-bumps terms_version & min_enforce_rev
    let mut terms_req = cosmetic_req.clone();
    terms_req.legal.terms_md.push_str("\n## 6. Updated Clause\n");
    let terms_upd = prepare_safety_update(&base, &terms_req, 5).expect("terms update");
    assert!(terms_upd.terms_bumped);
    assert!(terms_upd.tightened);
    assert_eq!(terms_upd.next_policy.legal.terms_version, 2);
    assert_eq!(terms_upd.next_policy.min_enforce_rev, 5);

    // Direct site_access compute_next_min_enforce_rev sanity check
    let mut toggled_blur = base.clone();
    toggled_blur.fixed_blur_enabled = true;
    assert_eq!(compute_next_min_enforce_rev(&base, &toggled_blur, 5), (5, true));
}

#[test]
fn server_side_grant_generation_blocks_recreate_consent_reactivation_and_overflow() {
    use std::collections::HashMap;
    use crate::settings::{
        fold_policy_generations_from_document_json, prepare_safety_update_with_history,
    };

    // Seed high-water mark from a historical site_settings revision where slug "r18"
    // had already reached grant_generation 50 (e.g. from pre-fix client value or many edits).
    let mut hwm: HashMap<String, u64> = HashMap::new();
    fold_policy_generations_from_document_json(
        r#"{"schema_version":3,"policies":[{"id":"R18","grant_generation":50}]}"#,
        &mut hwm,
    );
    assert_eq!(hwm.get("r18"), Some(&50));

    // Current revision 6 has "r18" deleted.
    let mut rev6_deleted = PublicSitePolicy {
        schema_version: SITE_POLICY_SCHEMA_VERSION,
        revision: 6,
        min_enforce_rev: 6,
        safety_enabled: true,
        policies: Vec::new(),
        ..PublicSitePolicy::fresh_bootstrap()
    };
    rev6_deleted.refresh_policy_digest();

    // Admin recreates "r18" at revision 7 using a saved definition claiming grant_generation=50
    // (or 9999) for DIFFERENT content. Server MUST ignore client value and allocate 51 (> 50).
    let recreate_req = SaveSafetyReq {
        revision: 6,
        safety_enabled: true,
        policies: vec![ContentPolicy {
            id: "r18".into(),
            grant_generation: 50,
            enabled: true,
            priority: 10,
            name: "Recreated Different Content".into(),
            preset: PlaceholderPreset::R18,
            match_expr: "tag:blood >= 0.45".into(),
            except_expr: None,
            default_tag_min: 0.45,
            action: PolicyAction::Block,
            bypass: PolicyBypass {
                include_switcher: true,
                ..PolicyBypass::default()
            },
        }],
        unclassified_mode: rev6_deleted.unclassified_mode,
        fixed_blur_enabled: rev6_deleted.fixed_blur_enabled,
        age_policy: rev6_deleted.age_policy,
        age_gate_trigger: rev6_deleted.age_gate_trigger,
        similarity: rev6_deleted.similarity,
        geo: rev6_deleted.geo.clone(),
        legal: rev6_deleted.legal.clone(),
        confirm_policy_v3_migration: true,
    };
    let recreated =
        prepare_safety_update_with_history(&rev6_deleted, &recreate_req, 7, &hwm).expect("recreate");
    assert_eq!(recreated.next_policy.policies[0].grant_generation, 51);
    assert_eq!(recreated.grant_high_water.get("r18"), Some(&51));

    // A client sending a tampered grant_generation=999999 on a no-op save is ignored and keeps 51.
    let mut spoofed_noop = recreate_req.clone();
    spoofed_noop.revision = 7;
    spoofed_noop.policies[0].grant_generation = 999_999;
    let noop = prepare_safety_update_with_history(
        &recreated.next_policy,
        &spoofed_noop,
        8,
        &recreated.grant_high_water,
    )
    .expect("spoofed noop");
    assert_eq!(noop.next_policy.policies[0].grant_generation, 51);
    assert!(is_public_policy_unchanged(
        &recreated.next_policy,
        &noop.next_policy
    ));

    // Exhausted generation (u64::MAX) fails closed instead of saturating.
    let mut maxed_hwm = recreated.grant_high_water.clone();
    maxed_hwm.insert("r18".into(), u64::MAX);
    let err = prepare_safety_update_with_history(&rev6_deleted, &recreate_req, 9, &maxed_hwm)
        .expect_err("overflow on recreate must fail closed");
    assert!(err.contains("overflow"));
}

#[test]
fn accounts_summary_sql_excludes_expired_subscriptions() {
    let sql = crate::handlers::overview::ACCOUNTS_SUMMARY_SQL;
    assert!(sql.contains(
        "plan = 'basic' AND (plan_period_end IS NULL OR plan_period_end > unixepoch())"
    ));
    assert!(sql.contains(
        "plan = 'pro' AND (plan_period_end IS NULL OR plan_period_end > unixepoch())"
    ));
}

// ---------------------------------------------------------------------------
// 4. Two-Phase SitePolicyDO ACK Verification
// ---------------------------------------------------------------------------

#[test]
fn do_activation_ack_requires_exact_revision_and_policy_digest() {
    let digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    // Compact v3 ACK shape succeeds
    let compact = format!(r#"{{"ok":true,"revision":7,"policy_digest":"{digest}"}}"#);
    let ack1 = verify_do_activation_ack(&compact, 7, digest).expect("compact ack");
    assert_eq!(ack1.revision, 7);
    assert_eq!(ack1.policy_digest, digest);

    // Envelope ACK shape succeeds
    let envelope = format!(
        r#"{{"policy":{{"revision":7,"policy_digest":"{digest}"}},"digest":"{digest}"}}"#
    );
    let ack2 = verify_do_activation_ack(&envelope, 7, digest).expect("envelope ack");
    assert_eq!(ack2.revision, 7);

    // Rejects ok=false, wrong revision, wrong digest, missing fields, malformed JSON
    assert!(verify_do_activation_ack(
        &format!(r#"{{"ok":false,"revision":7,"policy_digest":"{digest}"}}"#),
        7,
        digest
    )
    .is_err());
    assert!(verify_do_activation_ack(
        &format!(r#"{{"ok":true,"revision":6,"policy_digest":"{digest}"}}"#),
        7,
        digest
    )
    .is_err());
    assert!(verify_do_activation_ack(
        &format!(r#"{{"ok":true,"revision":7,"policy_digest":"{}"}}"#, "f".repeat(64)),
        7,
        digest
    )
    .is_err());
    assert!(verify_do_activation_ack(r#"{"ok":true}"#, 7, digest).is_err());
    assert!(verify_do_activation_ack("not-json", 7, digest).is_err());
}

// ---------------------------------------------------------------------------
// 5. AES-256-GCM Encryption, AAD Binding & Key Rotation (M3)
// ---------------------------------------------------------------------------

#[test]
fn aes_gcm_encrypt_decrypt_roundtrip_and_unique_nonces() {
    let ring = KeyRing::from_env_strings(&sample_key_b64(0x11), None).expect("parse base64 key");
    let plaintext = b"super-secret-oauth-client-secret";

    let e1 = ring
        .encrypt("prod-1", "google", "client_secret", plaintext)
        .expect("encrypt 1");
    let e2 = ring
        .encrypt("prod-1", "google", "client_secret", plaintext)
        .expect("encrypt 2");

    assert_eq!(e1.nonce.len(), 12);
    assert_ne!(e1.nonce, e2.nonce);
    assert_ne!(e1.ciphertext, e2.ciphertext);
    assert_eq!(e1.kid, ring.current.kid());
    assert!(e1.kid.starts_with("k1:"));

    let pt1 = ring
        .decrypt(
            "prod-1",
            "google",
            "client_secret",
            &e1.kid,
            &e1.nonce,
            &e1.ciphertext,
        )
        .expect("decrypt 1");
    assert_eq!(pt1, plaintext);

    let key_dbg = format!("{:?}", ring.current);
    assert!(key_dbg.contains("[REDACTED]"));
    assert!(!key_dbg.contains("11111111"));
}

#[test]
fn aes_gcm_rejects_aad_tamper_ciphertext_tamper_and_wrong_key() {
    let ring = KeyRing::from_env_strings(&sample_key_hex(0x22), None).expect("parse hex key");
    let enc = ring
        .encrypt("prod-1", "oidc_age_assurance", "client_secret", b"top-secret")
        .expect("encrypt");

    assert_eq!(
        ring.decrypt(
            "staging-1",
            "oidc_age_assurance",
            "client_secret",
            &enc.kid,
            &enc.nonce,
            &enc.ciphertext
        ),
        Err(CryptoError::DecryptionFailed)
    );
    assert_eq!(
        ring.decrypt(
            "prod-1",
            "google",
            "client_secret",
            &enc.kid,
            &enc.nonce,
            &enc.ciphertext
        ),
        Err(CryptoError::DecryptionFailed)
    );
    assert_eq!(
        ring.decrypt(
            "prod-1",
            "oidc_age_assurance",
            "bot_token",
            &enc.kid,
            &enc.nonce,
            &enc.ciphertext
        ),
        Err(CryptoError::DecryptionFailed)
    );

    let mut bad_ct = enc.ciphertext.clone();
    bad_ct[0] ^= 0xff;
    assert_eq!(
        ring.decrypt(
            "prod-1",
            "oidc_age_assurance",
            "client_secret",
            &enc.kid,
            &enc.nonce,
            &bad_ct
        ),
        Err(CryptoError::DecryptionFailed)
    );

    let mut bad_nonce = enc.nonce;
    bad_nonce[0] ^= 0x01;
    assert_eq!(
        ring.decrypt(
            "prod-1",
            "oidc_age_assurance",
            "client_secret",
            &enc.kid,
            &bad_nonce,
            &enc.ciphertext
        ),
        Err(CryptoError::DecryptionFailed)
    );

    let other_ring = KeyRing::from_env_strings(&sample_key_hex(0x99), None).unwrap();
    assert_eq!(
        other_ring.decrypt(
            "prod-1",
            "oidc_age_assurance",
            "client_secret",
            &enc.kid,
            &enc.nonce,
            &enc.ciphertext
        ),
        Err(CryptoError::DecryptionFailed)
    );

    assert!(ring.encrypt("prod|evil", "google", "client_secret", b"x").is_err());
    assert!(SecretKey::parse("too-short").is_err());
    assert!(SecretKey::parse("").is_err());
}

#[test]
fn aes_gcm_zero_downtime_key_rotation_from_prev_to_current() {
    let old_ring = KeyRing::from_env_strings(&sample_key_hex(0x33), None).unwrap();
    let enc_old = old_ring
        .encrypt("prod-1", "telegram", "bot_token", b"123456:ABCDEF")
        .expect("encrypt with old key");

    let rot_ring =
        KeyRing::from_env_strings(&sample_key_b64(0x44), Some(&sample_key_hex(0x33))).unwrap();
    assert!(rot_ring.has_previous());
    assert_ne!(rot_ring.current.kid(), enc_old.kid);

    let pt = rot_ring
        .decrypt(
            "prod-1",
            "telegram",
            "bot_token",
            &enc_old.kid,
            &enc_old.nonce,
            &enc_old.ciphertext,
        )
        .expect("decrypt via prev key");
    assert_eq!(pt, b"123456:ABCDEF");

    let enc_new = rot_ring
        .reencrypt(
            "prod-1",
            "telegram",
            "bot_token",
            &enc_old.kid,
            &enc_old.nonce,
            &enc_old.ciphertext,
        )
        .expect("reencrypt to new key");
    assert_eq!(enc_new.kid, rot_ring.current.kid());
    assert_ne!(enc_new.nonce, enc_old.nonce);

    let final_ring = KeyRing::from_env_strings(&sample_key_b64(0x44), None).unwrap();
    let pt_after = final_ring
        .decrypt(
            "prod-1",
            "telegram",
            "bot_token",
            &enc_new.kid,
            &enc_new.nonce,
            &enc_new.ciphertext,
        )
        .expect("decrypt after retiring prev key");
    assert_eq!(pt_after, b"123456:ABCDEF");
}

// ---------------------------------------------------------------------------
// 6. Strict Provider-Verified 18+ Enforcement & OIDC SSRF Validation
// ---------------------------------------------------------------------------

#[test]
fn strict_18_rejects_non_age_capable_providers_and_auto_disables_on_upgrade() {
    for provider in AuthProviderId::ALL {
        let item = ProviderUpdateItem {
            id: provider,
            enabled: true,
            display_name: None,
            issuer: if provider == AuthProviderId::OidcAgeAssurance {
                Some("https://age-id.example.com".to_string())
            } else {
                None
            },
            public_client_id: Some("client-123".to_string()),
            soft_birthday_check: false,
            secret_value: None,
            clear_secret: false,
        };
        let res = validate_provider_updates(
            AgeVerificationPolicy::StrictProviderVerified18,
            &[item],
        );
        if provider == AuthProviderId::OidcAgeAssurance {
            assert!(res.is_ok());
        } else {
            assert!(res.is_err());
        }
    }

    let prev = PublicSitePolicy {
        age_policy: AgeVerificationPolicy::SelfAttestation,
        enabled_providers: vec![
            AuthProviderPublicConfig {
                id: AuthProviderId::OidcAgeAssurance,
                enabled: true,
                display_name: None,
                issuer: Some("https://idv.example.com".into()),
                public_client_id: Some("idv-client".into()),
                soft_birthday_check: false,
            },
            AuthProviderPublicConfig {
                id: AuthProviderId::Google,
                enabled: true,
                display_name: None,
                issuer: None,
                public_client_id: Some("g-client".into()),
                soft_birthday_check: true,
            },
            AuthProviderPublicConfig {
                id: AuthProviderId::GitHub,
                enabled: true,
                display_name: None,
                issuer: None,
                public_client_id: Some("gh-client".into()),
                soft_birthday_check: false,
            },
        ],
        ..PublicSitePolicy::fresh_bootstrap()
    };

    let mut req = sample_safety_req(vec![]);
    req.revision = 1;
    req.age_policy = AgeVerificationPolicy::StrictProviderVerified18;
    req.age_gate_trigger = AgeGateTrigger::JustInTime;
    req.legal = prev.legal.clone();

    let updated = prepare_safety_update(&prev, &req, 2).expect("valid strict upgrade");
    assert!(updated.tightened);
    assert_eq!(updated.next_policy.min_enforce_rev, 2);
    assert_eq!(
        updated.auto_disabled_providers,
        vec![AuthProviderId::Google, AuthProviderId::GitHub]
    );
}

#[test]
fn oidc_url_validator_blocks_ssrf_and_accepts_public_https() {
    // Explicit trailing slash MUST be preserved for exact OIDC issuer equality (F17).
    assert_eq!(
        validate_oidc_url("https://idp.example.com/realms/age/").unwrap(),
        "https://idp.example.com/realms/age/"
    );
    assert_eq!(
        validate_oidc_url("https://idp.example.com/realms/age").unwrap(),
        "https://idp.example.com/realms/age"
    );
    assert_eq!(
        validate_oidc_url("https://auth.yoti.com/").unwrap(),
        "https://auth.yoti.com/"
    );
    assert_eq!(
        validate_oidc_url("https://auth.yoti.com:443").unwrap(),
        "https://auth.yoti.com"
    );

    for bad in [
        "",
        "http://idp.example.com",
        "javascript:alert(1)",
        "file:///etc/passwd",
        "https://127.0.0.1",
        "https://[::1]/oidc",
        "https://169.254.169.254/latest/meta-data",
        "https://localhost/oidc",
        "https://metadata.google.internal/computeMetadata",
        "https://auth.internal/oidc",
        "https://intranet/oidc",
        "https://user:pass@idp.example.com",
        "https://idp.example.com:8443/oidc",
        "https://idp.example.com/oidc?foo=bar",
        "https://idp.example.com/a/../secret",
        "https://idp.example.com/%2e%2e/secret",
        "https://auth.example.com.",
        "https://foo.in-addr.arpa/oidc",
        "https://foo.123/oidc",
        "https://_bad.example.com/oidc",
    ] {
        assert!(
            validate_oidc_url(bad).is_err(),
            "expected SSRF OIDC URL to be rejected: {bad}"
        );
    }
}

#[test]
fn validate_provider_updates_strips_unused_fields_and_normalizes_telegram_handle() {
    let items = vec![
        ProviderUpdateItem {
            id: AuthProviderId::Google,
            enabled: true,
            display_name: Some("Ignored Google Name".into()),
            issuer: Some("https://evil-unused.example.com".into()),
            public_client_id: Some("  google-client-id  ".into()),
            soft_birthday_check: false,
            secret_value: None,
            clear_secret: false,
        },
        ProviderUpdateItem {
            id: AuthProviderId::Telegram,
            enabled: true,
            display_name: Some("Ignored TG".into()),
            issuer: None,
            public_client_id: Some("  @@my_gallery_bot ".into()),
            soft_birthday_check: false,
            secret_value: None,
            clear_secret: false,
        },
        ProviderUpdateItem {
            id: AuthProviderId::Siws,
            enabled: true,
            display_name: Some("Ignored Sol".into()),
            issuer: Some("https://unused.example.com".into()),
            public_client_id: Some("unused-wallet-label".into()),
            soft_birthday_check: false,
            secret_value: None,
            clear_secret: false,
        },
        ProviderUpdateItem {
            id: AuthProviderId::EmailOtp,
            enabled: true,
            display_name: Some("Ignored Email".into()),
            issuer: Some("https://api.resend.com/emails".into()),
            public_client_id: Some("noreply@example.com".into()),
            soft_birthday_check: false,
            secret_value: None,
            clear_secret: false,
        },
        ProviderUpdateItem {
            id: AuthProviderId::OidcAgeAssurance,
            enabled: true,
            display_name: Some("Verify 18+ with Yoti".into()),
            issuer: Some("https://auth.yoti.com/".into()),
            public_client_id: Some("yoti-cid".into()),
            soft_birthday_check: false,
            secret_value: None,
            clear_secret: false,
        },
    ];

    let normalized =
        validate_provider_updates(AgeVerificationPolicy::SelfAttestation, &items).expect("valid");

    let by_id = |id: AuthProviderId| {
        normalized
            .iter()
            .find(|c| c.id == id)
            .expect("provider present")
    };

    let google = by_id(AuthProviderId::Google);
    assert_eq!(google.display_name, None);
    assert_eq!(google.issuer, None);
    assert_eq!(google.public_client_id.as_deref(), Some("google-client-id"));

    let tg = by_id(AuthProviderId::Telegram);
    assert_eq!(tg.display_name, None);
    assert_eq!(tg.public_client_id.as_deref(), Some("my_gallery_bot"));

    let siws = by_id(AuthProviderId::Siws);
    assert_eq!(siws.display_name, None);
    assert_eq!(siws.issuer, None);
    assert_eq!(siws.public_client_id, None);

    let email = by_id(AuthProviderId::EmailOtp);
    assert_eq!(email.display_name, None);
    assert_eq!(email.issuer.as_deref(), Some("https://api.resend.com/emails"));
    assert_eq!(email.public_client_id.as_deref(), Some("noreply@example.com"));

    let oidc = by_id(AuthProviderId::OidcAgeAssurance);
    assert_eq!(oidc.display_name.as_deref(), Some("Verify 18+ with Yoti"));
    assert_eq!(oidc.issuer.as_deref(), Some("https://auth.yoti.com/"));
    assert_eq!(oidc.public_client_id.as_deref(), Some("yoti-cid"));

    // F29: Enabling OAuth/OIDC or Telegram without a Client ID / Bot Username MUST be rejected!
    for required_cid_provider in [
        AuthProviderId::Google,
        AuthProviderId::GitHub,
        AuthProviderId::X,
        AuthProviderId::Discord,
        AuthProviderId::OidcAgeAssurance,
        AuthProviderId::Telegram,
    ] {
        let bad = ProviderUpdateItem {
            id: required_cid_provider,
            enabled: true,
            display_name: None,
            issuer: if required_cid_provider == AuthProviderId::OidcAgeAssurance {
                Some("https://auth.yoti.com".into())
            } else {
                None
            },
            public_client_id: Some("   ".into()),
            soft_birthday_check: false,
            secret_value: None,
            clear_secret: false,
        };
        assert!(
            validate_provider_updates(AgeVerificationPolicy::SelfAttestation, &[bad]).is_err(),
            "enabling {:?} with blank public_client_id must fail validation (F29)",
            required_cid_provider
        );
    }

    // Cycle 3 H11: Reject contradictory clear_secret: true + non-empty secret_value
    let contradictory = ProviderUpdateItem {
        id: AuthProviderId::Google,
        enabled: true,
        display_name: None,
        issuer: None,
        public_client_id: Some("google-client-id".into()),
        soft_birthday_check: false,
        secret_value: Some("new-secret".into()),
        clear_secret: true,
    };
    assert!(
        validate_provider_updates(AgeVerificationPolicy::SelfAttestation, &[contradictory])
            .is_err(),
        "clear_secret=true combined with non-empty secret_value must fail validation (H11)"
    );
    let clear_with_blank = ProviderUpdateItem {
        id: AuthProviderId::Google,
        enabled: true,
        display_name: None,
        issuer: None,
        public_client_id: Some("google-client-id".into()),
        soft_birthday_check: false,
        secret_value: Some("   ".into()),
        clear_secret: true,
    };
    assert!(
        validate_provider_updates(AgeVerificationPolicy::SelfAttestation, &[clear_with_blank])
            .is_ok(),
        "clear_secret=true with whitespace-only secret_value should succeed"
    );
}

// ---------------------------------------------------------------------------
// 7. CSRF, Security Headers, Asset Paths, Geo, Access & Legacy Decode
// ---------------------------------------------------------------------------

#[test]
fn admin_guard_and_csrf_enforce_binding_header_origin_sec_fetch_and_custom_header() {
    let mut headers = HeaderMap::new();
    headers.insert(ADMIN_HEADER, HeaderValue::from_static("admin@example.com"));
    headers.insert(
        header::ORIGIN,
        HeaderValue::from_static("https://gallery.example.com"),
    );
    headers.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
    headers.insert(ADMIN_CSRF_HEADER, HeaderValue::from_static("1"));

    assert_eq!(require_admin_identity(true, &headers), Some("admin@example.com"));
    assert_eq!(
        verify_admin_mutation(
            true,
            &headers,
            None,
            Some("https://gallery.example.com"),
            "gallery.example.com"
        ),
        Ok("admin@example.com")
    );

    // Split-host ADMIN_DOMAIN rejects gallery origin
    assert!(
        verify_admin_mutation(
            true,
            &headers,
            Some("admin.example.com"),
            Some("https://gallery.example.com"),
            "gallery.example.com"
        )
        .is_err()
    );

    // Missing CSRF or cross-origin fails
    let mut no_csrf = headers.clone();
    no_csrf.remove(ADMIN_CSRF_HEADER);
    assert!(
        verify_admin_mutation(
            true,
            &no_csrf,
            None,
            Some("https://gallery.example.com"),
            "gallery.example.com"
        )
        .is_err()
    );

    // Security headers check
    let mut resp_headers = HeaderMap::new();
    apply_security_headers(&mut resp_headers);
    assert_eq!(
        resp_headers.get(header::CACHE_CONTROL).unwrap(),
        ADMIN_CACHE_CONTROL
    );
    assert_eq!(resp_headers.get("x-robots-tag").unwrap(), ADMIN_ROBOTS_TAG);
    assert_eq!(
        resp_headers.get(header::X_CONTENT_TYPE_OPTIONS).unwrap(),
        "nosniff"
    );
    assert_eq!(resp_headers.get(header::X_FRAME_OPTIONS).unwrap(), "DENY");
    assert_eq!(
        resp_headers.get(header::CONTENT_SECURITY_POLICY).unwrap(),
        ADMIN_CSP
    );

    // Static asset path mapping blocks traversal & percent encoding
    assert_eq!(map_admin_asset_path("/admin"), Some("/index.html".into()));
    assert_eq!(
        crate::security::ADMIN_HTML_CACHE_CONTROL,
        "private, no-store, no-transform"
    );
    assert_eq!(
        map_admin_asset_path("/admin/pkg/admin_web.js"),
        Some("/pkg/admin_web.js".into())
    );
    assert_eq!(map_admin_asset_path("/admin/../secret"), None);
    assert_eq!(map_admin_asset_path("/admin/%2e%2e/secret"), None);
}

#[test]
fn flattened_site_settings_v3_roundtrips_and_validates_geo_and_access() {
    let mut doc = SiteSettingsDocument::default();
    doc.access.login_required = false;
    doc.access.free_media_folders = vec!["/images/sample".into()];
    doc.public.safety_enabled = true;
    doc.public.revision = 3;
    doc.public.min_enforce_rev = 2;
    doc.public.policies = builtin_safety_presets();
    doc.public.refresh_policy_digest();

    let json = serde_json::to_string(&doc).expect("serialize flattened doc");
    let (decoded, notice) =
        decode_site_settings_document(3, &json, SiteSettingsDocument::default()).expect("decode v3");
    assert!(notice.is_none());
    assert_eq!(decoded.public.schema_version, SITE_POLICY_SCHEMA_VERSION);
    assert_eq!(decoded.public.policies.len(), 3);
    assert!(!decoded.access.login_required);

    // Legacy pre-v3 row decodes cleanly with upgrade notice
    let legacy_json = r#"{"login_required":false,"safety_enabled":true,"rules":[]}"#;
    let (legacy_doc, legacy_notice) =
        decode_site_settings_document(2, legacy_json, SiteSettingsDocument::default())
            .expect("decode legacy");
    assert!(legacy_notice.is_some());
    assert_eq!(legacy_doc.public.schema_version, SITE_POLICY_SCHEMA_VERSION);
    assert!(!legacy_doc.access.login_required);

    // Geo normalization
    let geo = validate_and_normalize_geo(&GeoPolicy {
        blocked_countries: vec![" jp ".into(), "US".into(), "jp".into()],
        block_unknown: true,
        block_tor: false,
    })
    .expect("valid geo");
    assert_eq!(geo.blocked_countries, vec!["JP", "US"]);
    assert!(validate_and_normalize_geo(&GeoPolicy {
        blocked_countries: vec!["XX".into()],
        ..GeoPolicy::default()
    })
    .is_err());

    // Access policy validation
    let valid_access = AccessPolicy {
        free_media_folders: vec!["/images/free/".into(), "/videos/demo".into()],
        ..AccessPolicy::default()
    }
    .validate_and_normalize()
    .expect("valid access");
    assert_eq!(
        valid_access.free_media_folders,
        vec!["/images/free", "/videos/demo"]
    );
    assert!(!valid_deposit_address(
        ChainKind::Ethereum,
        "0x0000000000000000000000000000000000000000"
    ));
}

#[test]
fn legacy_pre_v3_row_rejects_non_safety_mutations_and_unconfirmed_safety_saves() {
    // Legacy pre-v3 row (no schema_version: 3, safety_enabled: true with legacy rules)
    let legacy_json = r#"{"login_required":false,"safety_enabled":true,"rules":[{"id":"r18","expr":"tag:explicit"}]}"#;
    let (_legacy_doc, legacy_notice) =
        decode_site_settings_document(5, legacy_json, SiteSettingsDocument::default())
            .expect("decode legacy pre-v3 row");
    assert!(legacy_notice.is_some());

    // 1. All non-safety settings mutations (`save_access_settings`, `save_providers`,
    //    `retry_policy_activation`) MUST fail closed until Content Safety publishes Policy v3.
    assert_eq!(
        ensure_v3_ready_for_non_safety_mutation(legacy_notice.as_deref()),
        Err(LEGACY_UPGRADE_REQUIRED_MSG)
    );

    // 2. Non-safety tabs hitting `/admin/api/safety` (`Similarity & Geo`, `Age & Legal`)
    //    or older clients omitting `confirm_policy_v3_migration` MUST fail closed too.
    let mut partial_req = serde_json::to_value(sample_safety_req(vec![])).unwrap();
    partial_req
        .as_object_mut()
        .unwrap()
        .remove("confirm_policy_v3_migration");
    let decoded_default: SaveSafetyReq =
        serde_json::from_value(partial_req).expect("deserialize SaveSafetyReq without flag");
    assert!(
        !decoded_default.confirm_policy_v3_migration,
        "omitted confirm_policy_v3_migration must default to false (fail-closed)"
    );
    assert_eq!(
        ensure_v3_ready_for_safety_mutation(
            legacy_notice.as_deref(),
            decoded_default.confirm_policy_v3_migration
        ),
        Err(LEGACY_UPGRADE_REQUIRED_MSG)
    );

    // 3. ONLY explicit Content Safety Policy v3 publication (`confirm_policy_v3_migration == true`)
    //    is allowed to perform the legacy -> v3 upgrade.
    assert_eq!(
        ensure_v3_ready_for_safety_mutation(legacy_notice.as_deref(), true),
        Ok(())
    );

    // 4. Fresh installation (`revision = 0, "{}"`) has no legacy notice and permits all saves.
    let (_fresh_doc, fresh_notice) =
        decode_site_settings_document(0, "{}", SiteSettingsDocument::default())
            .expect("decode fresh install");
    assert!(fresh_notice.is_none());
    assert_eq!(
        ensure_v3_ready_for_non_safety_mutation(fresh_notice.as_deref()),
        Ok(())
    );
    assert_eq!(
        ensure_v3_ready_for_safety_mutation(fresh_notice.as_deref(), false),
        Ok(())
    );

    // 5. After Policy v3 is published (`schema_version = 3`), all non-safety tabs work normally.
    let mut v3_doc = SiteSettingsDocument::default();
    v3_doc.public.revision = 6;
    v3_doc.public.safety_enabled = true;
    v3_doc.public.policies = builtin_safety_presets();
    v3_doc.public.refresh_policy_digest();
    let v3_json = serde_json::to_string(&v3_doc).unwrap();
    let (_decoded_v3, v3_notice) =
        decode_site_settings_document(6, &v3_json, SiteSettingsDocument::default())
            .expect("decode v3 row");
    assert!(v3_notice.is_none());
    assert_eq!(
        ensure_v3_ready_for_non_safety_mutation(v3_notice.as_deref()),
        Ok(())
    );
    assert_eq!(
        ensure_v3_ready_for_safety_mutation(v3_notice.as_deref(), false),
        Ok(())
    );
}

// ---------------------------------------------------------------------------
// 8. No-Op Save Detection (Zero Spurious Revision Bumps) & Compact `IN` Presets
// ---------------------------------------------------------------------------

#[test]
fn no_op_saves_do_not_bump_revision_for_access_safety_and_providers() {
    // --- A. Access & Pricing ---
    let stored_access = AccessPolicy {
        login_required: false,
        free_media_folders: vec!["/images/public".into()],
        eth_deposit: "0x1111111111111111111111111111111111111111".into(),
        ..AccessPolicy::default()
    };
    let mut rev = 7u64;

    // Identical normalized payload (including trailing slash / case / whitespace normalization)
    // is detected as unchanged and MUST NOT bump revision!
    let noop_access = AccessPolicy {
        free_media_folders: vec![" /images/public/ ".into()],
        eth_deposit: " 0x1111111111111111111111111111111111111111 ".into(),
        ..stored_access.clone()
    }
    .validate_and_normalize()
    .expect("valid noop access");
    assert!(is_access_unchanged(&stored_access, &noop_access));
    if !is_access_unchanged(&stored_access, &noop_access) {
        rev += 1;
    }
    assert_eq!(rev, 7, "no-op access save must not bump revision");

    // Actual edit IS detected as changed and bumps revision.
    let mut edited_access = stored_access.clone();
    edited_access.signup_points += 500;
    let edited_norm = edited_access.validate_and_normalize().unwrap();
    assert!(!is_access_unchanged(&stored_access, &edited_norm));

    // --- B. Content Safety / Similarity & Geo / Age & Legal ---
    let mut stored_public = PublicSitePolicy {
        schema_version: SITE_POLICY_SCHEMA_VERSION,
        revision: 7,
        min_enforce_rev: 5,
        safety_enabled: true,
        unclassified_mode: UnclassifiedMode::Placeholder,
        fixed_blur_enabled: true,
        policies: compact_admin_safety_presets(),
        age_policy: AgeVerificationPolicy::SelfAttestation,
        age_gate_trigger: AgeGateTrigger::JustInTime,
        similarity: SimilarityDefaults {
            dinov3_min: 0.25,
            siglip2_min: 0.20,
        },
        geo: GeoPolicy {
            blocked_countries: vec!["KP".into()],
            block_unknown: false,
            block_tor: true,
        },
        legal: LegalDocConfig::default(),
        ..PublicSitePolicy::fresh_bootstrap()
    };
    stored_public.refresh_policy_digest();

    let noop_safety_req = SaveSafetyReq {
        revision: 7,
        safety_enabled: stored_public.safety_enabled,
        policies: stored_public.policies.clone(),
        unclassified_mode: stored_public.unclassified_mode,
        fixed_blur_enabled: stored_public.fixed_blur_enabled,
        age_policy: stored_public.age_policy,
        age_gate_trigger: stored_public.age_gate_trigger,
        similarity: stored_public.similarity,
        geo: GeoPolicy {
            blocked_countries: vec![" kp ".into()],
            ..stored_public.geo.clone()
        },
        legal: stored_public.legal.clone(),
        confirm_policy_v3_migration: true,
    };
    let prepared_noop =
        prepare_safety_update(&stored_public, &noop_safety_req, 8).expect("valid noop safety");
    assert!(
        is_public_policy_unchanged(&stored_public, &prepared_noop.next_policy),
        "content-identical safety save must be detected as unchanged (ignoring next revision/digest)"
    );
    let legacy_notice: Option<&str> = None;
    let effective_rev = if legacy_notice.is_none()
        && is_public_policy_unchanged(&stored_public, &prepared_noop.next_policy)
    {
        stored_public.revision
    } else {
        prepared_noop.next_policy.revision
    };
    assert_eq!(effective_rev, 7, "no-op safety save must keep revision #7");

    // Legacy upgrade MUST NOT be treated as unchanged even if fields look default.
    let legacy_notice_some = Some("Legacy pre-v3 row");
    let effective_rev_legacy = if legacy_notice_some.is_none()
        && is_public_policy_unchanged(&stored_public, &prepared_noop.next_policy)
    {
        stored_public.revision
    } else {
        prepared_noop.next_policy.revision
    };
    assert_eq!(effective_rev_legacy, 8, "legacy upgrade must persist rev #8");

    // Cosmetic edit (policy display name) IS detected as changed and bumps revision.
    let mut cosmetic_req = noop_safety_req.clone();
    cosmetic_req.policies[0].name = "Adult / R-18".into();
    let prepared_cosmetic =
        prepare_safety_update(&stored_public, &cosmetic_req, 8).expect("valid cosmetic edit");
    assert!(!is_public_policy_unchanged(
        &stored_public,
        &prepared_cosmetic.next_policy
    ));

    // Similarity / Geo / Notice Banner edits ARE detected as changed.
    let mut banner_req = noop_safety_req.clone();
    banner_req.legal.notice_banner_enabled = true;
    let prepared_banner =
        prepare_safety_update(&stored_public, &banner_req, 8).expect("valid banner edit");
    assert!(!is_public_policy_unchanged(
        &stored_public,
        &prepared_banner.next_policy
    ));

    // --- C. Auth Providers ---
    // Fresh bootstrap (`enabled_providers = []`, AgeVerificationPolicy::Off) enables SIWE & SIWS
    // at runtime (F28): submitting those effective defaults is a no-op, while explicitly
    // disabling all 9 providers MUST NOT be treated as unchanged so disabling wallets persists!
    let all_disabled_items: Vec<ProviderUpdateItem> = AuthProviderId::ALL
        .iter()
        .map(|&id| ProviderUpdateItem {
            id,
            enabled: false,
            display_name: None,
            issuer: None,
            public_client_id: None,
            soft_birthday_check: false,
            secret_value: None,
            clear_secret: false,
        })
        .collect();
    let validated_disabled =
        validate_provider_updates(AgeVerificationPolicy::Off, &all_disabled_items)
            .expect("valid default disabled providers");
    assert!(
        !are_providers_unchanged(AgeVerificationPolicy::Off, &[], &validated_disabled, false),
        "explicitly disabling SIWE/SIWS against empty Off bootstrap must persist (F28)"
    );
    assert!(
        !are_providers_unchanged(
            AgeVerificationPolicy::SelfAttestation,
            &[],
            &validated_disabled,
            false
        ),
        "explicitly disabling SIWE/SIWS against empty SelfAttestation bootstrap must persist (F28)"
    );
    assert!(
        are_providers_unchanged(
            AgeVerificationPolicy::StrictProviderVerified18,
            &[],
            &validated_disabled,
            false
        ),
        "under StrictProviderVerified18, empty bootstrap has all disabled so all-disabled is a no-op"
    );

    let mut default_wallets_items = all_disabled_items.clone();
    for p in &mut default_wallets_items {
        if matches!(p.id, AuthProviderId::Siwe | AuthProviderId::Siws) {
            p.enabled = true;
        }
    }
    let validated_default_wallets =
        validate_provider_updates(AgeVerificationPolicy::Off, &default_wallets_items)
            .expect("valid default wallets");
    assert!(
        are_providers_unchanged(
            AgeVerificationPolicy::Off,
            &[],
            &validated_default_wallets,
            false
        ),
        "submitting effective runtime defaults (SIWE+SIWS enabled) against empty Off bootstrap is a no-op"
    );

    // Same public config WITH a secret update or clear MUST NOT be treated as unchanged.
    assert!(
        !are_providers_unchanged(
            AgeVerificationPolicy::Off,
            &[],
            &validated_default_wallets,
            true
        ),
        "secret update/deletion must bypass no-op short-circuit"
    );

    // Enabling a provider (with required client ID, F29) MUST NOT be treated as unchanged.
    let mut enable_google = all_disabled_items.clone();
    let g = enable_google
        .iter_mut()
        .find(|p| p.id == AuthProviderId::Google)
        .unwrap();
    g.enabled = true;
    g.public_client_id = Some("google-client-id".into());
    let validated_google = validate_provider_updates(AgeVerificationPolicy::Off, &enable_google)
        .expect("valid google enable");
    assert!(!are_providers_unchanged(
        AgeVerificationPolicy::Off,
        &[],
        &validated_google,
        false
    ));
    assert!(are_providers_unchanged(
        AgeVerificationPolicy::Off,
        &validated_google,
        &validated_google,
        false
    ));

    // Wire DTOs default `unchanged = false` when omitted and roundtrip `unchanged = true`.
    let access_resp: SaveAccessResp = serde_json::from_str(
        r#"{"ok":true,"pending_activation":false,"activation_status":"active","revision":7,"min_enforce_rev":5,"policy_digest":"d","digest":"d","access":{"login_required":true,"free_media_folders":[],"items":[{"price":1,"daily_free":0},{"price":5,"daily_free":0},{"price":100,"daily_free":0},{"price":10,"daily_free":0},{"price":100,"daily_free":0}],"plans":[{"price":20000,"views":2000,"searches":10},{"price":50000,"views":null,"searches":50}],"signup_points":3000,"points_per_usd":10000,"minimum_topup":1000,"eth_deposit":"","sol_deposit":""}}"#,
    )
    .expect("deserialize SaveAccessResp without unchanged");
    assert!(!access_resp.unchanged);

    let safety_resp: SaveSafetyResp = serde_json::from_str(
        r#"{"ok":true,"unchanged":true,"pending_activation":false,"activation_status":"active","revision":7,"min_enforce_rev":5,"tightened":false,"terms_bumped":false,"auto_disabled_providers":[],"policy_digest":"d","vocab_digest":"v","policies":[],"legal":{}}"#,
    )
    .expect("deserialize SaveSafetyResp with unchanged=true");
    assert!(safety_resp.unchanged);
    assert_eq!(safety_resp.revision, 7);

    let prov_resp: SaveProvidersResp = serde_json::from_str(
        r#"{"ok":true,"unchanged":true,"pending_activation":false,"activation_status":"active","revision":7,"min_enforce_rev":5,"policy_digest":"d","digest":"d","age_policy":"off","current_kid":"k1:abc","has_prev_key":false,"providers":[]}"#,
    )
    .expect("deserialize SaveProvidersResp with unchanged=true");
    assert!(prov_resp.unchanged);
    assert_eq!(prov_resp.revision, 7);
}

#[test]
fn compact_admin_safety_presets_use_single_tag_in_expr_and_validate_v3() {
    let presets = compact_admin_safety_presets();
    assert_eq!(presets.len(), 3);
    for preset in &presets {
        assert!(
            preset.match_expr.starts_with("tag IN (") && preset.match_expr.ends_with(") >= 0.45"),
            "preset '{}' must use compact `tag IN (...) >= 0.45` syntax, got: {}",
            preset.id,
            preset.match_expr
        );
        assert!(
            !preset.match_expr.contains(" OR "),
            "preset '{}' must not contain stacked OR clauses: {}",
            preset.id,
            preset.match_expr
        );
    }
    let base = PublicSitePolicy::fresh_bootstrap();
    let mut req = sample_safety_req(presets);
    req.age_policy = AgeVerificationPolicy::SelfAttestation;
    let prepared = prepare_safety_update(&base, &req, 1).expect("compact presets validate cleanly");
    assert_eq!(prepared.next_policy.policies.len(), 3);
    let r18 = &prepared.next_policy.policies[0];
    assert_eq!(r18.id, "r18");
    assert_eq!(r18.action, PolicyAction::Block);
    assert!(
        r18.bypass.include_switcher
            && !r18.bypass.include_click
            && r18.bypass.require_gallery_login
            && r18.bypass.require_age_18
            && r18.bypass.require_current_terms
            && r18.bypass.exclude_anonymous
    );
    let sens = &prepared.next_policy.policies[1];
    assert_eq!(sens.id, "sensitive");
    assert_eq!(sens.action, PolicyAction::Blur);
    assert!(
        sens.bypass.include_switcher
            && sens.bypass.include_click
            && sens.bypass.require_gallery_login
            && sens.bypass.require_age_18
            && sens.bypass.require_current_terms
            && sens.bypass.exclude_anonymous
    );
    let blood = &prepared.next_policy.policies[2];
    assert_eq!(blood.id, "blood");
    assert_eq!(blood.action, PolicyAction::Block);
    assert!(!blood.bypass.has_any_include());
}

// ---------------------------------------------------------------------------
// Accounts & Payments Upgrades: DTO Backwards Compat, Guards, Formatting & Explorers
// ---------------------------------------------------------------------------

#[test]
fn do_status_and_account_dtos_deserialize_backwards_compatibly() {
    // Legacy DoStatusResp JSON without daily_free_used / daily_free_reset / merged_into.
    let legacy_status: DoStatusResp = serde_json::from_str(
        r#"{"address":"0xabc","balance":5000,"plan":"basic","period_end":1800000000,"views_remaining":1500,"searches_remaining":8,"window_reset":1750018000,"banned":false,"total_views":42}"#,
    )
    .expect("legacy DoStatusResp");
    assert_eq!(legacy_status.balance, 5_000);
    assert!(legacy_status.daily_free_used.is_empty());
    assert_eq!(legacy_status.daily_free_reset, 0);
    assert!(!legacy_status.allow_paid_media);
    assert_eq!(legacy_status.merged_into, None);

    // Enriched DoStatusResp JSON with daily_free_used & daily_free_reset.
    let full_status: DoStatusResp = serde_json::from_str(
        r#"{"address":"usr:1","balance":9000,"plan":"pro","period_end":1800000000,"views_remaining":null,"searches_remaining":45,"window_reset":1750018000,"banned":false,"total_views":99,"allow_paid_media":true,"daily_free_used":{"image":12,"video":3},"daily_free_reset":1750032000,"self_attested_18":true,"suspended":false,"merged_into":null}"#,
    )
    .expect("full DoStatusResp");
    assert_eq!(full_status.daily_free_used.get("image"), Some(&12));
    assert_eq!(full_status.daily_free_used.get("video"), Some(&3));
    assert_eq!(full_status.daily_free_reset, 1_750_032_000);
    assert!(full_status.allow_paid_media);

    // Legacy AccountsSummary without `merged` defaults to 0.
    let summary: AccountsSummary = serde_json::from_str(
        r#"{"total":10,"active":8,"banned":2,"basic":3,"pro":1,"eth":5,"sol":2,"multi_auth":3}"#,
    )
    .expect("legacy AccountsSummary");
    assert_eq!(summary.merged, 0);

    // Legacy AccountEntryResp without `merged_into` defaults to None.
    let entry: AccountEntryResp = serde_json::from_str(
        r#"{"id":"u1","account_do_key":"usr:u1","display_name":null,"email":null,"created_at":1,"last_login":2,"plan":null,"banned":false,"terms_version_accepted":null,"terms_accepted_at":null,"topup_count":0,"topup_points":"0","like_count":0,"identities":[],"live_status":null}"#,
    )
    .expect("legacy AccountEntryResp");
    assert_eq!(entry.merged_into, None);

    // Legacy PaymentRecordResp without `user_id` / `display_name`.
    let pay: PaymentRecordResp = serde_json::from_str(
        r#"{"tx_hash":"0x1234","address":"0xabcd","chain":"ethereum","token":"eth","amount":"1000000000000000000","points":"25000","status":"credited","created_at":1750000000}"#,
    )
    .expect("legacy PaymentRecordResp");
    assert_eq!(pay.user_id, None);
    assert_eq!(pay.display_name, None);

    // Legacy AdminCreditMutationReq without `credit_type` defaults to "".
    let cred: AdminCreditMutationReq =
        serde_json::from_str(r#"{"user_id":"u1","points":1000}"#).expect("legacy credit req");
    assert_eq!(cred.credit_type, "");

    // DoAdminInspectResp full JSON deserialization.
    let inspect: DoAdminInspectResp = serde_json::from_str(
        r#"{
            "status":{"address":"usr:u1","balance":8000,"plan":"basic","period_end":1800000000,"views_remaining":1900,"searches_remaining":9,"window_reset":1750018000,"banned":false,"total_views":5,"allow_paid_media":true,"daily_free_used":{"image":2},"daily_free_reset":1750032000},
            "window":{"views_per_window":2000,"searches_per_window":10,"win_start":1750000000,"win_views_used":100,"win_searches_used":1},
            "credits":{"balance":8000,"paid_balance":2000,"airdrop_balance":3000,"free_balance":3000,"merged_paid_in":0,"plan_paid":20000,"plan_paid_real":20000,"prorated_refund_total":10000,"prorated_refund_paid":10000,"initialized":true},
            "daily_free":[{"kind":"image","label":"Image views","used":2,"limit":10,"price":1}],
            "daily_free_reset":1750032000,
            "holds":{"active_count":0,"reserved_points":0,"items":[]},
            "dedupe":{"today_count":3,"yesterday_count":1,"total_24h":4},
            "preview_budget":{"unique_used":5,"max_unique":240,"total_hits":7,"max_total_hits":480,"retry_after_secs":120},
            "active_session_count":1,
            "revoked_all_before":0,
            "sessions":[{"sid":"s1","auth_method":"google","identity_key":"google:1","assurance_level":"none","strict_age_ok":false,"created_at":1750000000,"expires_at":1750600000,"revoked_at":null,"active":true}],
            "safety_state":{"enabled_switchers":[{"id":"r18","grant_generation":2}],"pref_version":2,"terms_version":1,"terms_digest":"abc","terms_accepted_at":1750000000,"self_attested_18":true,"revoked_all_before":0},
            "admin_events":[{"id":1,"action":"credit","actor":"ops@example.com","detail_json":"{\"credit_type\":\"airdrop\",\"points\":3000}","created_at":1750000100}]
        }"#,
    )
    .expect("DoAdminInspectResp");
    assert_eq!(inspect.credits.airdrop_balance, 3_000);
    assert_eq!(inspect.credits.paid_balance, 2_000);
    assert_eq!(inspect.credits.free_balance, 3_000);
    assert_eq!(inspect.sessions.len(), 1);
    assert_eq!(inspect.admin_events.len(), 1);
}

#[test]
fn new_account_routes_enforce_admin_assertion_v2_and_csrf_guards() {
    let secret = resolve_admin_assertion_secret(
        None,
        Some("test-master-site-secret-32-bytes-minimum!!"),
    )
    .unwrap();
    let now = 1_750_000_000u64;

    // 1. GET /admin/api/accounts/{id} requires exact path-bound aa2. assertion.
    let detail_target = "/admin/api/accounts/usr_abc123";
    let get_claims = AdminAssertionClaims {
        v: ADMIN_ASSERTION_VERSION,
        aud: ADMIN_ASSERTION_AUDIENCE.to_string(),
        email: "ops@example.com".to_string(),
        m: "GET".to_string(),
        p: detail_target.to_string(),
        bh: sha256_hex(b""),
        jti: "jti_detail_1".to_string(),
        exp: now + 20,
    };
    let get_tok = sign_admin_assertion(&get_claims, &secret).unwrap();
    let mut get_headers = HeaderMap::new();
    get_headers.insert(ADMIN_HEADER, HeaderValue::from_static("ops@example.com"));
    get_headers.insert(ADMIN_ASSERTION_HEADER, HeaderValue::from_str(&get_tok).unwrap());

    assert!(
        verify_admin_request(true, Some(&secret), &get_headers, "GET", detail_target, b"", now)
            .is_some()
    );
    // Replaying the assertion against a different account ID MUST fail.
    assert!(
        verify_admin_request(
            true,
            Some(&secret),
            &get_headers,
            "GET",
            "/admin/api/accounts/usr_other",
            b"",
            now
        )
        .is_none()
    );

    // 2. POST /admin/api/accounts/sessions/revoke and /billing-prefs require body-bound aa2 + CSRF.
    let revoke_body = serde_json::to_vec(&AdminSessionRevokeReq {
        user_id: "usr_abc123".into(),
        sid: Some("sid-1".into()),
        revoke_all: false,
    })
    .unwrap();
    let billing_body = serde_json::to_vec(&AdminBillingPrefsReq {
        user_id: "usr_abc123".into(),
        allow_paid_media: true,
    })
    .unwrap();

    for (path, body) in [
        ("/admin/api/accounts/sessions/revoke", revoke_body.as_slice()),
        ("/admin/api/accounts/billing-prefs", billing_body.as_slice()),
    ] {
        let claims = AdminAssertionClaims {
            v: ADMIN_ASSERTION_VERSION,
            aud: ADMIN_ASSERTION_AUDIENCE.to_string(),
            email: "ops@example.com".to_string(),
            m: "POST".to_string(),
            p: path.to_string(),
            bh: sha256_hex(body),
            jti: format!("jti_{path}"),
            exp: now + 20,
        };
        let tok = sign_admin_assertion(&claims, &secret).unwrap();
        let mut h = HeaderMap::new();
        h.insert(ADMIN_HEADER, HeaderValue::from_static("ops@example.com"));
        h.insert(ADMIN_ASSERTION_HEADER, HeaderValue::from_str(&tok).unwrap());
        h.insert(header::ORIGIN, HeaderValue::from_static("https://gallery.example"));
        h.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
        h.insert(ADMIN_CSRF_HEADER, HeaderValue::from_static("1"));

        assert!(
            verify_admin_request(true, Some(&secret), &h, "POST", path, body, now).is_some(),
            "valid assertion should pass for {path}"
        );
        assert!(
            verify_admin_mutation(true, &h, None, Some("https://gallery.example"), "gallery.example")
                .is_ok(),
            "valid CSRF headers should pass for {path}"
        );

        // Tampered body hash rejected.
        assert!(
            verify_admin_request(true, Some(&secret), &h, "POST", path, b"{}", now).is_none(),
            "tampered body must fail for {path}"
        );

        // Missing X-Admin-CSRF header rejected.
        let mut no_csrf = h.clone();
        no_csrf.remove(ADMIN_CSRF_HEADER);
        assert!(
            verify_admin_mutation(
                true,
                &no_csrf,
                None,
                Some("https://gallery.example"),
                "gallery.example"
            )
            .is_err(),
            "missing CSRF header must fail for {path}"
        );

        // Cross-origin request rejected.
        let mut bad_origin = h.clone();
        bad_origin.insert(header::ORIGIN, HeaderValue::from_static("https://evil.example"));
        assert!(
            verify_admin_mutation(
                true,
                &bad_origin,
                None,
                Some("https://gallery.example"),
                "gallery.example"
            )
            .is_err(),
            "cross-origin must fail for {path}"
        );
    }
}

#[test]
fn token_amount_formatting_handles_eth_sol_stablecoins_and_edge_cases() {
    // Ethereum native ETH (18 decimals)
    assert_eq!(format_token_amount("ethereum", "eth", "0"), "0 ETH");
    assert_eq!(
        format_token_amount("ethereum", "eth", "1500000000000000000"),
        "1.5 ETH"
    );
    assert_eq!(
        format_token_amount("ethereum", "eth", "50000000000000000"),
        "0.05 ETH"
    );
    assert_eq!(
        format_token_amount("ethereum", "eth", "1"),
        "<0.000001 ETH"
    );
    assert_eq!(
        format_token_amount("ethereum", "eth", "1234500000000000000000"),
        "1,234.5 ETH"
    );

    // Solana native SOL (9 decimals)
    assert_eq!(format_token_amount("solana", "sol", "0"), "0 SOL");
    assert_eq!(format_token_amount("solana", "sol", "250000000"), "0.25 SOL");
    assert_eq!(
        format_token_amount("solana", "sol", "12500000000"),
        "12.5 SOL"
    );

    // Stablecoins USDT / USDC (6 decimals, at least 2 decimals shown)
    assert_eq!(format_token_amount("ethereum", "usdc", "0"), "0.00 USDC");
    assert_eq!(
        format_token_amount("ethereum", "usdc", "2500000"),
        "2.50 USDC"
    );
    assert_eq!(
        format_token_amount("solana", "usdt", "1000000000"),
        "1,000.00 USDT"
    );
    assert_eq!(
        format_token_amount("solana", "usdc", "5000"),
        "0.005 USDC"
    );
    assert_eq!(
        format_token_amount("ethereum", "usdt", "1234567"),
        "1.234567 USDT"
    );

    // Non-numeric fallback stays safe
    assert_eq!(format_token_amount("ethereum", "eth", "N/A"), "N/A ETH");
}

#[test]
fn tx_explorer_url_validates_hashes_and_rejects_malformed_or_xss_inputs() {
    let valid_eth = format!("0x{}", "ab".repeat(32));
    assert_eq!(
        tx_explorer_url("ethereum", &valid_eth).as_deref(),
        Some(format!("https://etherscan.io/tx/{valid_eth}").as_str())
    );
    assert_eq!(tx_explorer_url("ethereum", "0x1234"), None);
    assert_eq!(
        tx_explorer_url("ethereum", &format!("0x{}zz", "ab".repeat(31))),
        None
    );
    assert_eq!(
        tx_explorer_url("ethereum", "javascript:alert(1)"),
        None
    );

    let valid_sol = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d87654321ABCDEFGHJKLMNPQR";
    assert_eq!(
        tx_explorer_url("solana", valid_sol).as_deref(),
        Some(format!("https://solscan.io/tx/{valid_sol}").as_str())
    );
    // Contains invalid base58 char '0' or '/' or too short
    assert_eq!(tx_explorer_url("solana", "short"), None);
    assert_eq!(
        tx_explorer_url("solana", "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp0000000000"),
        None
    );
    assert_eq!(
        tx_explorer_url("solana", "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp/../../evil"),
        None
    );
    assert_eq!(tx_explorer_url("bitcoin", &valid_eth), None);
}

#[test]
fn admin_accounts_revoke_scope_credit_validation_and_payment_offset_clamping() {
    use crate::handlers::accounts::{
        RevokeSessionScope, clamp_pagination_offset, confirmed_credit_type, validate_credit_input,
        validate_revoke_sessions_req,
    };

    // MEDIUM #3: Blank `sid` MUST be rejected with 400 (never silently revoke all!).
    assert!(
        validate_revoke_sessions_req(&AdminSessionRevokeReq {
            user_id: "u1".into(),
            sid: Some("".into()),
            revoke_all: false,
        })
        .is_err()
    );
    assert!(
        validate_revoke_sessions_req(&AdminSessionRevokeReq {
            user_id: "u1".into(),
            sid: Some("   ".into()),
            revoke_all: false,
        })
        .is_err()
    );
    // `sid: None` without explicit `revoke_all: true` MUST be rejected with 400.
    assert!(
        validate_revoke_sessions_req(&AdminSessionRevokeReq {
            user_id: "u1".into(),
            sid: None,
            revoke_all: false,
        })
        .is_err()
    );
    // Ambiguous `sid: Some(...)` + `revoke_all: true` MUST be rejected with 400.
    assert!(
        validate_revoke_sessions_req(&AdminSessionRevokeReq {
            user_id: "u1".into(),
            sid: Some("sid-1".into()),
            revoke_all: true,
        })
        .is_err()
    );
    // Valid single-SID and explicit revoke-all scopes succeed.
    assert_eq!(
        validate_revoke_sessions_req(&AdminSessionRevokeReq {
            user_id: "u1".into(),
            sid: Some(" sid-1 ".into()),
            revoke_all: false,
        })
        .unwrap(),
        RevokeSessionScope::Single("sid-1".into())
    );
    assert_eq!(
        validate_revoke_sessions_req(&AdminSessionRevokeReq {
            user_id: "u1".into(),
            sid: None,
            revoke_all: true,
        })
        .unwrap(),
        RevokeSessionScope::All
    );

    // LOW: Credit reason length validates Unicode scalar count (<= 300 chars), not UTF-8 bytes!
    let utf8_300 = "あ".repeat(300); // 900 UTF-8 bytes, 300 Unicode chars -> MUST pass!
    assert_eq!(validate_credit_input(500, &utf8_300).unwrap(), utf8_300);
    let utf8_301 = "あ".repeat(301); // 301 chars -> MUST reject!
    assert!(validate_credit_input(500, &utf8_301).is_err());
    assert!(validate_credit_input(0, "zero").is_err());

    // MEDIUM #1 / Contract #3: DO receipt bucket echoed accurately (never blindly claim airdrop).
    assert_eq!(confirmed_credit_type(Some("airdrop")), "airdrop");
    assert_eq!(confirmed_credit_type(Some("standard")), "standard");
    assert_eq!(confirmed_credit_type(None), "standard");

    // MEDIUM #8: Payment offset clamps to valid page boundary when filters shrink total.
    assert_eq!(clamp_pagination_offset(25, 25, 3), 0);
    assert_eq!(clamp_pagination_offset(50, 25, 30), 25);
    assert_eq!(clamp_pagination_offset(25, 25, 0), 0);
    assert_eq!(clamp_pagination_offset(10, 25, 30), 10);

    // Contract #4: DoAdminInspectResp deserializes optional total counts cleanly (present & omitted).
    let with_totals: DoAdminInspectResp = serde_json::from_str(
        r#"{
            "status":{"address":"usr:u1","balance":0,"plan":null,"period_end":0,"views_remaining":null,"searches_remaining":null,"window_reset":0,"banned":false,"total_views":0},
            "window":{"views_per_window":null,"searches_per_window":null,"win_start":0,"win_views_used":0,"win_searches_used":0},
            "credits":{"balance":0,"paid_balance":0,"airdrop_balance":0,"free_balance":0,"merged_paid_in":0,"plan_paid":0,"plan_paid_real":0,"plan_paid_airdrop":0,"prorated_refund_total":0,"prorated_refund_paid":0,"prorated_refund_airdrop":0,"initialized":false},
            "daily_free":[],
            "daily_free_reset":0,
            "holds":{"active_count":0,"reserved_points":0,"items":[]},
            "dedupe":{"today_count":0,"yesterday_count":0,"total_24h":0},
            "preview_budget":{"unique_used":0,"max_unique":240,"total_hits":0,"max_total_hits":480,"retry_after_secs":1},
            "active_session_count":1,
            "total_sessions_count":42,
            "revoked_all_before":0,
            "sessions":[],
            "safety_state":{},
            "total_admin_events_count":77,
            "admin_events":[]
        }"#,
    )
    .expect("DoAdminInspectResp with totals");
    assert_eq!(with_totals.total_sessions_count, Some(42));
    assert_eq!(with_totals.total_admin_events_count, Some(77));
}

#[test]
fn policy_grant_high_water_folds_current_policies_and_diffs_minimal_writes() {
    use std::collections::HashMap;
    use crate::settings::{
        diff_policy_grant_high_water, fold_policy_generations_from_policies,
        prepare_safety_update_with_history,
    };

    let mut pol = compact_admin_safety_presets().into_iter().next().unwrap();
    pol.id = "r18".into();
    pol.grant_generation = 7;
    pol.bypass.require_age_18 = false;

    // 1. Folding loaded policies into persisted HWM preserves higher historical deleted slugs
    //    and adds any loaded policy missing from persisted table.
    let persisted = HashMap::from([("deleted_slug".to_string(), 50u64), ("r18".to_string(), 7u64)]);
    let mut effective = persisted.clone();
    fold_policy_generations_from_policies(&[pol.clone()], &mut effective);
    assert_eq!(effective.get("deleted_slug"), Some(&50));
    assert_eq!(effective.get("r18"), Some(&7));

    // 2. Non-policy save (e.g. Geo edit) produces ZERO HWM diff writes.
    let mut base = PublicSitePolicy {
        schema_version: SITE_POLICY_SCHEMA_VERSION,
        revision: 10,
        min_enforce_rev: 10,
        safety_enabled: true,
        policies: vec![pol.clone()],
        ..PublicSitePolicy::fresh_bootstrap()
    };
    base.refresh_policy_digest();

    let mut geo_req = SaveSafetyReq {
        revision: 10,
        safety_enabled: base.safety_enabled,
        policies: base.policies.clone(),
        unclassified_mode: base.unclassified_mode,
        fixed_blur_enabled: base.fixed_blur_enabled,
        age_policy: base.age_policy,
        age_gate_trigger: base.age_gate_trigger,
        similarity: base.similarity,
        geo: base.geo.clone(),
        legal: base.legal.clone(),
        confirm_policy_v3_migration: true,
    };
    geo_req.geo.blocked_countries = vec!["KP".into()];
    let geo_upd = prepare_safety_update_with_history(&base, &geo_req, 11, &effective).unwrap();
    assert!(
        diff_policy_grant_high_water(&persisted, &geo_upd.grant_high_water).is_empty(),
        "geo-only edit must not emit redundant policy_grant_generations upserts"
    );

    // 3. Tightening `r18` emits ONLY the single incremented slug (`deleted_slug` is NOT rewritten).
    let mut tighten_req = geo_req.clone();
    tighten_req.policies[0].default_tag_min = 0.60;
    let tighten_upd =
        prepare_safety_update_with_history(&base, &tighten_req, 11, &effective).unwrap();
    assert_eq!(
        diff_policy_grant_high_water(&persisted, &tighten_upd.grant_high_water),
        vec![("r18".to_string(), 8u64)]
    );

    // 4. Healing case: if `r18` was missing from `persisted`, diff emits it so D1 catches up.
    let missing_r18 = HashMap::from([("deleted_slug".to_string(), 50u64)]);
    assert_eq!(
        diff_policy_grant_high_water(&missing_r18, &geo_upd.grant_high_water),
        vec![("r18".to_string(), 7u64)]
    );
}
