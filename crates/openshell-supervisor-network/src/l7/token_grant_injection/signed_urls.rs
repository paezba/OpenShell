// SPDX-License-Identifier: Apache-2.0

use super::test_support::TokenGrantTestFixture;
use super::*;
use crate::l7::provider::BodyLength;

const KEY: &str = "*.googleapis.com\t443\t\tprovider:access_token";
const OWNER: &str = "test-owner";
const REQUEST_ID: &str = "3b1d5c7e-9f20-4a6b-8c3d-5e7f9a1b2c3d";
const V4: &str = "X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Credential=sa%40example\
                  &X-Goog-Date=20260101T000000Z&X-Goog-Expires=60&X-Goog-Signature=abc";
const V2: &str = "GoogleAccessId=sa%40example&Expires=1767225600&Signature=a%2Bb%3D";

fn request(query: &str) -> L7Request {
    let target = format!("/bucket/object?{query}");
    let query_params = crate::l7::rest::parse_target_query(&target).unwrap().1;
    L7Request {
        action: "GET".into(),
        raw_header: format!(
            "GET {target} HTTP/1.1\r\nHost: storage.googleapis.com\r\nX-Trace: kept\r\n\r\n"
        )
        .into_bytes(),
        // The forward proxy passes a target without the query.
        target: "/bucket/object".into(),
        query_params,
        body_length: BodyLength::None,
    }
}

fn fixture(skip: bool) -> TokenGrantTestFixture {
    let fixture = TokenGrantTestFixture::success(KEY, "grant-token");
    fixture
        .dynamic_credentials()
        .write()
        .unwrap()
        .get_mut(KEY)
        .unwrap()
        .skip_token_on_signed_urls = skip;
    fixture
}

fn context(fixture: &TokenGrantTestFixture) -> L7EvalContext {
    L7EvalContext {
        host: "storage.googleapis.com".into(),
        port: 443,
        request_default_port: Some(443),
        provider_credentials: Some(fixture.provider_credentials()),
        token_grant_resolver: Some(fixture.resolver()),
        ..Default::default()
    }
}

/// Runs a request through the inspected or the L4-only entry point.
async fn inject(
    ctx: &L7EvalContext,
    req: L7Request,
    inspected: bool,
) -> Result<String, TokenGrantInjectionError> {
    let snapshot = ctx.provider_credentials.as_ref().unwrap().snapshot();
    let (rewritten, _) = if inspected {
        let owners = HashSet::from([OWNER.to_string()]);
        inject_for_admitted_owners(req, ctx, &snapshot, &owners, REQUEST_ID, None).await?
    } else {
        inject_for_selectors(req, ctx, &snapshot, REQUEST_ID, None).await?
    };
    Ok(String::from_utf8(rewritten.raw_header).unwrap())
}

#[tokio::test]
async fn skips_only_complete_signed_urls_on_opted_in_endpoints() {
    let cases = [
        (V4, true),
        (V2, true),
        // Names match after percent-decoding.
        (
            "X%2DGoog-Algorithm=a&X-Goog-Credential=c&X-Goog-Signature=s",
            true,
        ),
        // A repeated parameter needs one value.
        (
            "GoogleAccessId=&GoogleAccessId=a&Expires=1&Signature=s",
            true,
        ),
        ("alt=media", false),
        ("X-Goog-Algorithm=a&X-Goog-Credential=c", false),
        ("GoogleAccessId=a&Expires=1", false),
        ("GoogleAccessId=a&Expires=1&Signature=", false),
        ("googleaccessid=a&expires=1&signature=s", false),
        // Parameters from different versions do not combine.
        ("X-Goog-Algorithm=a&X-Goog-Credential=c&Signature=s", false),
    ];
    for (query, signed) in cases {
        for skip in [true, false] {
            for inspected in [true, false] {
                let fixture = fixture(skip);
                let original = request(query);
                let raw = String::from_utf8(original.raw_header.clone()).unwrap();
                let bytes = inject(&context(&fixture), original, inspected)
                    .await
                    .unwrap();
                let case = format!("{query} skip={skip} inspected={inspected}");
                if signed && skip {
                    assert_eq!(bytes, raw, "{case}");
                    fixture.assert_no_requests();
                } else {
                    assert!(
                        bytes.contains("Authorization: Bearer grant-token\r\n"),
                        "{case}"
                    );
                }
            }
        }
    }
}

#[tokio::test]
async fn broader_binding_does_not_replace_a_skipped_grant() {
    let fixture = fixture(false);
    let mut specific = fixture.dynamic_credentials().read().unwrap()[KEY].clone();
    specific.skip_token_on_signed_urls = true;
    fixture.add_credential(
        "storage.googleapis.com\t443\t\tother:access_token",
        specific,
        Ok("specific-token"),
    );
    let bytes = inject(&context(&fixture), request(V4), true).await.unwrap();
    assert!(!bytes.contains("Authorization:"));
    fixture.assert_no_requests();
}

#[tokio::test]
async fn tied_bindings_of_one_credential_skip_when_either_opts_in() {
    for skip in [KEY, "*.googleapis.com\t443\t\towner\tprovider:access_token"] {
        let fixture = fixture(false);
        let tied = fixture.dynamic_credentials().read().unwrap()[KEY].clone();
        fixture.add_credential(
            "*.googleapis.com\t443\t\towner\tprovider:access_token",
            tied,
            Ok("tied-token"),
        );
        fixture
            .dynamic_credentials()
            .write()
            .unwrap()
            .get_mut(skip)
            .unwrap()
            .skip_token_on_signed_urls = true;
        inject(&context(&fixture), request(V4), true).await.unwrap();
        fixture.assert_no_requests();
    }
}

#[tokio::test]
async fn ambiguous_bindings_still_fail_on_a_signed_url() {
    let fixture = fixture(true);
    let mut other = fixture.dynamic_credentials().read().unwrap()[KEY].clone();
    other.skip_token_on_signed_urls = false;
    fixture.add_credential(
        "*.googleapis.com\t443\t\tother:access_token",
        other,
        Ok("other-token"),
    );
    let error = inject(&context(&fixture), request(V4), true)
        .await
        .unwrap_err();
    assert_eq!(error.failure().kind(), TokenGrantFailureKind::Configuration);
    fixture.assert_no_requests();
}

#[tokio::test]
async fn other_headers_keep_their_grant() {
    let fixture = fixture(true);
    let mut other = fixture.dynamic_credentials().read().unwrap()[KEY].clone();
    other.auth_style = "header".into();
    other.header_name = "X-Workload-Jwt".into();
    other.skip_token_on_signed_urls = false;
    fixture.add_credential(
        "*.googleapis.com\t443\t\tprovider:identity",
        other,
        Ok("identity-token"),
    );
    for inspected in [true, false] {
        let mut ctx = context(&fixture);
        let credentials = fixture.provider_credentials().with_use_tracking();
        ctx.provider_credentials = Some(credentials.clone());
        let req = with_headers(
            request(V4),
            "Authorization: Bearer openshell:resolve:env:MY_KEY\r\n",
        );
        let error = inject(&ctx, req, inspected).await.unwrap_err();
        assert!(error.placeholder_in_skipped_header());
        fixture.assert_no_requests();
        assert!(credentials.credential_uses().unwrap().is_empty());
    }
    let bytes = inject(&context(&fixture), request(V4), true).await.unwrap();
    assert!(!bytes.contains("Authorization:"));
    assert!(bytes.contains("X-Workload-Jwt: identity-token\r\n"));
}

/// Inserts complete header lines after the request line.
fn with_headers(mut req: L7Request, lines: &str) -> L7Request {
    let raw = String::from_utf8(req.raw_header).unwrap();
    req.raw_header = raw
        .replacen("\r\n", &format!("\r\n{lines}"), 1)
        .into_bytes();
    req
}

#[tokio::test]
async fn placeholder_in_the_header_of_a_skipped_token_is_refused() {
    // Basic values encode `user:openshell:resolve:env:MY_KEY`.
    const BASIC: &str = "dXNlcjpvcGVuc2hlbGw6cmVzb2x2ZTplbnY6TVlfS0VZ";
    let raw = "openshell:resolve:env:MY_KEY";
    let cases = [
        ("", format!("Authorization: {raw}\r\n"), true),
        ("", format!("Authorization: Bearer {raw}\r\n"), true),
        ("", format!("Authorization: Basic {BASIC}\r\n"), true),
        ("", format!("Authorization: basic {BASIC}\r\n"), true),
        (
            "",
            "Authorization: Bearer openshell%3Aresolve%3Aenv%3AMY_KEY\r\n".into(),
            true,
        ),
        (
            "",
            "Authorization: Bearer sk-OPENSHELL-RESOLVE-ENV-MY_KEY\r\n".into(),
            true,
        ),
        ("X-Api-Key", format!("X-Api-Key: {raw}\r\n"), true),
        ("", format!("aUTHORIZATION: Bearer {raw}\r\n"), true),
        (
            "",
            format!("Authorization: Bearer mine\r\nAuthorization: Bearer {raw}\r\n"),
            true,
        ),
        ("", "Authorization: Bearer mine\r\n".into(), false),
        ("", String::new(), false),
        ("", format!("X-Api-Key: {raw}\r\n"), false),
        (
            "X-Api-Key",
            format!("Authorization: Bearer {raw}\r\n"),
            false,
        ),
    ];
    for (header_name, lines, refused) in cases {
        for inspected in [true, false] {
            let case = format!("{header_name:?} {lines:?} inspected={inspected}");
            let fixture = fixture(true);
            if !header_name.is_empty() {
                let credentials = fixture.dynamic_credentials();
                let mut credentials = credentials.write().unwrap();
                let credential = credentials.get_mut(KEY).unwrap();
                credential.auth_style = "header".into();
                credential.header_name = header_name.into();
            }
            let req = with_headers(request(V4), &lines);
            let sent = String::from_utf8(req.raw_header.clone()).unwrap();
            let result = inject(&context(&fixture), req, inspected).await;
            fixture.assert_no_requests();
            if !refused {
                assert_eq!(result.unwrap(), sent, "{case}");
                continue;
            }
            let error = result.expect_err(&case);
            assert!(error.placeholder_in_skipped_header(), "{case}");
            for text in [error.to_string(), format!("{error:?}")] {
                assert_eq!(text, SKIPPED_HEADER_PLACEHOLDER, "{case}");
                for line in lines.lines() {
                    let value = line.split_once(": ").unwrap().1;
                    assert!(!text.contains(value), "{case}");
                }
            }
        }
    }
}

#[tokio::test]
async fn unreadable_headers_are_refused_when_a_token_is_skipped() {
    for inspected in [true, false] {
        let fixture = fixture(true);
        let mut req = with_headers(request(V4), "Authorization: ~\r\n");
        let value = req.raw_header.iter().position(|byte| *byte == b'~');
        req.raw_header[value.unwrap()] = 0xff;
        let error = inject(&context(&fixture), req, inspected)
            .await
            .unwrap_err();
        assert!(error.placeholder_in_skipped_header());
        fixture.assert_no_requests();
    }
}

#[tokio::test]
async fn plaintext_guard_applies_only_when_a_token_would_be_sent() {
    for inspected in [true, false] {
        let fixture = fixture(true);
        let mut ctx = context(&fixture);
        ctx.request_default_port = Some(80);
        assert!(!ctx.delivers_credentials());
        assert!(inject(&ctx, request(V4), inspected).await.is_ok());
        assert!(inject(&ctx, request("alt=media"), inspected).await.is_err());
        fixture.assert_no_requests();
    }
}
