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
    let bytes = inject(&context(&fixture), request(V4), true).await.unwrap();
    assert!(!bytes.contains("Authorization:"));
    assert!(bytes.contains("X-Workload-Jwt: identity-token\r\n"));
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
