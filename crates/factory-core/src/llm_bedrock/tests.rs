use super::sigv4::{canonical_query, canonical_uri, collapse_header_whitespace};
use super::*;
use chrono::TimeZone;

#[test]
fn bedrock_config_validation() {
    let ok = serde_json::json!({
        "role_arn": "arn:aws:iam::123456789012:role/factory-bedrock",
        "region": "us-east-1",
        "external_id": "factory-abc"
    });
    assert!(BedrockConfig::parse(&ok).is_ok());
    // Unknown key (typo) rejected; missing role rejected; bad region.
    let typo =
        serde_json::json!({"rol_arn": "arn:aws:iam::123456789012:role/x", "region": "us-east-1"});
    assert!(BedrockConfig::parse(&typo).is_err());
    let bad_region = serde_json::json!({
        "role_arn": "arn:aws:iam::123456789012:role/x", "region": "US EAST"
    });
    assert!(BedrockConfig::parse(&bad_region).is_err());
    let bad_arn = serde_json::json!({
        "role_arn": "arn:aws:iam::123:role/x", "region": "us-east-1"
    });
    assert!(BedrockConfig::parse(&bad_arn).is_err());
    // external_id is mandatory: absent or empty must be rejected
    // (AssumeRole without it defeats the confused-deputy guard).
    let no_external = serde_json::json!({
        "role_arn": "arn:aws:iam::123456789012:role/x", "region": "us-east-1"
    });
    assert!(BedrockConfig::parse(&no_external).is_err());
    let empty_external = serde_json::json!({
        "role_arn": "arn:aws:iam::123456789012:role/x", "region": "us-east-1",
        "external_id": ""
    });
    assert!(BedrockConfig::parse(&empty_external).is_err());
    // Region smuggling attempts and invalid DNS labels are rejected by the newtype.
    for region in [
        "us-east-1.evil.com",
        "us-east-1@evil.com",
        "a/b",
        "us#1",
        "US-EAST-1",
        "us-east-1-",
        "us--east-1",
        "ab",
    ] {
        assert!(AwsRegion::parse(region).is_err(), "region {region}");
    }
    assert_eq!(
        AwsRegion::parse("cn-north-1").unwrap().dns_suffix(),
        "amazonaws.com.cn"
    );
    assert_eq!(
        AwsRegion::parse("eu-west-1").unwrap().dns_suffix(),
        "amazonaws.com"
    );
    assert_eq!(
        AwsRegion::parse("us-gov-west-1").unwrap().partition(),
        "aws-us-gov"
    );
    assert_eq!(
        AwsRegion::parse("cn-north-1")
            .unwrap()
            .sts_url()
            .unwrap()
            .as_str(),
        "https://sts.cn-north-1.amazonaws.com.cn/"
    );
    assert_eq!(
        AwsRegion::parse("eu-west-1")
            .unwrap()
            .bedrock_runtime_url()
            .unwrap()
            .as_str(),
        "https://bedrock-runtime.eu-west-1.amazonaws.com/"
    );
}

#[test]
fn bedrock_config_partition_and_external_id() {
    // Role ARN partition must match the configured region's partition.
    for mismatched in [
        serde_json::json!({
            "role_arn": "arn:aws-cn:iam::123456789012:role/x",
            "region": "us-east-1",
            "external_id": "factory-abc"
        }),
        serde_json::json!({
            "role_arn": "arn:aws:iam::123456789012:role/x",
            "region": "cn-north-1",
            "external_id": "factory-abc"
        }),
        serde_json::json!({
            "role_arn": "arn:aws-us-gov:iam::123456789012:role/x",
            "region": "us-east-1",
            "external_id": "factory-abc"
        }),
    ] {
        assert!(
            BedrockConfig::parse(&mismatched).is_err(),
            "partition mismatch must fail: {mismatched}"
        );
    }
    // Server-generated external_id is bound to (tenant_id, connection_id)
    // with high CSPRNG entropy and round-trips through BedrockConfig::parse.
    let tenant = Uuid::new_v4();
    let conn = Uuid::new_v4();
    let ext_a = generate_external_id(tenant, conn);
    let ext_b = generate_external_id(tenant, conn);
    assert_ne!(ext_a, ext_b);
    assert!(ext_a.starts_with(&format!("factory-{}-{}-", tenant.simple(), conn.simple())));
    assert!(ext_a.len() >= 130);
    let generated_cfg = serde_json::json!({
        "role_arn": "arn:aws:iam::123456789012:role/x",
        "region": "us-east-1",
        "external_id": ext_a
    });
    assert!(BedrockConfig::parse(&generated_cfg).is_ok());
}

#[test]
fn sigv4_canonicalization_rules() {
    assert_eq!(canonical_uri("", false), "/");
    assert_eq!(canonical_uri("/model/a:b", false), "/model/a%3Ab");
    // Non-S3 services double-encode already percent-encoded path segments.
    assert_eq!(canonical_uri("/model/a%3Ab", false), "/model/a%253Ab");
    // S3 normalizes and single-encodes path segments.
    assert_eq!(canonical_uri("/bucket/a%3ab/%7e", true), "/bucket/a%3Ab/~");
    // Query parameters are percent-decoded then single-encoded (never double-encoded)
    // and sorted by encoded key then encoded value.
    assert_eq!(canonical_query("b=2&a=1"), "a=1&b=2");
    assert_eq!(canonical_query("b=2&b=1"), "b=1&b=2");
    assert_eq!(canonical_query("flag"), "flag=");
    assert_eq!(canonical_query("k=a%2Bb"), "k=a%2Bb");
    assert_eq!(canonical_query("k=a+b"), "k=a%2Bb");
    assert_eq!(canonical_query("k=hello%20world"), "k=hello%20world");
    assert_eq!(canonical_query("p=%2f%7e&a=100%"), "a=100%25&p=%2F~");
    assert_eq!(collapse_header_whitespace("  a\t  b   c "), "a b c");
    assert_eq!(collapse_header_whitespace(""), "");
    // Non-default port changes the signed host (signature differs from default 443).
    let url_default = Url::parse("https://iam.amazonaws.com:443/?Action=ListUsers").unwrap();
    let url_bare = Url::parse("https://iam.amazonaws.com/?Action=ListUsers").unwrap();
    let url_custom = Url::parse("https://iam.amazonaws.com:8443/?Action=ListUsers").unwrap();
    let creds = AwsCallerCredentials::new("AKIDEXAMPLE", "secret", Some("tok-1".to_owned()));
    let now = Utc.with_ymd_and_hms(2015, 8, 30, 12, 36, 0).unwrap();
    let auth_of = |url: &Url| {
        sigv4_sign_headers("GET", url, &[], b"", &creds, "us-east-1", "iam", now)
            .into_iter()
            .find(|(n, _)| n == "authorization")
            .unwrap()
            .1
    };
    let auth_default = auth_of(&url_default);
    let auth_bare = auth_of(&url_bare);
    let auth_custom = auth_of(&url_custom);
    assert_eq!(auth_default, auth_bare);
    assert_ne!(auth_custom, auth_bare);
    assert!(
        auth_custom.contains("SignedHeaders=host;x-amz-date;x-amz-security-token"),
        "{auth_custom}"
    );
}

#[test]
fn sigv4_matches_aws_documentation_example() {
    // AWS SigV4 documentation worked example (IAM ListUsers,
    // 2015-08-30T12:36:00Z): signature is published verbatim.
    let creds = AwsCallerCredentials::new(
        "AKIDEXAMPLE",
        "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
        None,
    );
    let url = Url::parse("https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08").unwrap();
    let now = Utc.with_ymd_and_hms(2015, 8, 30, 12, 36, 0).unwrap();
    let headers = sigv4_sign_headers(
        "GET",
        &url,
        &[(
            "content-type".to_owned(),
            "application/x-www-form-urlencoded; charset=utf-8".to_owned(),
        )],
        b"",
        &creds,
        "us-east-1",
        "iam",
        now,
    );
    let auth = headers
        .iter()
        .find(|(n, _)| n == "authorization")
        .unwrap()
        .1
        .clone();
    assert!(
        auth.ends_with(
            "Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
        ),
        "unexpected Authorization: {auth}"
    );
}
