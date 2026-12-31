use super::*;
use wiremock::matchers::{body_json, header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// A throwaway key, generated per test run so none is committed.
fn test_key() -> String {
    let output = std::process::Command::new("openssl")
        .args(["genrsa", "2048"])
        .output()
        .expect("openssl is available");
    String::from_utf8(output.stdout).expect("PEM is UTF-8")
}

fn app(server: &MockServer) -> GitHubApp {
    let mut app = GitHubApp::new(GitHubAppConfig {
        app_id: 42,
        slug: "factory-test".to_owned(),
        private_key_pem: SecretString::from(test_key()),
        host: "github.com".to_owned(),
        oauth: Some(GitHubAppOAuth {
            client_id: "client".to_owned(),
            client_secret: SecretString::from("secret".to_owned()),
        }),
    })
    .unwrap();
    app.api_base = server.uri();
    app.web_base = server.uri();
    app
}

fn grant() -> RepositoryGrant {
    RepositoryGrant {
        host: "github.com".to_owned(),
        installation_id: 7,
        forge_repository_id: 99,
        owner: "o".to_owned(),
        name: "r".to_owned(),
    }
}

async fn respond(server: &MockServer, verb: &str, at: &str, status: u16, body: Value) {
    Mock::given(method(verb))
        .and(path(at))
        .respond_with(ResponseTemplate::new(status).set_body_json(body))
        .mount(server)
        .await;
}

#[tokio::test]
async fn tokens_are_limited_to_one_repository_and_the_scope() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/app/installations/7/access_tokens"))
        .and(body_json(json!({
            "repository_ids": [99],
            "permissions": { "contents": "read" },
        })))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({ "token": "ghs_x" })))
        .expect(1)
        .mount(&server)
        .await;
    let token = app(&server)
        .mint_token(&grant(), TokenScope::Read)
        .await
        .unwrap();
    assert_eq!(token.expose(), "ghs_x");
    let requests = server.received_requests().await.unwrap();
    let jwt = requests[0].headers["authorization"].to_str().unwrap();
    assert_eq!(jwt.trim_start_matches("Bearer ").split('.').count(), 3);
}

#[tokio::test]
async fn an_uninstalled_app_stops_access_and_is_not_retried() {
    let server = MockServer::start().await;
    respond(
        &server,
        "POST",
        "/app/installations/7/access_tokens",
        404,
        json!({}),
    )
    .await;
    let err = app(&server)
        .mint_token(&grant(), TokenScope::Push)
        .await
        .unwrap_err();
    assert_eq!(err, ForgeError::AccessRevoked);
    assert!(!err.is_transient());
}

#[tokio::test]
async fn server_errors_and_rate_limits_are_transient() {
    for (status, limit_header) in [(502, None), (429, None), (403, Some("0"))] {
        let server = MockServer::start().await;
        let mut response = ResponseTemplate::new(status);
        if let Some(remaining) = limit_header {
            response = response.insert_header("x-ratelimit-remaining", remaining);
        }
        Mock::given(method("POST"))
            .respond_with(response)
            .mount(&server)
            .await;
        let err = app(&server)
            .mint_token(&grant(), TokenScope::Read)
            .await
            .unwrap_err();
        assert!(err.is_transient(), "{status}");
    }
}

#[tokio::test]
async fn a_grant_for_another_host_mints_nothing() {
    let server = MockServer::start().await;
    let mut other = grant();
    other.host = "ghes.example.com".to_owned();
    assert!(
        app(&server)
            .mint_token(&other, TokenScope::Read)
            .await
            .is_err()
    );
    assert!(server.received_requests().await.unwrap().is_empty());
}

async fn connect_server(account_kind: &str, account_id: i64, role: &str) -> MockServer {
    let server = MockServer::start().await;
    respond(
        &server,
        "POST",
        "/login/oauth/access_token",
        200,
        json!({ "access_token": "ghu_user" }),
    )
    .await;
    respond(
        &server,
        "GET",
        "/user/installations",
        200,
        json!({ "installations": [{
            "id": 7,
            "account": { "id": account_id, "login": "acme", "type": account_kind },
            "suspended_at": null,
        }] }),
    )
    .await;
    respond(
        &server,
        "GET",
        "/user",
        200,
        json!({ "id": 1, "login": "me", "type": "User" }),
    )
    .await;
    Mock::given(method("GET"))
        .and(path("/user/memberships/orgs/acme"))
        .and(header("authorization", "Bearer ghu_user"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({ "state": "active", "role": role })),
        )
        .mount(&server)
        .await;
    server
}

#[tokio::test]
async fn only_an_administrator_can_claim_an_installation() {
    for (kind, id, role, allowed) in [
        ("Organization", 5, "admin", true),
        ("Organization", 5, "member", false),
        ("User", 1, "admin", true),
        ("User", 2, "admin", false),
    ] {
        let server = connect_server(kind, id, role).await;
        let result = app(&server).verify_installations("code", "verifier").await;
        if allowed {
            assert_eq!(result.unwrap()[0].installation_id, 7, "{kind} {role}");
        } else {
            assert_eq!(
                result.unwrap_err(),
                ForgeError::NotAdministrator,
                "{kind} {role}"
            );
        }
    }
}

#[tokio::test]
async fn a_repository_outside_the_installation_is_refused() {
    let server = MockServer::start().await;
    respond(
        &server,
        "POST",
        "/app/installations/7/access_tokens",
        422,
        json!({}),
    )
    .await;
    let err = app(&server).find_repository(7, "o", "r").await.unwrap_err();
    assert_eq!(err, ForgeError::RepositoryNotAccessible);
}

#[tokio::test]
async fn change_requests_are_attributed_and_reused() {
    let server = MockServer::start().await;
    let pull = json!({ "html_url": "https://github.com/o/r/pull/3", "number": 3 });
    Mock::given(method("GET"))
        .and(path("/repositories/99/pulls"))
        .and(query_param("head", "o:factory/run-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/repositories/99/pulls"))
        .and(body_json(json!({
            "title": "t",
            "body": "b\n\n---\nRequested-by: alice",
            "head": "factory/run-1",
            "base": "main",
        })))
        .respond_with(ResponseTemplate::new(201).set_body_json(pull.clone()))
        .expect(1)
        .mount(&server)
        .await;
    respond(&server, "GET", "/repositories/99/pulls", 200, json!([pull])).await;
    let app = app(&server);
    let input = ChangeRequestInput::new(
        "factory/run-1".into(),
        "main".into(),
        "t".into(),
        "b".into(),
    )
    .unwrap();
    let token = ForgeToken::new("ghs_x".to_owned());
    let created = app
        .create_change_request(&token, &grant(), &input, "Requested-by: alice")
        .await
        .unwrap();
    let reused = app
        .create_change_request(&token, &grant(), &input, "Requested-by: alice")
        .await
        .unwrap();
    assert_eq!(created, reused);
}

#[test]
fn partial_app_configuration_is_an_error() {
    let config = |vars: &[(&str, &str)]| {
        GitHubAppConfig::from_vars(|name| {
            vars.iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| (*v).to_owned())
        })
    };
    assert!(config(&[]).unwrap().is_none());
    assert!(config(&[("FACTORY_GITHUB_APP_ID", "1")]).is_err());
    let full = [
        ("FACTORY_GITHUB_APP_ID", "1"),
        ("FACTORY_GITHUB_APP_SLUG", "f"),
        ("FACTORY_GITHUB_APP_PRIVATE_KEY", "pem"),
    ];
    assert_eq!(config(&full).unwrap().unwrap().host, "github.com");
}

#[tokio::test]
async fn refs_resolve_with_a_read_token_for_one_repository() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/app/installations/7/access_tokens"))
        .and(body_json(json!({
            "repository_ids": [99],
            "permissions": { "contents": "read" },
        })))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({ "token": "ghs_x" })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/repositories/99/commits/heads/release%231"))
        .and(header("accept", "application/vnd.github.sha"))
        .and(header("authorization", "Bearer ghs_x"))
        .respond_with(ResponseTemplate::new(200).set_body_string("a".repeat(40)))
        .expect(1)
        .mount(&server)
        .await;
    respond(&server, "DELETE", "/installation/token", 204, json!(null)).await;
    let app = app(&server);
    let sha = app
        .resolve_commit(&grant(), "heads/release#1")
        .await
        .unwrap();
    assert_eq!(sha.to_string(), "a".repeat(40));
    // Unknown refs, and refs that could leave the path, resolve to nothing.
    for bad in ["missing", "../../user", "a?b"] {
        assert_eq!(
            app.resolve_commit(&grant(), bad).await.unwrap_err(),
            ForgeError::RefNotFound,
            "{bad}"
        );
    }
    let requests = server.received_requests().await.unwrap();
    let revoked = requests
        .iter()
        .filter(|r| r.method.as_str() == "DELETE")
        .count();
    assert_eq!(revoked, 2, "every minted token is revoked");
    assert!(requests.iter().all(|r| !r.url.path().contains("user")));
}

#[tokio::test]
async fn discovery_pages_realistic_repositories_under_the_response_cap() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/app/installations/7/access_tokens"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({ "token": "ghs_x" })))
        .mount(&server)
        .await;
    // 100 repositories at ~5.5 KiB of realistic payload each: one page of
    // 100 would exceed the response cap, pages of 30 do not.
    let page = |from: i64, count: i64| {
        json!({ "repositories": (from..from + count).map(|id| json!({
            "id": id,
            "name": format!("repo-{id}"),
            "owner": { "id": 1, "login": "org", "type": "Organization" },
            "description": "x".repeat(5_500),
        })).collect::<Vec<_>>() })
    };
    for (page_no, body) in [
        (1, page(0, 30)),
        (2, page(30, 30)),
        (3, page(60, 30)),
        (4, page(90, 10)),
    ] {
        Mock::given(method("GET"))
            .and(path("/installation/repositories"))
            .and(query_param("per_page", "30"))
            .and(query_param("page", page_no.to_string()))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&server)
            .await;
    }
    respond(&server, "DELETE", "/installation/token", 204, json!(null)).await;
    let repos = app(&server)
        .list_installation_repositories(7)
        .await
        .unwrap();
    assert_eq!(repos.len(), 100);
    assert_eq!(repos[99].name, "repo-99");
}

#[tokio::test]
async fn discovery_mints_a_metadata_token_and_revokes_it_on_failure() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/app/installations/7/access_tokens"))
        .and(body_json(json!({ "permissions": { "metadata": "read" } })))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({ "token": "ghs_x" })))
        .expect(1)
        .mount(&server)
        .await;
    respond(&server, "GET", "/installation/repositories", 500, json!({})).await;
    respond(&server, "DELETE", "/installation/token", 204, json!(null)).await;
    let err = app(&server)
        .list_installation_repositories(7)
        .await
        .unwrap_err();
    assert_eq!(err, ForgeError::Api);
    let requests = server.received_requests().await.unwrap();
    let revoked = requests
        .iter()
        .filter(|r| r.method.as_str() == "DELETE")
        .count();
    assert_eq!(revoked, 1, "a failed discovery still revokes its token");
}

/// #249: a marker past the first 100 comments must be found and updated,
/// not missed (creating a duplicate status comment).
#[tokio::test]
async fn status_comment_marker_on_second_page_is_updated_not_duplicated() {
    use factory_core::forge::ForgeIssueApi;
    use factory_core::ids::WorkItemId;

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/app/installations/7/access_tokens"))
        .and(body_json(json!({
            "repository_ids": [99],
            "permissions": { "issues": "write" },
        })))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({ "token": "ghs_x" })))
        .mount(&server)
        .await;
    let work_item_id = WorkItemId::from_uuid(uuid::Uuid::from_u128(3));
    let marker = format!("<!-- factory:work-item:{work_item_id} -->");
    let page1: Vec<Value> = (0_i64..30)
        .map(|i| json!({ "id": i + 1, "body": "noise", "performed_via_github_app": { "id": 42 } }))
        .collect();
    for (page_no, body) in [
        (1, json!(page1)),
        (
            2,
            json!([{ "id": 777, "body": marker, "performed_via_github_app": { "id": 42 } }]),
        ),
    ] {
        Mock::given(method("GET"))
            .and(path("/repositories/99/issues/5/comments"))
            .and(query_param("per_page", "30"))
            .and(query_param("page", page_no.to_string()))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&server)
            .await;
    }
    Mock::given(method("PATCH"))
        .and(path("/repositories/99/issues/comments/777"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "id": 777, "body": "new" })))
        .expect(1)
        .mount(&server)
        .await;
    respond(&server, "DELETE", "/installation/token", 204, json!(null)).await;

    let id = app(&server)
        .upsert_issue_comment(&grant(), 5, work_item_id, None, "new body")
        .await
        .unwrap();
    assert_eq!(id, 777);
    let requests = server.received_requests().await.unwrap();
    let created = requests
        .iter()
        .filter(|r| r.method.as_str() == "POST" && r.url.path().ends_with("/comments"))
        .count();
    assert_eq!(
        created, 0,
        "second-page marker must be updated, not duplicated"
    );
}

/// #457: a page of max-size comments can exceed the scan cap; the scan
/// must halve the page size and restart from page 1, still finding the
/// marker, instead of failing transiently and never commenting.
#[tokio::test]
async fn oversized_comment_page_halves_and_restarts_scan() {
    use factory_core::forge::ForgeIssueApi;
    use factory_core::ids::WorkItemId;

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/app/installations/7/access_tokens"))
        .and(body_json(json!({
            "repository_ids": [99],
            "permissions": { "issues": "write" },
        })))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({ "token": "ghs_x" })))
        .mount(&server)
        .await;
    let work_item_id = WorkItemId::from_uuid(uuid::Uuid::from_u128(3));
    let marker = format!("<!-- factory:work-item:{work_item_id} -->");
    // 30 comments of 70_000 chars exceed the 2 MiB scan cap; at per_page=15
    // the first page carries the marker.
    let oversized: Vec<Value> = (0_i64..30)
        .map(|i| {
            json!({ "id": i + 1, "body": "x".repeat(70_000), "performed_via_github_app": { "id": 42 } })
        })
        .collect();
    Mock::given(method("GET"))
        .and(path("/repositories/99/issues/5/comments"))
        .and(query_param("per_page", "30"))
        .and(query_param("page", "1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!(oversized)))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/repositories/99/issues/5/comments"))
        .and(query_param("per_page", "15"))
        .and(query_param("page", "1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            { "id": 777, "body": marker, "performed_via_github_app": { "id": 42 } }
        ])))
        .mount(&server)
        .await;
    Mock::given(method("PATCH"))
        .and(path("/repositories/99/issues/comments/777"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "id": 777, "body": "new" })))
        .expect(1)
        .mount(&server)
        .await;
    respond(&server, "DELETE", "/installation/token", 204, json!(null)).await;

    let id = app(&server)
        .upsert_issue_comment(&grant(), 5, work_item_id, None, "new body")
        .await
        .unwrap();
    assert_eq!(id, 777);
    let requests = server.received_requests().await.unwrap();
    let created = requests
        .iter()
        .filter(|r| r.method.as_str() == "POST" && r.url.path().ends_with("/comments"))
        .count();
    assert_eq!(created, 0, "marker must be updated, not duplicated");
}

/// #314: a secondary rate limit (403 + Retry-After, or its body wording)
/// is transient, not revoked access.
#[tokio::test]
async fn secondary_rate_limits_are_transient() {
    for response in [
        ResponseTemplate::new(403).insert_header("retry-after", "60"),
        ResponseTemplate::new(403)
            .set_body_json(json!({ "message": "You have exceeded a secondary rate limit" })),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(response)
            .mount(&server)
            .await;
        let err = app(&server)
            .mint_token(&grant(), TokenScope::Read)
            .await
            .unwrap_err();
        assert!(err.is_transient(), "{err:?}");
    }
}

/// #314: a 422 on PR creation names GitHub's reason instead of a generic
/// unexpected-response error.
#[tokio::test]
async fn rejected_change_requests_name_githubs_reason() {
    let server = MockServer::start().await;
    respond(&server, "GET", "/repositories/99/pulls", 200, json!([])).await;
    respond(
        &server,
        "POST",
        "/repositories/99/pulls",
        422,
        json!({ "message": "Validation Failed", "errors": [{ "message": "No commits between main and factory/run-1" }] }),
    )
    .await;
    let input = ChangeRequestInput::new(
        "factory/run-1".into(),
        "main".into(),
        "t".into(),
        "b".into(),
    )
    .unwrap();
    let err = app(&server)
        .create_change_request(&ForgeToken::new("ghs_x".to_owned()), &grant(), &input, "")
        .await
        .unwrap_err();
    assert_eq!(
        err,
        ForgeError::Rejected("No commits between main and factory/run-1".to_owned())
    );
}

#[test]
fn error_detail_builds_text_from_resource_field_and_code() {
    // #423: GitHub sends no `message` for field errors such as a
    // missing base branch, so the detail must name the field.
    let detail = error_detail(
        br#"{"message":"Validation Failed","errors":[{"resource":"PullRequest","field":"base","code":"invalid"}]}"#,
    )
    .expect("detail");
    assert!(detail.contains("base"), "{detail}");
    assert!(detail.contains("PullRequest"), "{detail}");
    assert!(detail.contains("invalid"), "{detail}");
    // A present errors[].message still wins over the field text.
    let detail = error_detail(
        br#"{"message":"Validation Failed","errors":[{"message":"No commits between main and factory/run-1"}]}"#,
    )
    .expect("detail");
    assert_eq!(detail, "No commits between main and factory/run-1");
}

#[test]
fn error_detail_falls_back_to_the_top_level_message() {
    let detail = error_detail(br#"{"message":"Validation Failed"}"#).expect("detail");
    assert_eq!(detail, "Validation Failed");
    assert_eq!(error_detail(b"not json"), None);
}

/// #314: the bot-user lookup uses the minted token when one is given.
#[tokio::test]
async fn commit_author_lookup_is_authenticated() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/users/factory-test%5Bbot%5D"))
        .and(header("authorization", "Bearer ghs_x"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": 123, "login": "factory-test[bot]", "type": "Bot",
        })))
        .expect(1)
        .mount(&server)
        .await;
    let author = app(&server)
        .commit_author(Some(&ForgeToken::new("ghs_x".to_owned())))
        .await
        .unwrap();
    assert_eq!(author.name, "factory-test[bot]");
    assert_eq!(
        author.email,
        "123+factory-test[bot]@users.noreply.github.com"
    );
}
