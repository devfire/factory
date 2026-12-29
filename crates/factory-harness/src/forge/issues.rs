//! GitHub App [`ForgeIssueApi`] implementation: bot-owned status comment
//! upserts and live collaborator write-permission verification (issue #146 Phase 2).

use async_trait::async_trait;
use factory_core::forge::{ForgeError, ForgeIssueApi, ForgeTaskApi, RepositoryGrant, TokenScope};
use factory_core::ids::WorkItemId;
use reqwest::{Method, StatusCode};
use serde::Deserialize;
use serde_json::json;

use super::{Failed, GitHubApp, decode, is_path_segment, send, send_capped};

/// Issue-comment scan page size. A comment body may be 64 KiB, so 100
/// comments can exceed even a large cap; 30 fit under `SCAN_CAP_BYTES`.
const COMMENT_PAGE_SIZE: usize = 30;
/// Scan cap, in pages: bounds the marker search on very busy issues instead
/// of paging without limit (100 pages still cover ~3000 comments).
const MAX_COMMENT_PAGES: u32 = 100;
/// Response cap for one scan page: 30 comments at the 64 KiB maximum.
const SCAN_CAP_BYTES: usize = 2 * 1024 * 1024;

#[derive(Deserialize)]
struct IssueComment {
    id: i64,
    #[serde(default)]
    body: String,
    #[serde(default)]
    performed_via_github_app: Option<CommentApp>,
}

#[derive(Deserialize)]
struct CommentApp {
    id: u64,
}

#[derive(Deserialize)]
struct CollaboratorPermission {
    permission: String,
}

#[async_trait]
impl ForgeIssueApi for GitHubApp {
    async fn upsert_issue_comment(
        &self,
        grant: &RepositoryGrant,
        issue_number: u64,
        work_item_id: WorkItemId,
        existing_comment_id: Option<i64>,
        body: &str,
    ) -> Result<i64, ForgeError> {
        let token = self.mint_token(grant, TokenScope::IssueComment).await?;
        let result = self
            .upsert_issue_comment_with_token(
                token.expose(),
                grant,
                issue_number,
                work_item_id,
                existing_comment_id,
                body,
            )
            .await;
        // Always revoke short-lived installation token regardless of outcome.
        self.revoke_token(&token).await;
        result
    }

    async fn sender_has_repo_write_access(
        &self,
        grant: &RepositoryGrant,
        username: &str,
    ) -> Result<bool, ForgeError> {
        if !is_path_segment(username) {
            return Ok(false);
        }
        let token = self.mint_token(grant, TokenScope::Read).await?;
        let path = format!(
            "/repositories/{}/collaborators/{username}/permission",
            grant.forge_repository_id
        );
        let request = self.request(Method::GET, &path).bearer_auth(token.expose());
        let answer = send(request).await;
        self.revoke_token(&token).await;
        match answer {
            Ok(bytes) => {
                let perm: CollaboratorPermission = decode(&bytes)?;
                Ok(matches!(
                    perm.permission.as_str(),
                    "admin" | "maintain" | "write"
                ))
            }
            Err(Failed {
                status: Some(StatusCode::NOT_FOUND),
                ..
            }) => Ok(false),
            Err(failed) => Err(failed.into_error(ForgeError::AccessRevoked)),
        }
    }
}

impl GitHubApp {
    async fn upsert_issue_comment_with_token(
        &self,
        token: &str,
        grant: &RepositoryGrant,
        issue_number: u64,
        work_item_id: WorkItemId,
        existing_comment_id: Option<i64>,
        body: &str,
    ) -> Result<i64, ForgeError> {
        // 1. Fast path: update the stored comment ID if present.
        if let Some(comment_id) = existing_comment_id {
            let patch_path = format!(
                "/repositories/{}/issues/comments/{comment_id}",
                grant.forge_repository_id
            );
            let req = self
                .request(Method::PATCH, &patch_path)
                .bearer_auth(token)
                .json(&json!({ "body": body }));
            match send(req).await {
                Ok(bytes) => {
                    let updated: IssueComment = decode(&bytes)?;
                    return Ok(updated.id);
                }
                // Deleted externally; fall through to marker scan / create.
                Err(Failed {
                    status: Some(StatusCode::NOT_FOUND),
                    ..
                }) => {}
                Err(failed) => return Err(failed.into_error(ForgeError::AccessRevoked)),
            }
        }

        // 2. Scan existing comments for our marker ONLY when authored by this
        //    GitHub App (`performed_via_github_app.id == self.app_id`), preventing
        //    untrusted users from spoofing the marker to hijack comment updates.
        let marker = format!("<!-- factory:work-item:{work_item_id} -->");
        let list_path = format!(
            "/repositories/{}/issues/{issue_number}/comments",
            grant.forge_repository_id
        );
        // Follow pagination: on a busy issue the marker can sit past the
        // first 100 (oldest) comments; stopping there would create a
        // second status comment instead of updating the existing one.
        for page in 1..=MAX_COMMENT_PAGES {
            let list_req = self
                .request(Method::GET, &list_path)
                .query(&[
                    ("per_page", COMMENT_PAGE_SIZE.to_string()),
                    ("page", page.to_string()),
                ])
                .bearer_auth(token);
            let comments: Vec<IssueComment> = decode(
                &send_capped(list_req, SCAN_CAP_BYTES)
                    .await
                    .map_err(|e| e.into_error(ForgeError::AccessRevoked))?,
            )?;
            let page_len = comments.len();
            if let Some(found) = comments.into_iter().rev().find(|c| {
                c.performed_via_github_app
                    .as_ref()
                    .is_some_and(|app| app.id == self.app_id)
                    && c.body.contains(&marker)
            }) {
                let patch_path = format!(
                    "/repositories/{}/issues/comments/{}",
                    grant.forge_repository_id, found.id
                );
                let req = self
                    .request(Method::PATCH, &patch_path)
                    .bearer_auth(token)
                    .json(&json!({ "body": body }));
                let updated: IssueComment = decode(
                    &send(req)
                        .await
                        .map_err(|e| e.into_error(ForgeError::AccessRevoked))?,
                )?;
                return Ok(updated.id);
            }
            if page_len < COMMENT_PAGE_SIZE {
                break;
            }
        }

        // 3. Create a fresh status comment.
        let create_req = self
            .request(Method::POST, &list_path)
            .bearer_auth(token)
            .json(&json!({ "body": body }));
        let created: IssueComment = decode(
            &send(create_req)
                .await
                .map_err(|e| e.into_error(ForgeError::AccessRevoked))?,
        )?;
        Ok(created.id)
    }
}
