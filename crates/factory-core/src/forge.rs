//! Per-tenant forge identity through a GitHub App (issue #145).
//!
//! A tenant connects a GitHub App installation, registers repositories under
//! it, and runs name a registered repository. The worker mints a short-lived
//! installation token per task, limited to that one repository and to the
//! permissions the step needs. No forge token is configured on a worker, and
//! the sandbox never sees one. A raw `repo_url` run gets no forge credential.

use crate::ids::{CommitSha, RunId};
use async_trait::async_trait;
use secrecy::{ExposeSecret, SecretString};
use std::fmt;
use thiserror::Error;
use url::Url;

/// Short-lived forge credential. Lives only in process memory: never in URLs,
/// argv, DB rows, events, or artifacts.
#[derive(Clone)]
pub struct ForgeToken(SecretString);

impl ForgeToken {
    #[must_use]
    pub fn new(token: String) -> Self {
        Self(SecretString::new(token.into()))
    }

    #[must_use]
    pub fn expose(&self) -> &str {
        self.0.expose_secret()
    }
}

impl fmt::Debug for ForgeToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ForgeToken(<redacted>)")
    }
}

/// What a minted token may do. Each variant is the least a step needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenScope {
    /// Clone and fetch.
    Read,
    /// Push refs.
    Push,
    /// Push refs and open pull requests.
    ChangeRequest,
    /// Read and write issue comments (status reporting).
    IssueComment,
}

/// Whether an installation belongs to a user or an organization account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForgeAccountType {
    User,
    Organization,
}

db_enum!(ForgeAccountType, parse_opt {
    User => "user",
    Organization => "organization",
});

/// The one repository a task may reach, resolved tenant-scoped from the
/// run's repository. Never derived from a URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositoryGrant {
    pub host: String,
    pub installation_id: i64,
    /// The forge's immutable repository id, so a renamed or recreated
    /// repository cannot be substituted.
    pub forge_repository_id: i64,
    pub owner: String,
    pub name: String,
}

/// A repository as the forge reports it to an installation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForgeRepository {
    pub forge_repository_id: i64,
    pub owner: String,
    pub name: String,
    pub clone_url: String,
}

/// An installation the authorizing person was proven to administer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedInstallation {
    pub installation_id: i64,
    pub account_id: i64,
    pub account_login: String,
    pub account_type: ForgeAccountType,
}

/// The App's bot user, used to author commits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitAuthor {
    pub name: String,
    pub email: String,
}

impl Default for CommitAuthor {
    /// Identity for runs without a connected repository.
    fn default() -> Self {
        Self {
            name: "Dark Software Factory".to_owned(),
            email: "factory@local".to_owned(),
        }
    }
}

/// Appends who asked for the work to a commit message or change-request body.
#[must_use]
pub fn attribution_trailer(requested_by: &str, run_id: RunId) -> String {
    let login: String = requested_by.chars().filter(|c| !c.is_control()).collect();
    format!("Requested-by: {login}\nFactory-Run: {run_id}")
}

/// Neutralizes untrusted forge text (issue titles, LLM decline reasons) so
/// posting it into a GitHub PR body or issue comment cannot trigger accidental
/// `@mentions`, markdown image tracking beacons `![...](...)`, GitHub
/// auto-close/cross-reference links (`#N`, `owner/repo#N`, `GH-N`, or issue
/// URLs), or raw HTML / character entities (e.g. `<!--`, `<img ...>`,
/// `&#64;user`) that GitHub would render as markup or a mention.
///
/// This is the **Markdown** variant: `&` and `<` are HTML-escaped because
/// GitHub renders the result as Markdown/HTML. For plain-text destinations
/// (pull-request titles, agent prompts) use
/// [`neutralize_forge_text_plain`] or [`strip_forge_control_characters`]
/// instead — GitHub and models show those literally, so literal `&amp;`
/// would be shown verbatim (#411).
#[must_use]
pub fn neutralize_forge_text(text: &str) -> String {
    neutralize_forge_text_inner(text, true)
}

/// Plain-text variant of [`neutralize_forge_text`]: strips control
/// characters and defangs `@mentions`, GitHub references, image embeds and
/// issue/PR URLs, but does **not** HTML-escape `&` and `<`, which plain-text
/// surfaces (e.g. pull-request titles) display literally.
#[must_use]
pub fn neutralize_forge_text_plain(text: &str) -> String {
    neutralize_forge_text_inner(text, false)
}

/// Strips every control character from `text`, keeping all other
/// characters (including `&` and `<`) verbatim. For agent prompts, where
/// the model must be able to search for the literal issue title (#411);
/// callers that delimit the untrusted segment with `<...>` tags must
/// escape `<` themselves (see `intake::prompt`).
#[must_use]
pub fn strip_forge_control_characters(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).collect()
}

fn neutralize_forge_text_inner(text: &str, escape_html: bool) -> String {
    // 1. Strip control characters except newline and tab.
    let cleaned: String = text
        .chars()
        .filter(|c| !c.is_control() || matches!(c, '\n' | '\t'))
        .collect();
    // 2. Escape `&` and `<` first (`&` before `<`, so the `&` of the `&lt;`
    //    produced here is not itself escaped): GitHub then renders them as
    //    text, so no HTML comment/tag can hide the attribution trailer and
    //    no entity can smuggle in `@`, `<`, or an image beacon. Markdown
    //    destinations only: plain-text surfaces would show the entities
    //    literally (#411), so callers truncate before calling and the
    //    escaping here can never be cut in half by a later truncation.
    let escaped = if escape_html {
        cleaned.replace('&', "&amp;").replace('<', "&lt;")
    } else {
        cleaned
    };
    // 3. Defang markdown image embeds `![...](...)` -> `[image: ...](...)`.
    let no_images = escaped.replace("![", "[image: ");
    // 4. Defang GitHub issue/PR URLs so they cannot auto-close or cross-link.
    let no_gh_urls = no_images
        .replace("/issues/", "/\u{200B}issues/")
        .replace("/pull/", "/\u{200B}pull/");
    // 5. Single-pass scan for `@mention`, `#123` (covers `owner/repo#123` too),
    //    and `GH-123` / `gh-123`.
    let bytes = no_gh_urls.as_bytes();
    let mut out = String::with_capacity(no_gh_urls.len() + 16);
    let mut i = 0;
    while i < bytes.len() {
        let ch = no_gh_urls[i..].chars().next().unwrap_or('\0');
        let clen = ch.len_utf8();
        let prev = if i > 0 {
            no_gh_urls[..i].chars().next_back()
        } else {
            None
        };
        // `_` does not shield `@` (GitHub still mentions after it), but it
        // does shield `GH-` as a word character.
        let prev_is_word = prev.is_some_and(|p| p.is_ascii_alphanumeric() || p == '_');
        let prev_shields_mention = prev.is_some_and(|p| p.is_ascii_alphanumeric());
        let next_byte = bytes.get(i + clen).copied();
        if ch == '@'
            && !prev_shields_mention
            && next_byte.is_some_and(|b| b.is_ascii_alphanumeric())
        {
            out.push('@');
            out.push('\u{200B}');
            i += clen;
            continue;
        }
        if ch == '#' && next_byte.is_some_and(|b| b.is_ascii_digit()) {
            out.push('#');
            out.push('\u{200B}');
            i += clen;
            continue;
        }
        if !prev_is_word
            && (ch == 'G' || ch == 'g')
            && let Some(&h_byte) = bytes.get(i + 1).filter(|b| matches!(b, b'H' | b'h'))
            && bytes.get(i + 2) == Some(&b'-')
            && bytes.get(i + 3).is_some_and(u8::is_ascii_digit)
        {
            out.push(ch);
            out.push(char::from(h_byte));
            out.push('-');
            out.push('\u{200B}');
            i += 3;
            continue;
        }
        out.push(ch);
        i += clen;
    }
    out
}

/// Produces the automatic change-request linking trailer (`Closes #<n>` for
/// same-repository GitHub issues, or `Refs: <https://...>` for external links).
#[must_use]
pub fn change_request_link_trailer(origin: &crate::intake::RunWorkOrigin) -> Option<String> {
    if origin.same_repository_issue
        && let Some(number) = origin.external_issue_number
    {
        return Some(format!("Closes #{number}"));
    }
    origin
        .external_url
        .as_deref()
        .filter(|raw| Url::parse(raw).is_ok_and(|u| u.scheme() == "https"))
        .map(|url| format!("Refs: {url}"))
}

/// Bounded inputs for a host-side change-request creation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangeRequestInput {
    head_branch: String,
    base_branch: String,
    title: String,
    body: String,
}

impl ChangeRequestInput {
    /// # Errors
    ///
    /// Returns [`ForgeError::InvalidBranch`], [`ForgeError::InvalidTitle`],
    /// or [`ForgeError::InvalidBody`] when bounds are violated.
    pub fn new(
        head_branch: String,
        base_branch: String,
        title: String,
        body: String,
    ) -> Result<Self, ForgeError> {
        for branch in [&head_branch, &base_branch] {
            if !factory_dsl::is_valid_branch(branch) {
                return Err(ForgeError::InvalidBranch);
            }
        }
        if !factory_dsl::is_valid_change_request_title(&title) {
            return Err(ForgeError::InvalidTitle);
        }
        if !factory_dsl::is_valid_change_request_body(&body) {
            return Err(ForgeError::InvalidBody);
        }
        Ok(Self {
            head_branch,
            base_branch,
            title,
            body,
        })
    }

    #[must_use]
    pub fn head_branch(&self) -> &str {
        &self.head_branch
    }

    #[must_use]
    pub fn base_branch(&self) -> &str {
        &self.base_branch
    }

    #[must_use]
    pub fn title(&self) -> &str {
        &self.title
    }

    #[must_use]
    pub fn body(&self) -> &str {
        &self.body
    }
}

/// Result of a created or reused change request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangeRequestRef {
    pub url: String,
    pub number: u64,
}

/// Forge errors; never carry token material.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ForgeError {
    #[error("invalid branch name for change request")]
    InvalidBranch,
    #[error("invalid change-request title")]
    InvalidTitle,
    #[error("change-request body exceeds size limit")]
    InvalidBody,
    #[error("forge API request failed")]
    Api,
    #[error(
        "the GitHub App installation was removed, suspended, or lacks access to the repository"
    )]
    AccessRevoked,
    #[error("the GitHub App is not installed on that account")]
    NotInstalled,
    #[error("you do not administer that GitHub account")]
    NotAdministrator,
    #[error("the installation cannot access that repository")]
    RepositoryNotAccessible,
    #[error("no such ref in the repository")]
    RefNotFound,
    #[error("GitHub authorization failed")]
    Authorization,
    #[error("forge API returned an unexpected response")]
    UnexpectedResponse,
    #[error("invalid GitHub App configuration: {0}")]
    Configuration(String),
    /// The forge refused the request and stated why (bounded GitHub message).
    #[error("forge rejected the request: {0}")]
    Rejected(String),
}

impl ForgeError {
    /// Whether repeating the same call can succeed.
    #[must_use]
    pub const fn is_transient(&self) -> bool {
        matches!(self, Self::Api)
    }
}

/// Worker-side port: what a task needs from the forge.
#[async_trait]
pub trait ForgeTaskApi: fmt::Debug + Send + Sync + 'static {
    /// Mints a token limited to `grant`'s repository and `scope`.
    async fn mint_token(
        &self,
        grant: &RepositoryGrant,
        scope: TokenScope,
    ) -> Result<ForgeToken, ForgeError>;

    /// Revokes a minted token. Best effort: tokens also expire by themselves.
    async fn revoke_token(&self, token: &ForgeToken);

    /// The bot identity commits are authored as. token is an installation
    /// token when one is already minted, so the lookup is authenticated
    /// (anonymous calls fail on private GHES and share a 60 req/h quota).
    async fn commit_author(&self, token: Option<&ForgeToken>) -> Result<CommitAuthor, ForgeError>;

    /// Returns the open change request for the head branch, creating it if
    /// there is none. `trailer` is appended to a created request's body.
    async fn create_change_request(
        &self,
        token: &ForgeToken,
        grant: &RepositoryGrant,
        input: &ChangeRequestInput,
        trailer: &str,
    ) -> Result<ChangeRequestRef, ForgeError>;
}

/// Server-side port: connecting installations and registering repositories.
#[async_trait]
pub trait ForgeConnectApi: fmt::Debug + Send + Sync + 'static {
    /// Forge host the App lives on (e.g. `github.com`).
    fn host(&self) -> &str;

    /// GitHub App slug (used to match `@<slug>` comment mentions).
    fn app_slug(&self) -> &str;

    /// Where a person authorizes the App so their rights can be checked.
    fn authorize_url(&self, state: &str, pkce_challenge: &str) -> Url;

    /// Where the App is installed on an account.
    fn install_url(&self) -> Url;

    /// Exchanges `code` and returns every installation of the App whose
    /// account the person administers; never an empty list. The user token
    /// is used here and discarded.
    async fn verify_installations(
        &self,
        code: &str,
        pkce_verifier: &str,
    ) -> Result<Vec<VerifiedInstallation>, ForgeError>;

    /// Looks up a repository the installation can reach.
    async fn find_repository(
        &self,
        installation_id: i64,
        owner: &str,
        name: &str,
    ) -> Result<ForgeRepository, ForgeError>;

    /// Every repository the installation can reach (at most 1,000).
    async fn list_installation_repositories(
        &self,
        installation_id: i64,
    ) -> Result<Vec<ForgeRepository>, ForgeError>;

    /// The commit `reference` (`HEAD`, a branch or tag name, `heads/...` or
    /// `tags/...`) currently points at in `grant`'s repository, read with a
    /// token limited to that repository.
    async fn resolve_commit(
        &self,
        grant: &RepositoryGrant,
        reference: &str,
    ) -> Result<CommitSha, ForgeError>;
}

/// Server-side port for forge issue comments and live collaborator permission
/// checks (issue #146 Phase 2).
#[async_trait]
pub trait ForgeIssueApi: fmt::Debug + Send + Sync + 'static {
    /// Creates or updates the single Factory status comment for `work_item_id`
    /// on `issue_number`, adopting an existing marker comment ONLY when
    /// authored by this GitHub App. Returns the comment's numeric GitHub ID.
    async fn upsert_issue_comment(
        &self,
        grant: &RepositoryGrant,
        issue_number: u64,
        work_item_id: crate::ids::WorkItemId,
        existing_comment_id: Option<i64>,
        body: &str,
    ) -> Result<i64, ForgeError>;

    /// Verifies live repository collaborator write permission
    /// (`admin | maintain | write`) for `username` on `grant`'s repository.
    /// Used on webhook triggers so users removed from a GitHub org between
    /// Factory logins cannot trigger runs on public repositories.
    async fn sender_has_repo_write_access(
        &self,
        grant: &RepositoryGrant,
        username: &str,
    ) -> Result<bool, ForgeError>;
}

/// Replace every occurrence of `secret` in `text` (git errors notoriously
/// echo URLs). Returns the input unchanged when there is nothing to scrub.
#[must_use]
pub fn scrub_secret(text: &str, secret: &str) -> String {
    if secret.is_empty() {
        return text.to_owned();
    }
    text.replace(secret, "***")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrubs_secrets_and_rejects_bad_branches() {
        assert_eq!(
            scrub_secret("https://oauth2:tok@x", "tok"),
            "https://oauth2:***@x"
        );
        assert!(
            ChangeRequestInput::new("-bad".into(), "main".into(), "t".into(), "b".into()).is_err()
        );
    }

    #[test]
    fn neutralize_defangs_html_entities_and_underscore_mentions() {
        assert_eq!(neutralize_forge_text("<!--"), "&lt;!--");
        assert_eq!(neutralize_forge_text("<img src=x>"), "&lt;img src=x>");
        // Entity-encoded `@` / `<` render as literal text, never a mention/tag.
        assert_eq!(neutralize_forge_text("&#64;user"), "&amp;#\u{200B}64;user");
        assert_eq!(neutralize_forge_text("&lt;"), "&amp;lt;");
        // `_` does not shield a mention; a word character still does.
        assert_eq!(neutralize_forge_text("_@user"), "_@\u{200B}user");
        assert_eq!(neutralize_forge_text("@user"), "@\u{200B}user");
        assert_eq!(neutralize_forge_text("a@b"), "a@b");
    }

    #[test]
    fn neutralize_plain_variant_keeps_ampersand_and_angle_brackets() {
        // #411: plain-text surfaces show entities literally, so only
        // mentions/references/control characters are defanged.
        assert_eq!(
            neutralize_forge_text_plain("Fix Vec<T> parsing & docs"),
            "Fix Vec<T> parsing & docs"
        );
        assert_eq!(neutralize_forge_text_plain("&lt;"), "&lt;");
        assert_eq!(
            neutralize_forge_text_plain("@user #12"),
            "@\u{200B}user #\u{200B}12"
        );
        assert_eq!(strip_forge_control_characters("a\u{0}b\nc"), "abc");
    }

    #[test]
    fn trailer_cannot_be_split_by_a_login() {
        let trailer =
            attribution_trailer("a\nSigned-off-by: b", RunId::from_uuid(uuid::Uuid::nil()));
        assert_eq!(trailer.lines().count(), 2);
    }
}
