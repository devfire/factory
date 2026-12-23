//! GitHub / GitLab REST wire shapes (URLs, request bodies, response objects).

use factory_core::forge::{ChangeRequestInput, ChangeRequestRef, ForgeKind, ForgeTarget};
use serde_json::{Value, json};

/// GitLab addresses a project by its URL-encoded full path.
fn encoded_project(target: &ForgeTarget) -> String {
    target.project.replace('/', "%2F")
}

pub(super) fn create_url(target: &ForgeTarget) -> String {
    match target.kind {
        ForgeKind::GitHub => format!("{}/repos/{}/pulls", target.api_base, target.project),
        ForgeKind::GitLab => format!(
            "{}/projects/{}/merge_requests",
            target.api_base,
            encoded_project(target)
        ),
    }
}

pub(super) fn list_existing_url(target: &ForgeTarget, head_branch: &str) -> String {
    // Encode query values with the form serializer (branch names carry `/`).
    let mut q = url::form_urlencoded::Serializer::new(String::new());
    match target.kind {
        ForgeKind::GitHub => {
            let owner = target.project.split('/').next().unwrap_or_default();
            format!(
                "{}/repos/{}/pulls?{}",
                target.api_base,
                target.project,
                q.append_pair("head", &format!("{owner}:{head_branch}"))
                    .append_pair("state", "open")
                    .finish()
            )
        }
        ForgeKind::GitLab => format!(
            "{}/projects/{}/merge_requests?{}",
            target.api_base,
            encoded_project(target),
            q.append_pair("source_branch", head_branch)
                .append_pair("state", "opened")
                .finish()
        ),
    }
}

pub(super) fn create_body(target: &ForgeTarget, input: &ChangeRequestInput) -> Value {
    match target.kind {
        ForgeKind::GitHub => json!({
            "title": input.title(),
            "body": input.body(),
            "head": input.head_branch(),
            "base": input.base_branch(),
        }),
        ForgeKind::GitLab => json!({
            "title": input.title(),
            "description": input.body(),
            "source_branch": input.head_branch(),
            "target_branch": input.base_branch(),
        }),
    }
}

/// Parse one forge API object into its persisted URL/number, if well-formed.
pub(super) fn parse_change_request(kind: ForgeKind, value: &Value) -> Option<ChangeRequestRef> {
    let (url_key, num_key) = match kind {
        ForgeKind::GitHub => ("html_url", "number"),
        ForgeKind::GitLab => ("web_url", "iid"),
    };
    let url = value.get(url_key)?.as_str()?;
    let number = value.get(num_key)?.as_u64()?;
    url::Url::parse(url)
        .is_ok_and(|u| u.scheme() == "https")
        .then(|| ChangeRequestRef {
            url: url.to_owned(),
            number,
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use factory_core::forge::ForgeConfig;

    #[test]
    fn builds_urls_and_bodies_per_forge() {
        let cfg = ForgeConfig::with_public_defaults();
        let input = ChangeRequestInput::new(
            "factory/run-1".into(),
            "main".into(),
            "t".into(),
            "b".into(),
        )
        .unwrap();
        let gh = cfg.resolve("https://github.com/o/r.git").unwrap();
        assert_eq!(create_url(&gh), "https://api.github.com/repos/o/r/pulls");
        assert_eq!(create_body(&gh, &input)["head"], "factory/run-1");
        let gl = cfg.resolve("https://gitlab.com/g/sub/p.git").unwrap();
        assert_eq!(
            list_existing_url(&gl, input.head_branch()),
            "https://gitlab.com/api/v4/projects/g%2Fsub%2Fp/merge_requests\
             ?source_branch=factory%2Frun-1&state=opened"
        );
        assert_eq!(create_body(&gl, &input)["target_branch"], "main");
    }

    #[test]
    fn parses_only_https_change_request_objects() {
        let ok = json!({"html_url": "https://github.com/o/r/pull/7", "number": 7});
        assert_eq!(
            parse_change_request(ForgeKind::GitHub, &ok).map(|r| r.number),
            Some(7)
        );
        let plain = json!({"html_url": "http://github.com/o/r/pull/7", "number": 7});
        assert_eq!(parse_change_request(ForgeKind::GitHub, &plain), None);
    }
}
