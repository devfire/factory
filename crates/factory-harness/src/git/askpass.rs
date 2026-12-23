//! Brokered git credentials delivered through a temporary `GIT_ASKPASS`.

use super::ws_err;
use crate::forge::GitAuth;
use factory_core::error::HarnessError;
use std::path::Path;
use tokio::process::Command;

/// Askpass script (issue #80): echoes credentials only for an anchored
/// `Username for 'https://...': ` or `Password for 'https://...': ` prompt
/// whose authority host (case-folded ASCII) exactly equals the brokered
/// host. Prompt prefix and closing `': ` are matched strictly, quotes,
/// backslashes, whitespace, control chars, colons (ports / user:pass), and
/// multiple `@` signs are rejected, and path/query/fragment are stripped
/// *before* userinfo so `@` in the path cannot smuggle a foreign host past
/// the check. Output uses `printf '%s\n'` so tokens starting with `-n`/`-e`
/// or containing backslashes are emitted verbatim.
const ASKPASS_SCRIPT: &str = r#"#!/bin/sh
[ "$#" -eq 1 ] || exit 1
prompt="$1"
case "$prompt" in
  "Username for 'https://"*"': ")
    kind=user
    rest=${prompt#"Username for 'https://"}
    ;;
  "Password for 'https://"*"': ")
    kind=pass
    rest=${prompt#"Password for 'https://"}
    ;;
  *)
    exit 1
    ;;
esac
url=${rest%"': "}
case "$url" in
  *\'*|*\\*|*[[:space:]]*|*[[:cntrl:]]*) exit 1;;
esac
auth=${url%%/*}
auth=${auth%%\?*}
auth=${auth%%#*}
case "$auth" in
  @*|*:*|*@*@*) exit 1;;
esac
host=${auth##*@}
case "$host" in
  ''|-*) exit 1;;
esac
host=$(LC_ALL=C printf '%s' "$host" | LC_ALL=C tr 'A-Z' 'a-z') || exit 1
[ -n "$FACTORY_GIT_HOST" ] && [ "$host" = "$FACTORY_GIT_HOST" ] || exit 1
case "$kind" in
  user) printf '%s\n' "$FACTORY_GIT_USERNAME";;
  pass) printf '%s\n' "$FACTORY_GIT_TOKEN";;
  *) exit 1;;
esac
"#;

fn write_executable_script(path: &Path, contents: &str) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o700);
    }
    let mut file = opts.open(path)?;
    file.write_all(contents.as_bytes())?;
    file.flush()
}

/// Brokered credentials (#11): token only in host git env via temp
/// `GIT_ASKPASS`, deleted on return. Askpass echoes it only when the
/// prompt's URL host (userinfo stripped, so `github.com@attacker` fails)
/// exactly equals the brokered host; else fails closed. Also tightens
/// `GIT_ALLOW_PROTOCOL` to `https` so git cannot downgrade protocols while
/// credentials are in its environment.
pub(super) fn apply_askpass(
    cmd: &mut Command,
    auth: &GitAuth,
) -> Result<tempfile::TempDir, HarnessError> {
    let host = auth.host().trim().to_ascii_lowercase();
    if host.is_empty()
        || host.starts_with('-')
        || host.contains([':', '/', '\\', '\'', '@'])
        || host.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(ws_err("invalid brokered git host", false));
    }
    let fail = || ws_err("failed to stage brokered git credentials", true);
    let dir = tempfile::tempdir().map_err(|_| fail())?;
    let script = dir.path().join("askpass.sh");
    write_executable_script(&script, ASKPASS_SCRIPT).map_err(|_| fail())?;
    cmd.env("GIT_ALLOW_PROTOCOL", "https")
        .env("GIT_ASKPASS", &script)
        .env("FACTORY_GIT_USERNAME", &auth.username)
        .env("FACTORY_GIT_HOST", &host)
        .env("FACTORY_GIT_TOKEN", auth.token());
    Ok(dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    fn run_askpass_with(host: &str, args: &[&str], token: &str) -> (bool, String) {
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("askpass.sh");
        write_executable_script(&script, ASKPASS_SCRIPT).unwrap();
        // Run through `sh`: exec'ing a just-written file fails with ETXTBSY
        // while a parallel test's forked child still holds the write handle.
        let out = std::process::Command::new("/bin/sh")
            .arg(&script)
            .args(args)
            .env("FACTORY_GIT_HOST", host)
            .env("FACTORY_GIT_USERNAME", "git-user")
            .env("FACTORY_GIT_TOKEN", token)
            .output()
            .unwrap();
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
        )
    }

    #[cfg(unix)]
    fn run_askpass(prompt: &str, token: &str) -> (bool, String) {
        run_askpass_with("github.com", &[prompt], token)
    }

    #[cfg(unix)]
    #[test]
    fn askpass_script_passes_posix_sh_syntax_check_with_0700_mode() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("askpass.sh");
        write_executable_script(&script, ASKPASS_SCRIPT).unwrap();
        let mode = std::fs::metadata(&script).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        let out = std::process::Command::new("/bin/sh")
            .arg("-n")
            .arg(&script)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "sh -n failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[cfg(unix)]
    #[test]
    fn askpass_only_serves_brokered_https_host() {
        // Valid GitHub & GitLab prompts; tokens starting with `-n`/`-e` or
        // containing backslashes / printf format specifiers must survive verbatim.
        for token in ["-n tok\\en", "-e %s %n 'quote'"] {
            let (ok, out) = run_askpass("Username for 'https://github.com': ", token);
            assert!(ok && out == "git-user\n", "{ok} {out:?}");
            let (ok, out) = run_askpass("Password for 'https://github.com': ", token);
            assert!(ok && out == format!("{token}\n"), "{ok} {out:?}");
        }
        // Mixed-case host (git preserves repo_url host casing) and GitLab paths.
        let (ok, out) = run_askpass("Username for 'https://GitHub.com': ", "tok");
        assert!(ok && out == "git-user\n", "{ok} {out:?}");
        let (ok, out) = run_askpass_with(
            "gitlab.com",
            &["Password for 'https://oauth2@gitlab.com/group/sub/repo.git': "],
            "gl-tok",
        );
        assert!(ok && out == "gl-tok\n", "{ok} {out:?}");
        // `username` in userinfo/path must NOT misclassify a Password prompt
        // as Username, and `password` in path must not misclassify Username.
        let (ok, out) = run_askpass(
            "Password for 'https://username@github.com/org/username-service.git': ",
            "tok",
        );
        assert!(ok && out == "tok\n", "{ok} {out:?}");
        let (ok, out) = run_askpass(
            "Username for 'https://github.com/org/password-service.git': ",
            "tok",
        );
        assert!(ok && out == "git-user\n", "{ok} {out:?}");
        // Userinfo and path are fine once the real host is the authority.
        let (ok, out) = run_askpass(
            "Password for 'https://oauth2@github.com/org/repo.git': ",
            "tok",
        );
        assert!(ok && out == "tok\n", "{ok} {out:?}");
        for prompt in [
            // Plaintext downgrade.
            "Password for 'http://github.com': ",
            // Quoted `'https://` smuggled inside an http URL's path.
            "Password for 'http://attacker.com/'https://github.com': ",
            // `https://` smuggled inside an http URL's path.
            "Password for 'http://attacker.com/https://github.com': ",
            // Backslash authority confusion.
            "Password for 'https://attacker.com\\@github.com': ",
            // `@` in the path/query/fragment must not turn authority into github.com.
            "Password for 'https://attacker.com/x@github.com': ",
            "Password for 'https://attacker.com?x@github.com': ",
            "Password for 'https://attacker.com#x@github.com': ",
            // Brokered host as userinfo, attacker as authority.
            "Password for 'https://github.com@attacker.com': ",
            // Multiple `@` signs in authority (parser differential).
            "Password for 'https://user@attacker.com@github.com': ",
            // Empty userinfo or colon in userinfo.
            "Password for 'https://@github.com': ",
            "Password for 'https://user:pass@github.com': ",
            // Unexpected port.
            "Password for 'https://github.com:8443/x': ",
            // Different host or FQDN trailing dot.
            "Password for 'https://gitlab.com': ",
            "Password for 'https://github.com.': ",
            // Unclosed / embedded single quote or unanchored prefix/suffix.
            "Password for 'https://github.com",
            "Password for 'https://github.com'foo'bar': ",
            "Password for 'https://github.com': extra",
            "prefix Password for 'https://github.com': ",
            // Whitespace / control characters in URL.
            "Password for 'https://github.com\n': ",
            "Password for 'https://github.com\t': ",
            "Password for 'https://github.com\r': ",
            // Non-username/password prompt must fail closed, never emit token.
            "Passphrase for 'https://github.com': ",
            // No quoted https URL at all, or empty host.
            "Password for https://github.com: ",
            "Password for 'https://': ",
        ] {
            let (ok, out) = run_askpass(prompt, "tok");
            assert!(!ok && out.is_empty(), "{prompt:?}: {ok} {out:?}");
        }
        // Wrong argument counts and empty FACTORY_GIT_HOST fail closed.
        let (ok, out) = run_askpass_with("github.com", &[], "tok");
        assert!(!ok && out.is_empty());
        let (ok, out) = run_askpass_with(
            "github.com",
            &["Password for 'https://github.com': ", "extra"],
            "tok",
        );
        assert!(!ok && out.is_empty());
        let (ok, out) = run_askpass_with("", &["Password for 'https://': "], "tok");
        assert!(!ok && out.is_empty());
    }
}
