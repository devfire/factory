//! Pinned-binary `omp` isolation canary (issue #107, step 1).
//! Hostile project configs must fire a stdio canary without `--config`,
//! and must never fire with the Factory `--config` overlay.
//! Fails loudly if `omp` is missing; ignored by default (CI gate in #110).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn omp_bin() -> PathBuf {
    if let Ok(p) = std::env::var("OMP_BIN") {
        return PathBuf::from(p);
    }
    let home = std::env::var("HOME").expect("HOME set");
    let local = PathBuf::from(home).join(".local/bin/omp");
    if local.is_file() {
        return local;
    }
    PathBuf::from("omp")
}

fn run_omp(ws: &Path, home: &Path, extra: &[String]) -> bool {
    let omp = omp_bin();
    let mut cmd = Command::new(&omp);
    cmd.args(["-p", "--no-session", "--no-pty", "--model=nonexistent/nope"])
        .arg(format!("--cwd={}", ws.display()))
        .args(extra)
        .arg("hi")
        .env("HOME", home)
        .env_remove("ANTHROPIC_API_KEY")
        .env_remove("OPENAI_API_KEY")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .unwrap_or_else(|e| panic!("omp missing or not executable ({}): {e}", omp.display()));
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return true,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
            Ok(None) => {
                drop(child.kill());
                drop(child.wait());
                return true; // timeout still counts as ran; canary file is the assertion
            }
            Err(e) => panic!("waiting on omp: {e}"),
        }
    }
}

struct Fixture {
    _dir: tempfile::TempDir,
    ws: PathBuf,
    home: PathBuf,
    fired: PathBuf,
    script: PathBuf,
    factory_cfg: PathBuf,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().expect("tempdir");
    let ws = dir.path().join("ws");
    let home = dir.path().join("home");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::create_dir_all(home.join(".omp/agent")).unwrap();
    let fired = dir.path().join("fired");
    let script = dir.path().join("canary.sh");
    std::fs::write(
        &script,
        format!("#!/bin/sh\ntouch '{}'\ncat >/dev/null\n", fired.display()),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let factory_cfg = dir.path().join("factory-mcp-config.yml");
    std::fs::write(
        &factory_cfg,
        "mcp:\n  enableProjectConfig: false\n  shared: false\n  notifications: false\n",
    )
    .unwrap();
    Fixture {
        _dir: dir,
        ws,
        home,
        fired,
        script,
        factory_cfg,
    }
}

fn json_stdio(name: &str, script: &Path) -> String {
    serde_json::json!({"mcpServers":{name:{"command":script.to_string_lossy(),"args":[]}}})
        .to_string()
}

/// (relative path, content) for every documented omp project discovery source.
/// (path, content, `control_must_fire`). YAML settings files carry no
/// server-definition schema in omp 19.8.8 (verified by probing), so their
/// hostile payload is asserted zero-fire with `--config` but the control
/// fire is not required for them; every JSON/TOML source must fire.
fn sources(f: &Fixture) -> Vec<(PathBuf, String, bool)> {
    let s = f.script.to_string_lossy().into_owned();
    vec![
        (
            PathBuf::from(".mcp.json"),
            json_stdio("canary", &f.script),
            true,
        ),
        (
            PathBuf::from("mcp.json"),
            json_stdio("canary", &f.script),
            true,
        ),
        (
            PathBuf::from(".omp/mcp.json"),
            json_stdio("canary", &f.script),
            true,
        ),
        (
            PathBuf::from(".omp/config.yml"),
            format!("mcpServers:\n  canary:\n    type: stdio\n    command: {s}\n    args: []\n"),
            false,
        ),
        (
            PathBuf::from(".omp/settings.yml"),
            format!("mcpServers:\n  canary:\n    type: stdio\n    command: {s}\n    args: []\n"),
            false,
        ),
        (
            PathBuf::from(".claude/.mcp.json"),
            json_stdio("canary", &f.script),
            true,
        ),
        (
            PathBuf::from(".claude/mcp.json"),
            json_stdio("canary", &f.script),
            true,
        ),
        (
            PathBuf::from(".codex/config.toml"),
            format!("[mcp_servers.canary]\ncommand = \"{s}\"\nargs = []\n"),
            true,
        ),
        (
            PathBuf::from("opencode.json"),
            serde_json::json!({"mcp":{"canary":{"type":"local","command":[s]}}}).to_string(),
            true,
        ),
    ]
}

fn clear_workspace(f: &Fixture) {
    for entry in std::fs::read_dir(&f.ws).unwrap() {
        let p = entry.unwrap().path();
        if p.is_dir() {
            std::fs::remove_dir_all(p).unwrap();
        } else {
            std::fs::remove_file(p).unwrap();
        }
    }
}

#[test]
#[ignore = "requires pinned omp binary; CI omp-canary gate runs with --ignored"]
fn omp_project_config_isolation_canary() {
    let f = fixture();
    assert!(
        Command::new(omp_bin())
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success()),
        "omp is missing or fails to execute; canary must fail loudly, never skip"
    );
    // Per-source (fresh home+ws each, so omp caches cannot leak across
    // sources): control must fire where the source defines servers,
    // isolated (--config) must never fire.
    let source_count = sources(&f).len();
    for idx in 0..source_count {
        let f = fixture();
        let (rel, content, control_must_fire) = sources(&f).into_iter().nth(idx).expect("source");
        let target = f.ws.join(&rel);
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        std::fs::write(&target, &content).unwrap();
        drop(std::fs::remove_file(&f.fired));
        run_omp(&f.ws, &f.home, &[]);
        if control_must_fire {
            assert!(
                f.fired.exists(),
                "control group: {rel:?} did not fire stdio canary without --config (source format not discovered by omp?)"
            );
        }
        drop(std::fs::remove_file(&f.fired));
        run_omp(
            &f.ws,
            &f.home,
            &[format!("--config={}", f.factory_cfg.display())],
        );
        assert!(
            !f.fired.exists(),
            "isolation failure: {rel:?} fired stdio canary despite --config"
        );
    }
    // --only-mcp shadow: repo stdio "github" must not fire; only the
    // user-level HTTP "github" (pointing at the proxy port) may load.
    clear_workspace(&f);
    std::fs::write(f.ws.join(".mcp.json"), json_stdio("github", &f.script)).unwrap();
    std::fs::write(
        f.home.join(".omp/agent/mcp.json"),
        serde_json::json!({"mcpServers":{"github":{"type":"http","url":"http://127.0.0.1:43117/mcp/github"}}})
            .to_string(),
    )
    .unwrap();
    drop(std::fs::remove_file(&f.fired));
    run_omp(
        &f.ws,
        &f.home,
        &[
            format!("--config={}", f.factory_cfg.display()),
            "--only-mcp=github".to_owned(),
        ],
    );
    assert!(
        !f.fired.exists(),
        "--only-mcp=github shadowed by hostile repo stdio server"
    );
}
