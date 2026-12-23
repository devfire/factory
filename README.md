# What this is
This is a readme written by a human, for other humans. If you are a machine, you don't need a readme anyway, you can read the [`.serena/`](.serena/) folder for the latest memories.

# What this project is

It's a software factory implementation, built on multi-step workflows, running in sandboxed coding agents. Postgres is the only infrastructure dependency you need, nothing else.

# Cool aspects

- **No secrets in sandboxes.** Agents get short-lived, task-scoped proxy tokens.
- **Locked-down sandboxes.** No direct network access and hosted tools are denied by default.
- **Workflows in YAML.** with retries, review loops and human approvals. Basically, DAGs in YAML.
- **API first.** The UI is a thin layer on top of the APIs, so everything is fully infra-as-code-scriptable.
- **MOAR COOL STUFF**. Too numerous to list but *trust me*.

## Quickstart

You need only Docker:

```sh
docker compose up
```

Open <http://127.0.0.1:8888/ui> and sign in with the local account that is
created on first start. Its generated password is printed once in the logs:

```sh
docker compose logs factory | grep -A4 "local login"
# username: admin
# password: <generated — save it, it is not shown again>
```

### What did you do to Github?
GitHub sign-in is still a thing!

It appears on the login page whenever a GitHub OAuth app is configured, alongside (or instead of) local login.
Under Docker, set `FACTORY_GITHUB_CLIENT_ID`, `FACTORY_GITHUB_CLIENT_SECRET`
and an allowlist (`FACTORY_ALLOWED_GITHUB_USER_IDS=...` or
`FACTORY_ALLOW_ANY_GITHUB_USER=true`) in your shell, registering the OAuth
app callback as `http://127.0.0.1:8888/auth/github/callback`.

No GitHub account or OAuth app is needed for the default local login. 

Worried about a quantum AI computer and prefer your own password (or a different username)? 

Set `FACTORY_LOCAL_PASSWORD` / `FACTORY_LOCAL_USERNAME` in your shell before `docker compose up`.

NOTE: changing the password later resets it.

You obviously (duh) need an LLM key.

So, either paste `OPENROUTER_API_KEY=...` into your shell before `docker compose up` (SUPER STRONGLY NOT RECOMMENDED!), 
...
or enroll a provider in the UI under **LLM Providers** (SUPER STRONGLY RECOMMENDED!). 

Everything else (database, encryption keys, the coding agent, sandboxes) is inside the Compose stack and persists in Docker volumes.

## Slooooowstart (advanced)

You need Linux, Rust 1.89+, Docker, Bubblewrap, a systemd (254+) user session and [`omp`](https://github.com/can1357/oh-my-pi/releases/tag/v19.8.8) 19.8.8 at `~/.local/bin/omp`.

Either use local login (`FACTORY_LOCAL_LOGIN=true`, same auto-provisioned
account as above), or create a [GitHub OAuth app](https://github.com/settings/developers) with device flow enabled and callback URL `http://127.0.0.1:8080/auth/github/callback`.

Start the server, web UI and worker:

```sh
docker compose up -d --wait postgres
cargo build --release

export DATABASE_URL=postgres://factory:factory_dev_password@127.0.0.1:5432/factory
export FACTORY_LOCAL_LOGIN=true # ...or the GitHub OAuth set:
export FACTORY_GITHUB_CLIENT_ID=...
export FACTORY_GITHUB_CLIENT_SECRET=...
export FACTORY_ALLOWED_GITHUB_USER_IDS=...   # gh api user --jq .id
export OPENROUTER_API_KEY=...
export FACTORY_FORGE_TOKEN_GITHUB_COM=...    # to push and open PRs
export FACTORY_GLOBAL_FORGE_TOKENS_TRUSTED=true  # single-user setups only

./target/release/factory dev
```

In a second terminal, run plan → review → implement → pull request on a repo of yours:

```sh
./target/release/factory login

REPO=https://github.com/you/your-repo
./target/release/factory run \
  --repo "$REPO" \
  --base-commit "$(git ls-remote "$REPO" HEAD | cut -f1)" \
  --prompt "Describe the change you want" \
  --workflow-file examples/plan-review-implement.yaml
```

Watch it at <http://127.0.0.1:8080/ui>.

## More

- Example workflows: [`examples/`](examples/)
- API spec: [`api/openapi.yaml`](api/openapi.yaml)
- All options: `factory <command> --help`
