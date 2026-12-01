# tollgate

Keep AI agents in check on risky actions. A human signs. The agent cannot.

Most of what an agent does should just run. A few things should not: a force push, a database drop, a production deploy, a recursive delete. tollgate stops only those. The agent has to ask, a person reads the request and signs it with a key the agent cannot use, and the command runs once the signature checks out.

- Nothing to install but Python 3.10+ and `ssh-keygen` (already on macOS and Linux). No packages, no server, no account.
- Works today as a [Claude Code](https://claude.com/claude-code) hook. The core is a plain library and command line, so you can call it from any agent or script.
- Approvals are signatures, not chat messages. The agent can write a request but cannot sign one.

## How it keeps the agent in check

Real output from `examples/demo.py`. Each step below is a test in the suite.

**1. Most commands just run.** tollgate only steps in on risky actions.

![Ordinary commands pass](docs/screenshots/01.png)

**2. A risky command is stopped.** The hook blocks it and tells the agent to ask a human.

![A force push is blocked](docs/screenshots/02.png)

**3. The agent cannot approve itself.** It signs with its own key, then writes a fake "approved" file. Neither works.

![Self-approval fails](docs/screenshots/03.png)

**4. A human reads it, then signs.** The person sees what, where and why. The command now runs.

![Human signs](docs/screenshots/04.png)

**5. The approval covers that exact command only.** Change one word and it is blocked again.

![Exact command only](docs/screenshots/05.png)

**6. Approvals expire.** 15 minutes by default, never more than an hour.

![Approvals expire](docs/screenshots/06.png)

## Install

```sh
pipx install git+https://github.com/talibilat/tollgate
# or: pip install git+https://github.com/talibilat/tollgate
```

## Set up (once, about two minutes)

```sh
tollgate init --install
```

This makes your approval key (it asks for a passphrase, so choose one), writes your public key into a trust file, and copies that file to `/etc/tollgate/allowed_signers` with `sudo`, so only root can change it. Without `--install` it prints the two `sudo` commands for you to run.

```sh
tollgate doctor     # Ready. /etc/tollgate/allowed_signers is owned by root all the way up.
```

Then add the hook to Claude Code. Copy [examples/claude-settings.json](examples/claude-settings.json) into `.claude/settings.json`. For real protection put it in the root-owned managed settings file instead. See [SECURITY.md](SECURITY.md).

## Day to day

When the agent hits a risky command, it is blocked and told to ask. You run, in your own terminal:

```sh
tollgate ask 'git push --force origin main'     # writes the request (the agent can do this too)
tollgate sign .tollgate/approvals/<file>.json   # shows what, where, why. You type y, then your passphrase
```

Tell the agent to try again. It runs.

## Choose what counts as risky

With no policy file, tollgate uses a built-in list: `rm -rf`, force push, `git reset --hard`, `sudo`, `curl | sh`, `DROP TABLE`, `terraform apply`, `kubectl delete`, package publish, PR merge and a few more. Everything else passes.

To use your own, add `.tollgate/policy.json` to the project. See [examples/policy.json](examples/policy.json).

```json
{
  "extend_defaults": true,
  "rules": [
    { "match": "make deploy*", "reason": "Deploys to production" }
  ]
}
```

A rule is a shell-style pattern. It is matched against the whole command and against each piece joined by `&&`, `||`, `;` or a pipe, so `ls && git push --force` is caught.

## Commands

| Command | Who | What it does |
|---|---|---|
| `tollgate init` | human | Make a key and install the root-owned trust file |
| `tollgate doctor` | human | Check the setup |
| `tollgate ask <command>` | agent | Write a request for one exact command |
| `tollgate show <request>` | human | Print a request and the exact bytes to sign |
| `tollgate sign <request>` | human | Show what, where and why, then sign |
| `tollgate verify <request> <sig>` | either | Say `approved` or `not approved` |
| `tollgate check <command>` | either | Say whether a command passes, needs approval, or has it |
| `tollgate hook` | Claude Code | PreToolUse hook. Reads the tool call on standard input |

Use it for other decisions too. `core.new_request(key, stage, context, reason)` and `core.verify(request, signature_path)` take any JSON context, such as a merge, a release or a waiver of a failed check.

## Limits

tollgate is a seat belt, not a sandbox. Read [SECURITY.md](SECURITY.md) for what it stops and what it does not. The short version: remove the hook and the gate is gone, so protect the settings file. Use a passphrase on your key. Do not give the agent passwordless `sudo`.

## Develop

```sh
PYTHONPATH=src:tests python3 -m unittest discover -s tests
```

The tests make throwaway keys and folders and never touch `/etc`. To rebuild the screenshots: run `examples/demo.py`, then `examples/render_scenes.py`, then screenshot each page.

## Licence

MIT
