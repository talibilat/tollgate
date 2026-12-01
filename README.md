# tollgate

Let an AI agent work freely, but make it ask a human before the risky things. A person signs. The agent cannot.

![tollgate demo](docs/demo.gif)

## What it does

Most commands run untouched. Only the ones you mark as risky (force push, `rm -rf`, `terraform apply`, a database drop) stop and wait for you.

```mermaid
flowchart LR
    A[Agent runs a command] --> B{Risky?}
    B -- no --> C[Runs]
    B -- yes --> D{Signed approval<br/>for this exact command?}
    D -- yes --> C
    D -- no --> E[Blocked.<br/>Agent must ask you]
```

Why the agent cannot cheat:

```mermaid
sequenceDiagram
    participant Agent
    participant Hook as tollgate hook
    participant You
    participant Root as /etc/tollgate<br/>(root-owned)
    Agent->>Hook: git push --force
    Hook-->>Agent: Blocked. Ask a human.
    Agent->>You: tollgate ask (request file)
    You->>You: Read what, where, why
    You->>You: Sign with your private key
    Agent->>Hook: git push --force (again)
    Hook->>Root: Does the signature match your public key?
    Root-->>Hook: Yes
    Hook-->>Agent: Runs
```

The agent can write a request. It cannot sign one, because your private key is behind your passphrase. It cannot swap the public key, because only root can change `/etc/tollgate`.

## Set up

You need Python 3.10+, `ssh-keygen` (already on macOS and Linux) and `sudo` once.

**1. Install**

```sh
pipx install git+https://github.com/talibilat/tollgate
# no pipx? pip install git+https://github.com/talibilat/tollgate
```

**2. Make your key and trust file**

```sh
tollgate init --install
```

It asks you to choose a passphrase. Pick one. Then it asks for your Mac or Linux password to copy the public key into `/etc/tollgate`.

**3. Check it**

```sh
tollgate doctor
```

You should see:

```
Ready. /etc/tollgate/allowed_signers is owned by root all the way up.
```

**4. Turn on the Claude Code hook**

Copy [examples/claude-settings.json](examples/claude-settings.json) into your project's `.claude/settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      { "matcher": "Bash|Write|Edit|MultiEdit|NotebookEdit", "hooks": [{ "type": "command", "command": "tollgate hook" }] }
    ]
  }
}
```

Done. Start Claude Code in that project.

## Use it

Say the agent tries `git push --force origin main`. It is blocked and told to ask. In your own terminal:

```sh
tollgate ask 'git push --force origin main'
tollgate sign .tollgate/approvals/<the file it printed>.json
```

`sign` shows you this, and waits for `y` and your passphrase:

```
You are about to approve this:

  What:    git push --force origin main
  Where:   /home/you/shop-api
  Why:     Force push rewrites shared history
  Expires: 900 seconds from now
```

Tell the agent to try again. It runs once, for that command in that folder, for the next 15 minutes.

## Choose what is risky

With no policy file, a built-in list applies: `rm -rf`, force push, `git reset --hard`, `sudo`, `curl | sh`, `DROP TABLE`, `terraform apply`, `kubectl delete`, `npm publish`, `gh pr merge`.

To add your own, create `.tollgate/policy.json`:

```json
{
  "extend_defaults": true,
  "rules": [
    { "match": "make deploy*", "reason": "Deploys to production" },
    { "match": "psql *prod*",  "reason": "Touches the production database" }
  ]
}
```

A rule is a shell-style pattern. It is checked against the whole command and each piece joined by `&&`, `||`, `;` or a pipe, so `ls && git push --force` is caught. Drop `extend_defaults` to use only your rules.

## Commands

| Command | Who | What it does |
|---|---|---|
| `tollgate init` | you | Make a key, install the trust file |
| `tollgate doctor` | you | Check the setup |
| `tollgate ask '<command>'` | agent or you | Write a request for one command |
| `tollgate sign <file>` | you | Read the request, then sign it |
| `tollgate check '<command>'` | anyone | `allow`, `approved`, or `needs approval` |
| `tollgate verify <file> <sig>` | anyone | `approved` or `not approved` |
| `tollgate hook` | Claude Code | Runs before each Bash call |

It is not only for shell commands. In Python, `core.new_request(key, stage, context, reason)` and `core.verify(request, sig_path)` take any JSON, so you can gate a release, a merge or a waiver.

## Keeping the agent out of your approval

The agent could try to sign for itself. Five layers stop it:

```mermaid
flowchart TD
    A[Agent wants to approve itself] --> B["tollgate sign needs a real terminal<br/>(an agent's shell has none)"]
    A --> C["Hook denies: tollgate sign, ssh-keygen -Y sign,<br/>ssh-add, the key file, /etc/tollgate, .claude/settings"]
    A --> D["File tools cannot edit settings,<br/>policy or signature files"]
    A --> E["Key has a passphrase the agent does not know"]
    A --> F["Fake signatures fail against the root-owned trust file"]
```

Those deny rules cannot be unlocked by any approval. Two things to do yourself:

- Never `ssh-add` the approval key. A key in ssh-agent signs without a passphrase. `tollgate doctor` warns if it finds one.
- For the strongest setup, run the agent as a different user or in a container, so it cannot read your key or your terminal at all.

## Limits

This is a seat belt, not a sandbox. Two things matter most:

- Keep the hook in Claude Code's root-owned managed settings, or an agent that can edit `.claude/settings.json` can delete it.
- Keep a passphrase on your key and do not give the agent passwordless `sudo`.

Full list in [SECURITY.md](SECURITY.md). Step-by-step screenshots of the demo are in [docs/screenshots](docs/screenshots).

## Develop

```sh
PYTHONPATH=src:tests python3 -m unittest discover -s tests
```

Tests use throwaway keys and never touch `/etc`.

## Licence

MIT
