# Security model

tollgate keeps an AI agent from approving its own risky actions. This page says what it stops, what it does not, and how to close the gaps.

## What it stops

| The agent tries | Result |
|---|---|
| Runs a risky command with no approval | The hook blocks it (exit code 2). |
| Writes its own request and signs it with a key it made | Refused. Only the key in the root-owned trust file counts. |
| Writes the word "approved" or a fake signature file | Refused. `ssh-keygen` checks the signature. |
| Reuses an approval for a changed command | Refused. The approval holds the SHA-256 of the exact command and its folder. |
| Reuses an old approval | Refused after 15 minutes by default, 1 hour at most. |
| Edits the request after signing | Refused. The signature covers the exact bytes. |
| Runs `tollgate sign`, `ssh-keygen -Y sign`, `ssh-add`, or reads the key | Denied by the hook. No approval unlocks these. `tollgate sign` also refuses without a real terminal. |
| Edits the settings, policy or signature files with Write or Edit | Denied by the hook. |
| Hides look-alike letters in the reason | They show as `\uXXXX` in the text you sign. |
| Points the tool at its own trust file | Not possible. The path, identity and namespace are constants. No environment variable changes them. |
| Swaps the trust file | Refused unless root owns the file and every folder above it, and group and others cannot write to them. |

Any error counts as "not approved". `verify` never raises.

## What it does not stop

tollgate runs as the same user as the agent. These gaps follow from that.

- **The hook can be removed.** An agent that can edit `.claude/settings.json` can delete the hook. Put the hook in Claude Code's managed settings file, which only root can change (on macOS `/Library/Application Support/ClaudeCode/managed-settings.json`, on Linux `/etc/claude-code/managed-settings.json`).
- **The hook fails open if tollgate is missing.** Claude Code blocks a call only on exit code 2. A missing program exits with 127, and the call runs. Install tollgate before you rely on the hook, and run `tollgate doctor`.
- **Replay inside the window.** The same request and signature pass again until the request expires. Keep `--ttl` short for sensitive commands. A record of used approvals would live in a folder the agent can write, so it would not be a real guard.
- **ssh-agent.** A key loaded in ssh-agent signs with no passphrase. Never `ssh-add` it. `tollgate doctor` warns if it is loaded.
- **The agent can read an unprotected key.** If the private key has no passphrase and sits in the agent's home folder, the agent can sign for itself. Use a passphrase, a hardware key (`ssh-keygen -t ed25519-sk`), or keep the key under another account.
- **Passwordless sudo.** If the agent can run `sudo` without a password, it can rewrite the trust file.
- **You must read what you sign.** A misleading but well formed request gets a valid signature. `tollgate sign` shows what, where and why before it asks.
- **Pattern rules are not a parser.** The built-in rules catch common risky commands. An agent can write a harmful command that matches no rule, for example by running a script file. Treat rules as a seat belt, not a sandbox. Add your own in `.tollgate/policy.json`.
- **The clock.** Expiry uses the local clock. Changing it needs root.
- **Not covered.** ACLs and macOS file flags on the trust file. Windows. Look at `ls -le` and `ls -lO` on a shared machine.

## Reporting a problem

Open a GitHub issue. For a bypass you would rather not publish yet, use the repository's private security advisory form.
