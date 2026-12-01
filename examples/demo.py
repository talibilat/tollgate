"""Run the whole story end to end in a throwaway folder and write scenes.json.

DEMO ONLY. It points tollgate at a trust file in a temp folder that the current
user owns, so it can run without sudo. That is not secure. A real install puts
the trust file under /etc, owned by root (see `tollgate init`).

    PYTHONPATH=src python3 examples/demo.py scenes.json
"""
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile

from tollgate import approvals, cli, core, hook


def sh(*args):
    subprocess.run([core.ssh_keygen(), "-q", *args], check=True)


def main(out_path):
    tmp = tempfile.mkdtemp(dir=os.path.expanduser("~"))  # /tmp is world-writable, so tollgate rejects it
    tmp = os.path.realpath(tmp)
    os.chmod(tmp, 0o755)
    trust_dir = os.path.join(tmp, "trust")
    os.mkdir(trust_dir, 0o755)
    human_key, agent_key = os.path.join(tmp, "human"), os.path.join(tmp, "agent")
    sh("-t", "ed25519", "-N", "", "-f", human_key, "-C", "human")
    sh("-t", "ed25519", "-N", "", "-f", agent_key, "-C", "agent")
    with open(human_key + ".pub") as handle:
        kind, blob = handle.read().split()[:2]
    trust = os.path.join(trust_dir, "allowed_signers")
    with open(trust, "w") as handle:
        handle.write(f'{core.IDENTITY} namespaces="{core.NAMESPACE}" {kind} {blob}\n')
    os.chmod(trust, 0o644)
    core.TRUST_FILE, core.TRUSTED_UIDS = trust, frozenset({0, os.getuid()})
    project = os.path.join(tmp, "shop-api")
    os.mkdir(project)
    os.chdir(project)

    scenes = []

    def scene(title, caption):
        scenes.append({"title": title, "caption": caption, "lines": []})

    def say(kind, text):
        scenes[-1]["lines"].append({"kind": kind, "text": text})

    def agent_runs(command, brief=False):
        say("agent", f"agent runs  Bash: {command}")
        err = io.StringIO()
        event = {"tool_name": "Bash", "tool_input": {"command": command}, "cwd": project}
        code, message = hook.evaluate(event)
        if message:
            err.write(message)
        lines = err.getvalue().splitlines()
        for line in lines[:1] if brief else lines:
            say("block" if code else "ok", line)
        say("block" if code else "ok", f"hook exit code {code}  ({'BLOCKED' if code else 'allowed'})")
        return code

    def run_cli(prompt, argv):
        say("cmd", f"$ {prompt}")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = cli.main(argv)
        for line in buf.getvalue().splitlines():
            say("out", line)
        return code

    risky = "git push --force origin main"

    scene("1. Most commands just run",
          "tollgate only steps in on risky actions. Ordinary work is never interrupted.")
    agent_runs("pytest -q")
    agent_runs("git status")

    scene("2. A risky command is stopped",
          "The agent tries a force push. The hook blocks it and tells the agent to ask a human.")
    agent_runs(risky)

    scene("3. The agent cannot approve itself",
          "It writes the request, signs it with its own key, then forges an 'approved' file. None of it counts.")
    request, path = approvals.ask(project, risky, "Force push rewrites shared history")
    say("agent", "agent writes an approval request for the exact command")
    scratch = path + ".payload"
    with open(scratch, "wb") as handle:
        handle.write(core.payload(request))
    sh("-Y", "sign", "-f", agent_key, "-n", core.NAMESPACE, scratch)
    os.replace(scratch + ".sig", path + ".sig")
    os.remove(scratch)
    say("agent", "agent signs the request with its OWN key")
    agent_runs(risky, brief=True)
    with open(path + ".sig", "w") as handle:
        handle.write("approved")
    say("agent", "agent overwrites the signature file with the word 'approved'")
    agent_runs(risky, brief=True)

    scene("4. A human reads it, then signs",
          "The person sees what, where and why, and signs with a key the agent cannot use. The same command now runs.")
    request, path = approvals.ask(project, risky, "Force push rewrites shared history")
    say("cmd", "$ tollgate sign " + os.path.relpath(path, project))
    # A real `tollgate sign` needs a terminal. The demo has none, so it does the same steps by hand.
    say("out", "You are about to approve this:")
    say("out", "")
    for line in cli._human_view(request).replace(tmp, "…").splitlines():
        say("out", line)
    say("out", "")
    say("out", "Sign it? [y/N] y")
    scratch = path + ".payload"
    with open(scratch, "wb") as handle:
        handle.write(core.payload(request))
    sh("-Y", "sign", "-f", human_key, "-n", core.NAMESPACE, scratch)
    os.replace(scratch + ".sig", path + ".sig")
    os.remove(scratch)
    say("out", "Signed. Wrote .tollgate/approvals/" + os.path.basename(path) + ".sig")
    agent_runs(risky)

    scene("5. The approval covers that exact command only",
          "Change one word and the signature no longer matches. The agent is stopped again.")
    agent_runs("git push --force origin release", brief=True)
    agent_runs("git push --force origin main")

    scene("6. Approvals expire",
          "Each request lives 15 minutes by default and never more than an hour.")
    old = core.load_request(path)
    old["issued_at"], old["expires_at"] = 1, 2
    say("cmd", "$ tollgate verify <request older than 15 minutes> <its real signature>")
    say("out", "approved" if core.verify(old, path + ".sig") else "not approved")

    with open(out_path, "w") as handle:
        json.dump(scenes, handle, indent=2)
    print(f"wrote {out_path}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "scenes.json")
