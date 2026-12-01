"""The tollgate command line.

Agent side: ask, check, hook.   Human side: init, show, sign, doctor.
"""
import argparse
import json
import os
import subprocess
import sys

from . import approvals, core, hook, policy

HOME_DIR = os.path.join("~", ".tollgate")


def _human_view(request):
    context = request["context"]
    lines = [
        f"  What:    {context.get('command', json.dumps(context))}",
        f"  Where:   {context.get('cwd', '-')}",
        f"  Why:     {request['reason']}",
        f"  Expires: {request['expires_at'] - core._now()} seconds from now",
    ]
    return "\n".join(lines)


def cmd_init(args):
    directory = os.path.expanduser(args.dir)
    os.makedirs(directory, mode=0o700, exist_ok=True)
    key = os.path.join(directory, "approver_key")
    if not os.path.exists(key):
        print("Making your approval key. Choose a passphrase. Without one, anything running as you can sign.")
        done = subprocess.run([core.ssh_keygen(), "-t", "ed25519", "-f", key, "-C", core.IDENTITY])
        if done.returncode != 0:
            return 1
    with open(key + ".pub", encoding="utf-8") as handle:
        type_and_key = " ".join(handle.read().split()[:2])
    signers = os.path.join(directory, "allowed_signers")
    with open(signers, "w", encoding="utf-8") as handle:
        handle.write(f'{core.IDENTITY} namespaces="{core.NAMESPACE}" {type_and_key}\n')
    trust_dir = os.path.dirname(core.TRUST_FILE)
    commands = [
        f"sudo install -d -o root -g wheel -m 755 {trust_dir}",
        f"sudo install -o root -g wheel -m 644 {signers} {core.TRUST_FILE}",
    ]
    if sys.platform != "darwin":
        commands = [c.replace("-g wheel", "-g root") for c in commands]
    print("\nLast step. Copy the public half into a folder only root can change:\n")
    for line in commands:
        print(f"  {line}")
    if args.install:
        print()
        for line in commands:
            if subprocess.run(line.split()).returncode != 0:
                return 1
        return cmd_doctor(args)
    print("\nThen run: tollgate doctor")
    return 0


def cmd_doctor(_args):
    try:
        core.check_trust_file()
    except OSError as error:
        print(f"Not ready: {error}")
        print("Run: tollgate init")
        return 1
    print(f"Ready. {core.TRUST_FILE} is owned by root all the way up.")
    if _key_in_ssh_agent():
        print("WARNING: your approval key is loaded in ssh-agent. Anything running as you can "
              "sign with it, with no passphrase. Run: ssh-add -d ~/.tollgate/approver_key")
        return 1
    return 0


def _key_in_ssh_agent():
    if not os.environ.get("SSH_AUTH_SOCK"):
        return False
    try:
        done = subprocess.run(["ssh-add", "-l"], capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return False
    return core.IDENTITY in done.stdout


def cmd_ask(args):
    project = os.getcwd()
    command = " ".join(args.command)
    verdict, why = policy.decide(command, policy.load_rules(project))
    reason = args.reason or why or "Requested by the agent"
    request, path = approvals.ask(project, command, reason, args.ttl)
    print("Approval request written.\n")
    print(_human_view(request))
    print(f"\nA human signs it in their own terminal:\n\n  tollgate sign {path}\n")
    return 0


def cmd_show(args):
    request = core.load_request(args.request)
    print(_human_view(request))
    print("\nBytes that will be signed:\n")
    sys.stdout.flush()
    sys.stdout.buffer.write(core.payload(request))
    sys.stdout.flush()
    return 0


def cmd_sign(args):
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        print("error: signing needs a real terminal with a person at it. "
              "An agent's shell has none, so it cannot sign.", file=sys.stderr)
        return 1
    request = core.load_request(args.request)
    data = core.payload(request)
    print("You are about to approve this:\n")
    print(_human_view(request))
    if input("\nSign it? [y/N] ").strip().lower() != "y":
        print("Not signed.")
        return 1
    key = os.path.expanduser(args.key)
    out = args.request + ".sig"
    if os.path.exists(out):
        os.remove(out)
    scratch = args.request + ".payload"
    with open(scratch, "wb") as handle:
        handle.write(data)
    try:
        done = subprocess.run([core.ssh_keygen(), "-Y", "sign", "-f", key, "-n", core.NAMESPACE, scratch])
    finally:
        os.remove(scratch)
    if done.returncode != 0:
        return 1
    os.replace(scratch + ".sig", out)
    print(f"Signed. Wrote {out}")
    return 0


def cmd_verify(args):
    request = core.load_request(args.request)
    good = core.verify(request, args.signature)
    print("approved" if good else "not approved")
    return 0 if good else 1


def cmd_check(args):
    command = " ".join(args.command)
    project = os.getcwd()
    verdict, why = policy.decide(command, policy.load_rules(project))
    if verdict == policy.ALLOW:
        print("allow")
        return 0
    if approvals.find_valid(project, command):
        print("approved")
        return 0
    print(f"needs approval: {why}")
    return 3


def cmd_hook(_args):
    return hook.main()


def build_parser():
    parser = argparse.ArgumentParser(
        prog="tollgate",
        description="Keep AI agents in check on risky actions. A human signs; the agent cannot.",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("init", help="human: make an approval key and install the trust file")
    p.add_argument("--dir", default=HOME_DIR)
    p.add_argument("--install", action="store_true", help="run the sudo steps for you")
    p.set_defaults(run=cmd_init)

    p = sub.add_parser("doctor", help="check that the trust file is set up and root owned")
    p.set_defaults(run=cmd_doctor)

    p = sub.add_parser("ask", help="agent: write an approval request for one exact command")
    p.add_argument("--reason")
    p.add_argument("--ttl", type=int, default=core.DEFAULT_TTL)
    p.add_argument("command", nargs="+")
    p.set_defaults(run=cmd_ask)

    p = sub.add_parser("show", help="human: print a request and the exact bytes to sign")
    p.add_argument("request")
    p.set_defaults(run=cmd_show)

    p = sub.add_parser("sign", help="human: read a request, then sign it with your key")
    p.add_argument("request")
    p.add_argument("--key", default=os.path.join(HOME_DIR, "approver_key"))
    p.set_defaults(run=cmd_sign)

    p = sub.add_parser("verify", help="check one request and signature")
    p.add_argument("request")
    p.add_argument("signature")
    p.set_defaults(run=cmd_verify)

    p = sub.add_parser("check", help="say whether a command needs approval and has it")
    p.add_argument("command", nargs="+")
    p.set_defaults(run=cmd_check)

    p = sub.add_parser("hook", help="Claude Code PreToolUse hook: reads a tool call on stdin")
    p.set_defaults(run=cmd_hook)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        return args.run(args)
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
