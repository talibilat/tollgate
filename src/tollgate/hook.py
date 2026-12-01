"""Claude Code PreToolUse hook.

Claude Code runs this before every Bash call and passes the call as JSON on
standard input. Exit 0 lets the call run. Exit 2 blocks it and sends the
message on standard error back to the agent.

A command that matches no rule passes. A command that matches a rule runs only
when a live approval signed by the human's key names that exact command.
"""
import json
import os
import shlex
import sys

from . import approvals, policy


def evaluate(event, default_project=None):
    """Return (exit_code, message) for one hook event."""
    tool = event.get("tool_name")
    if tool in policy.FILE_TOOLS:
        target = (event.get("tool_input") or {}).get("file_path") or (event.get("tool_input") or {}).get("notebook_path")
        if isinstance(target, str) and policy.protected_path(target):
            return 2, f"tollgate: blocked. {target} controls the gate and only a human may edit it."
        return 0, ""
    if tool != "Bash":
        return 0, ""
    command = (event.get("tool_input") or {}).get("command")
    if not isinstance(command, str) or not command.strip():
        return 0, ""
    project = event.get("cwd") or default_project or os.getcwd()
    try:
        rules = policy.load_rules(project)
    except (OSError, ValueError) as error:
        return 2, f"tollgate: cannot read the policy ({error}). Blocking to be safe."
    verdict, reason = policy.decide(command, rules)
    if verdict == policy.ALLOW:
        return 0, ""
    if verdict == policy.DENY:
        return 2, (f"tollgate: blocked. {reason}.\n"
                   "No approval can unlock this. Do not try another way around it.")
    if approvals.find_valid(project, command):
        return 0, ""
    ask = f"tollgate ask {shlex.quote(command)}"
    return 2, (
        f"tollgate: blocked. {reason}.\n"
        "This command needs a human to approve it. Do not try another way around it.\n"
        f"Tell the user to run this in their own terminal, then try again:\n"
        f"  {ask}\n"
        "  tollgate sign <the request file it prints>"
    )


def main(stdin=None, stderr=None):
    stdin = stdin or sys.stdin
    stderr = stderr or sys.stderr
    try:
        event = json.load(stdin)
        if not isinstance(event, dict):
            raise ValueError("hook input is not an object")
    except (ValueError, OSError):
        stderr.write("tollgate: cannot read the hook input. Blocking to be safe.\n")
        return 2
    code, message = evaluate(event)
    if message:
        stderr.write(message + "\n")
    return code
