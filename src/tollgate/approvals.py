"""Approvals for shell commands: ask for one, find a valid one.

An approval is a request file plus a signature file in <project>/.tollgate/approvals.
The request names the exact command by its SHA-256 hash and the folder it runs in.
Change one character of the command and the old approval no longer matches.
"""
import hashlib
import json
import os

from . import core

STAGE = "command"
KEY = "shell-command"
APPROVALS = os.path.join(".tollgate", "approvals")


def command_hash(command):
    return hashlib.sha256(command.encode("utf-8")).hexdigest()


def approvals_dir(project):
    return os.path.join(project, APPROVALS)


def ask(project, command, reason, ttl=core.DEFAULT_TTL):
    """Write a request for this exact command. Returns (request, request_path)."""
    context = {"command": command, "sha256": command_hash(command), "cwd": os.path.abspath(project)}
    request = core.new_request(KEY, STAGE, context, reason, ttl)
    directory = approvals_dir(project)
    os.makedirs(directory, exist_ok=True)
    name = f"{request['issued_at']}-{request['nonce'][:8]}.json"
    path = os.path.join(directory, name)
    with open(path, "x", encoding="utf-8") as handle:
        json.dump(request, handle, indent=2, sort_keys=True)
        handle.write("\n")
    return request, path


def find_valid(project, command):
    """Path of a live, correctly signed approval for this command, or None."""
    directory = approvals_dir(project)
    try:
        names = sorted(os.listdir(directory))
    except OSError:
        return None
    wanted = command_hash(command)
    here = os.path.abspath(project)
    for name in names:
        if not name.endswith(".json"):
            continue
        request_path = os.path.join(directory, name)
        signature_path = request_path + ".sig"
        if not os.path.isfile(signature_path):
            continue
        try:
            request = core.load_request(request_path)
            context = request["context"]
            if request["key"] != KEY or request["stage"] != STAGE:
                continue
            if context.get("sha256") != wanted or context.get("cwd") != here:
                continue
        except (OSError, ValueError, KeyError, AttributeError):
            continue
        if core.verify(request, signature_path):
            return request_path
    return None
