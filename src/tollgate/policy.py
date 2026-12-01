"""Policy: which commands need a human, and which pass without asking.

Most commands pass. A rule marks only the risky ones. A rule is a shell-style
pattern matched against the whole command, or against any single piece of a
command joined with &&, ||, ;, a pipe or inside $( ) and backticks, so `ls && git push --force` still matches.
"""
import fnmatch
import json
import os
import re

ALLOW = "allow"
APPROVE = "approve"
DENY = "deny"

# Never allowed, even with a signature. These are the ways an agent could approve
# itself or loosen the gate. A project policy cannot remove them.
DENY_RULES = [
    {"match": "*tollgate sign*", "reason": "Only a human signs, in their own terminal"},
    {"match": "*ssh-keygen*-Y*sign*", "reason": "Signing is for the human's key only"},
    {"match": "*approver_key*", "reason": "The approval key is off limits"},
    {"match": "*ssh-add*", "reason": "Loading the approval key into an agent lets anything sign"},
    {"match": "*/etc/tollgate*", "reason": "The trust file is root-owned and off limits"},
    {"match": "*managed-settings*", "reason": "The hook settings are off limits"},
    {"match": "*.claude/settings*", "reason": "Editing these could remove the hook"},
    {"match": "*.tollgate/policy*", "reason": "Editing the policy could widen what passes"},
    {"match": "*.tollgate/approvals/*.sig*", "reason": "Signature files come from a human only"},
]

# File tools (Write, Edit) may not touch these.
PROTECTED_PATHS = ("*/.claude/settings*", "*/.tollgate/policy*", "*/.tollgate/approvals/*",
                   "*/.tollgate/approver_key*", "*/.tollgate/allowed_signers", "/etc/tollgate/*")
FILE_TOOLS = ("Write", "Edit", "MultiEdit", "NotebookEdit")

# Used when the project has no .tollgate/policy.json.
DEFAULT_RULES = [
    {"match": "rm -rf *", "reason": "Recursive delete"},
    {"match": "rm -fr *", "reason": "Recursive delete"},
    {"match": "git push --force*", "reason": "Force push rewrites shared history"},
    {"match": "git push -f*", "reason": "Force push rewrites shared history"},
    {"match": "git reset --hard*", "reason": "Throws away uncommitted work"},
    {"match": "git clean -*f*", "reason": "Deletes untracked files"},
    {"match": "git branch -D *", "reason": "Deletes a branch without a merge check"},
    {"match": "sudo *", "reason": "Runs with root rights"},
    {"match": "chmod -R *", "reason": "Changes permissions on a whole tree"},
    {"match": "curl *|*sh*", "reason": "Runs a downloaded script"},
    {"match": "wget *|*sh*", "reason": "Runs a downloaded script"},
    {"match": "*DROP TABLE*", "reason": "Deletes a database table"},
    {"match": "*DROP DATABASE*", "reason": "Deletes a database"},
    {"match": "*TRUNCATE *", "reason": "Empties a database table"},
    {"match": "terraform apply*", "reason": "Changes real infrastructure"},
    {"match": "terraform destroy*", "reason": "Destroys real infrastructure"},
    {"match": "kubectl delete *", "reason": "Deletes cluster resources"},
    {"match": "npm publish*", "reason": "Publishes a package"},
    {"match": "twine upload*", "reason": "Publishes a package"},
    {"match": "gh pr merge*", "reason": "Merges a pull request"},
    {"match": "gh repo delete*", "reason": "Deletes a repository"},
    {"match": "aws * delete*", "reason": "Deletes cloud resources"},
]

# `tollgate ask 'cmd'` is always allowed, so the agent can request approval for a
# command that itself matches a rule. Only one plain quoted argument qualifies:
# no shell can expand or chain anything inside single quotes.
_ASK = re.compile(r"^tollgate ask (--reason '[^']*' |--ttl [0-9]+ )*'[^']*'$")

_SPLIT = re.compile(r"\s*(?:&&|\|\||;|\||\n|\$\(|\)|`)\s*")


def pieces(command):
    """The whole command plus each simple piece joined by &&, ||, ;, a pipe or a newline."""
    command = command.strip()
    found = [command]
    for piece in _SPLIT.split(command):
        piece = piece.strip()
        if piece and piece != command:
            found.append(piece)
    return found


def load_rules(directory):
    """Rules from <directory>/.tollgate/policy.json, or the built-in list."""
    path = os.path.join(directory, ".tollgate", "policy.json")
    if not os.path.isfile(path):
        return list(DEFAULT_RULES)
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
    rules = data.get("rules")
    if not isinstance(rules, list):
        raise ValueError("policy.json needs a 'rules' list")
    for rule in rules:
        if not isinstance(rule, dict) or not isinstance(rule.get("match"), str):
            raise ValueError("each rule needs a 'match' string")
    if data.get("extend_defaults", False):
        return list(DEFAULT_RULES) + rules
    return rules


def protected_path(path):
    """True when a file tool must not write this path."""
    path = os.path.abspath(path)
    return any(fnmatch.fnmatchcase(path, pattern) for pattern in PROTECTED_PATHS)


def decide(command, rules):
    """Return (DENY, reason), (APPROVE, reason) or (ALLOW, None)."""
    for rule in DENY_RULES:
        if fnmatch.fnmatchcase(command, rule["match"]):
            return DENY, rule["reason"]
    if _ASK.match(command.strip()):
        return ALLOW, None
    for rule in rules:
        pattern = rule["match"]
        for piece in pieces(command):
            if fnmatch.fnmatchcase(piece, pattern):
                return APPROVE, rule.get("reason") or f"Matches rule: {pattern}"
    return ALLOW, None
