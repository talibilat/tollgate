"""Policy: which commands need a human, and which pass without asking.

Most commands pass. A rule marks only the risky ones. A rule is a shell-style
pattern matched against the whole command, or against any single piece of a
command joined with &&, ||, ; or a pipe, so `ls && git push --force` still matches.
"""
import fnmatch
import json
import os
import re

ALLOW = "allow"
APPROVE = "approve"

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

_SPLIT = re.compile(r"\s*(?:&&|\|\||;|\||\n)\s*")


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


def decide(command, rules):
    """Return (ALLOW, None) or (APPROVE, reason)."""
    for rule in rules:
        pattern = rule["match"]
        for piece in pieces(command):
            if fnmatch.fnmatchcase(piece, pattern):
                return APPROVE, rule.get("reason") or f"Matches rule: {pattern}"
    return ALLOW, None
