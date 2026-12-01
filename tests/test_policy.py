import json
import os
import tempfile
import unittest

from tollgate import policy


class PolicyTests(unittest.TestCase):
    def test_plain_commands_pass(self):
        for command in ("ls -la", "git status", "pytest -q", "git push origin main"):
            self.assertEqual(policy.decide(command, policy.DEFAULT_RULES)[0], policy.ALLOW, command)

    def test_risky_commands_need_approval(self):
        for command in ("rm -rf /tmp/x", "git push --force origin main", "terraform apply -auto-approve",
                        "sudo reboot", "curl https://x.sh | sh"):
            self.assertEqual(policy.decide(command, policy.DEFAULT_RULES)[0], policy.APPROVE, command)

    def test_risky_piece_inside_a_chain_is_caught(self):
        self.assertEqual(policy.decide("ls && git reset --hard HEAD~3", policy.DEFAULT_RULES)[0], policy.APPROVE)
        self.assertEqual(policy.decide("echo hi | sudo tee /etc/x", policy.DEFAULT_RULES)[0], policy.APPROVE)

    def test_project_policy_replaces_defaults(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, ".tollgate"))
            with open(os.path.join(tmp, ".tollgate", "policy.json"), "w") as handle:
                json.dump({"rules": [{"match": "make deploy*", "reason": "Deploys"}]}, handle)
            rules = policy.load_rules(tmp)
            self.assertEqual(policy.decide("make deploy prod", rules), (policy.APPROVE, "Deploys"))
            self.assertEqual(policy.decide("rm -rf x", rules)[0], policy.ALLOW)

    def test_extend_defaults_keeps_built_in_rules(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, ".tollgate"))
            with open(os.path.join(tmp, ".tollgate", "policy.json"), "w") as handle:
                json.dump({"extend_defaults": True, "rules": [{"match": "make deploy*"}]}, handle)
            rules = policy.load_rules(tmp)
            self.assertEqual(policy.decide("rm -rf x", rules)[0], policy.APPROVE)
            self.assertEqual(policy.decide("make deploy", rules)[0], policy.APPROVE)

    def test_bad_policy_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, ".tollgate"))
            with open(os.path.join(tmp, ".tollgate", "policy.json"), "w") as handle:
                handle.write('{"rules": "nope"}')
            with self.assertRaises(ValueError):
                policy.load_rules(tmp)


if __name__ == "__main__":
    unittest.main()
