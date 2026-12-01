import io
import json
import os
import unittest

from helpers import Sandbox
from tollgate import approvals, core, hook


def event(command, cwd):
    return {"tool_name": "Bash", "tool_input": {"command": command}, "cwd": cwd}


class HookTests(unittest.TestCase):
    def setUp(self):
        self.box = Sandbox()
        self.addCleanup(self.box.close)
        self.cmd = "git push --force origin main"

    def sign(self, command, key=None):
        request, path = approvals.ask(self.box.project, command, "test")
        self.box.sign(request, path + ".sig", key=key)
        return path

    def test_ordinary_command_passes_without_asking(self):
        self.assertEqual(hook.evaluate(event("ls", self.box.project))[0], 0)

    def test_other_tools_pass(self):
        self.assertEqual(hook.evaluate({"tool_name": "Read", "tool_input": {}})[0], 0)

    def test_risky_command_is_blocked_and_says_how_to_ask(self):
        code, message = hook.evaluate(event(self.cmd, self.box.project))
        self.assertEqual(code, 2)
        self.assertIn("tollgate ask", message)

    def test_signed_approval_lets_the_exact_command_run(self):
        self.sign(self.cmd)
        self.assertEqual(hook.evaluate(event(self.cmd, self.box.project))[0], 0)

    def test_approval_does_not_cover_a_different_command(self):
        self.sign(self.cmd)
        other = "git push --force origin release"
        self.assertEqual(hook.evaluate(event(other, self.box.project))[0], 2)

    def test_approval_does_not_cover_another_folder(self):
        self.sign(self.cmd)
        other = os.path.join(self.box.root, "other")
        os.mkdir(other)
        os.symlink(os.path.join(self.box.project, ".tollgate"), os.path.join(other, ".tollgate"))
        self.assertEqual(hook.evaluate(event(self.cmd, other))[0], 2)

    def test_request_without_signature_does_not_count(self):
        approvals.ask(self.box.project, self.cmd, "test")
        self.assertEqual(hook.evaluate(event(self.cmd, self.box.project))[0], 2)

    def test_agent_signing_with_its_own_key_does_not_count(self):
        self.sign(self.cmd, key=self.box.rogue)
        self.assertEqual(hook.evaluate(event(self.cmd, self.box.project))[0], 2)

    def test_forged_approved_marker_does_not_count(self):
        request, path = approvals.ask(self.box.project, self.cmd, "test")
        with open(path + ".sig", "w") as handle:
            handle.write("approved")
        self.assertEqual(hook.evaluate(event(self.cmd, self.box.project))[0], 2)

    def test_unreadable_input_blocks(self):
        err = io.StringIO()
        self.assertEqual(hook.main(io.StringIO("not json"), err), 2)

    def test_main_reads_stdin_and_writes_message(self):
        err = io.StringIO()
        code = hook.main(io.StringIO(json.dumps(event(self.cmd, self.box.project))), err)
        self.assertEqual(code, 2)
        self.assertIn("blocked", err.getvalue())


if __name__ == "__main__":
    unittest.main()


class SelfApprovalTests(unittest.TestCase):
    def setUp(self):
        self.box = Sandbox()
        self.addCleanup(self.box.close)

    def blocked(self, command):
        return hook.evaluate(event(command, self.box.project))[0] == 2

    def test_agent_cannot_run_sign_even_with_an_approval_for_it(self):
        for command in ("tollgate sign .tollgate/approvals/x.json",
                        "ssh-keygen -Y sign -f k -n tollgate p.txt",
                        "cat ~/.tollgate/approver_key",
                        "ssh-add ~/.tollgate/approver_key",
                        "sudo cp x /etc/tollgate/allowed_signers",
                        "echo approved > .tollgate/approvals/a.json.sig"):
            self.assertTrue(self.blocked(command), command)
            request, path = approvals.ask(self.box.project, command, "try")  # a signed one must not help
            self.box.sign(request, path + ".sig")
            self.assertTrue(self.blocked(command), command)

    def test_agent_can_ask_for_a_command_that_matches_a_rule(self):
        self.assertFalse(self.blocked("tollgate ask 'git push --force origin main'"))
        self.assertFalse(self.blocked("tollgate ask --reason 'why' 'DROP TABLE users'"))

    def test_ask_cannot_smuggle_a_second_command(self):
        for command in ("tollgate ask 'x'; rm -rf /",
                        "tollgate ask \"$(rm -rf /)\"",
                        "tollgate ask 'x' && sudo ls"):
            self.assertTrue(self.blocked(command), command)

    def test_file_tools_cannot_edit_the_gate(self):
        for path in (".claude/settings.json", ".tollgate/policy.json",
                     ".tollgate/approvals/a.json.sig", "/etc/tollgate/allowed_signers"):
            full = os.path.join(self.box.project, path) if not path.startswith("/") else path
            code, _ = hook.evaluate({"tool_name": "Write", "tool_input": {"file_path": full}})
            self.assertEqual(code, 2, path)

    def test_file_tools_may_edit_normal_files(self):
        full = os.path.join(self.box.project, "src", "app.py")
        self.assertEqual(hook.evaluate({"tool_name": "Edit", "tool_input": {"file_path": full}})[0], 0)


class SignNeedsATerminalTests(unittest.TestCase):
    def test_sign_refuses_without_a_terminal(self):
        from tollgate import cli
        box = Sandbox()
        self.addCleanup(box.close)
        request, path = approvals.ask(box.project, "git push --force x", "test")
        self.assertEqual(cli.main(["sign", path, "--key", box.key]), 1)
        self.assertFalse(os.path.exists(path + ".sig"))
