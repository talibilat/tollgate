import os
import unittest

from helpers import Sandbox
from tollgate import core


class CoreTests(unittest.TestCase):
    def setUp(self):
        self.box = Sandbox()
        self.addCleanup(self.box.close)
        self.request = core.new_request("k", "stage", {"a": 1}, "because")
        self.sig = os.path.join(self.box.root, "r.sig")

    def test_good_signature_is_approved(self):
        self.box.sign(self.request, self.sig)
        self.assertTrue(core.verify(self.request, self.sig))

    def test_unsigned_is_refused(self):
        self.assertFalse(core.verify(self.request, self.sig))

    def test_rogue_key_is_refused(self):
        self.box.sign(self.request, self.sig, key=self.box.rogue)
        self.assertFalse(core.verify(self.request, self.sig))

    def test_wrong_namespace_is_refused(self):
        self.box.sign(self.request, self.sig, namespace="git")
        self.assertFalse(core.verify(self.request, self.sig))

    def test_signature_does_not_cover_a_changed_request(self):
        self.box.sign(self.request, self.sig)
        changed = dict(self.request, reason="something else")
        self.assertFalse(core.verify(changed, self.sig))

    def test_expired_request_is_refused(self):
        self.box.sign(self.request, self.sig)
        old = dict(self.request, issued_at=1, expires_at=2)
        self.assertFalse(core.verify(old, self.sig))

    def test_ttl_over_the_limit_is_refused(self):
        with self.assertRaises(ValueError):
            core.new_request("k", "s", {}, "r", ttl_seconds=core.MAX_TTL + 1)

    def test_extra_field_is_refused(self):
        with self.assertRaises(ValueError):
            core.payload(dict(self.request, extra=1))

    def test_float_in_context_is_refused(self):
        with self.assertRaises(ValueError):
            core.new_request("k", "s", {"x": 1.5}, "r")

    def test_lookalike_letters_show_as_escapes(self):
        request = core.new_request("k", "s", {}, "pаypal")  # Cyrillic a
        self.assertIn(b"\\u0430", core.payload(request))

    def test_writable_trust_file_is_refused(self):
        self.box.sign(self.request, self.sig)
        os.chmod(core.TRUST_FILE, 0o666)
        self.assertFalse(core.verify(self.request, self.sig))

    def test_trust_file_owned_by_the_agent_is_refused_for_real(self):
        core.TRUSTED_UIDS = frozenset({0})  # real rule: only root
        self.box.sign(self.request, self.sig)
        self.assertFalse(core.verify(self.request, self.sig))

    def test_garbage_signature_never_raises(self):
        with open(self.sig, "w") as handle:
            handle.write("not a signature")
        self.assertFalse(core.verify(self.request, self.sig))


if __name__ == "__main__":
    unittest.main()
