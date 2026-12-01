"""Test setup: a disposable trust file and key. Never touches /etc."""
import os
import subprocess
import tempfile

from tollgate import core


class Sandbox:
    def __init__(self):
        # Under home, not /tmp: the real rule rejects any world-writable folder on the path.
        self.tmp = tempfile.TemporaryDirectory(dir=os.path.expanduser("~"))
        self.root = os.path.realpath(self.tmp.name)
        os.chmod(self.root, 0o755)
        self.trust_dir = os.path.join(self.root, "trust")
        os.mkdir(self.trust_dir, 0o755)
        self.key = self.make_key("good")
        self.rogue = self.make_key("rogue")
        with open(self.key + ".pub") as handle:
            pub = handle.read().split()[:2]
        trust = os.path.join(self.trust_dir, "allowed_signers")
        with open(trust, "w") as handle:
            handle.write(f'{core.IDENTITY} namespaces="{core.NAMESPACE}" {pub[0]} {pub[1]}\n')
        os.chmod(trust, 0o644)
        self._saved = (core.TRUST_FILE, core.TRUSTED_UIDS)
        core.TRUST_FILE = trust
        core.TRUSTED_UIDS = frozenset({0, os.getuid()})
        self.project = os.path.join(self.root, "project")
        os.mkdir(self.project)

    def make_key(self, name):
        path = os.path.join(self.root, name)
        subprocess.run(
            [core.ssh_keygen(), "-q", "-t", "ed25519", "-N", "", "-f", path, "-C", name],
            check=True,
        )
        return path

    def sign(self, request, out, key=None, namespace=None):
        data = core.payload(request)
        scratch = out + ".payload"
        with open(scratch, "wb") as handle:
            handle.write(data)
        subprocess.run(
            [core.ssh_keygen(), "-q", "-Y", "sign", "-f", key or self.key,
             "-n", namespace or core.NAMESPACE, scratch],
            check=True,
        )
        os.replace(scratch + ".sig", out)
        os.remove(scratch)

    def close(self):
        core.TRUST_FILE, core.TRUSTED_UIDS = self._saved
        self.tmp.cleanup()
