"""Test installer argument validation with an unprivileged identity."""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path


class DeployDomainTests(unittest.TestCase):
    def test_caddy_domain_is_checked_before_installation(self):
        installer = Path(__file__).resolve().parents[1] / "deploy/install.sh"
        with tempfile.TemporaryDirectory() as directory:
            stub = Path(directory) / "id"
            stub.write_text("#!/bin/sh\necho 1000\n")
            stub.chmod(0o755)
            for domain, code in (("demo-1.example.org", 1), ("demo.example\nlab", 2),
                                 ("demo..example", 2), ("x" * 64 + ".example", 2)):
                with self.subTest(domain=domain):
                    result = subprocess.run(["bash", str(installer), "--caddy", domain],
                                            env={"PATH": directory + os.pathsep + os.defpath},
                                            capture_output=True, text=True)
                    self.assertEqual(result.returncode, code)
                    self.assertIn("invalid domain" if code == 2 else "run as root", result.stderr)
