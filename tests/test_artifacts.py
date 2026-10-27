from pathlib import Path
import tempfile
import unittest
import zipfile

from scripts.inspect_artifacts import check_member, inspect_wheel


class ArtifactTests(unittest.TestCase):
    def test_private_path_and_content_rejected(self):
        for name, data in (
            ("pkg/../secret.txt", b"safe"),
            ("pkg/.env", b"safe"),
            ("pkg/config.txt", b"-----BEGIN " + b"OPENSSH PRIVATE KEY-----"),
            ("pkg/dsa.txt", b"-----BEGIN " + b"DSA PRIVATE KEY-----"),
            ("pkg/pgp.txt", b"-----BEGIN PGP " + b"PRIVATE KEY BLOCK-----"),
            ("pkg/address.txt", b"192." + b"168.1.20"),
            ("pkg/private-a.txt", b"10." + b"20.30.40"),
            ("pkg/private-b.txt", b"172." + b"20.30.40"),
        ):
            with self.subTest(name=name), self.assertRaises(ValueError):
                check_member(name, data)

    def test_unexpected_wheel_member_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "fake.whl"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("private/assessment.json", "{}")
            with self.assertRaises(ValueError):
                inspect_wheel(path)


if __name__ == "__main__":
    unittest.main()
