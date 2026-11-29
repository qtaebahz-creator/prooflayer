from __future__ import annotations

import base64
import json
import tempfile
import time
import unittest

try:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    HAS_CRYPTOGRAPHY = True
except ImportError:
    HAS_CRYPTOGRAPHY = False

from prooflayer.github import GitHubAppInstallationTokenProvider


def decode_part(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


@unittest.skipUnless(HAS_CRYPTOGRAPHY, "cryptography optional dependency is not installed")
class GitHubAppAuthTests(unittest.TestCase):
    def test_generated_jwt_is_rs256_signed_and_short_lived(self) -> None:
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem = private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        # Close the file before the provider reopens it: Windows can reject
        # reopening an active NamedTemporaryFile due to file-share settings.
        with tempfile.TemporaryDirectory() as key_dir:
            from pathlib import Path

            key_path = Path(key_dir) / "github-app-test.pem"
            key_path.write_bytes(pem)
            provider = GitHubAppInstallationTokenProvider(
                app_id="12345",
                installation_id="67890",
                private_key_path=key_path,
            )
            token = provider._create_jwt()

        header_part, payload_part, signature_part = token.split(".")
        header = json.loads(decode_part(header_part))
        payload = json.loads(decode_part(payload_part))
        self.assertEqual("RS256", header["alg"])
        self.assertEqual("12345", payload["iss"])
        self.assertLessEqual(payload["exp"] - int(time.time()), 540)
        private_key.public_key().verify(
            decode_part(signature_part),
            f"{header_part}.{payload_part}".encode("ascii"),
            padding.PKCS1v15(),
            hashes.SHA256(),
        )


if __name__ == "__main__":
    unittest.main()

