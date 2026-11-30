import hashlib
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import hash_generator


class HashGeneratorTests(unittest.TestCase):
    def test_hash_text_uses_utf8_by_default(self):
        text = "hello"
        self.assertEqual(
            hash_generator.hash_text(text),
            hashlib.sha256(text.encode("utf-8")).hexdigest(),
        )

    def test_hash_text_supports_algorithm_and_encoding(self):
        text = "Hello"
        self.assertEqual(
            hash_generator.hash_text(text, "sha512", "utf-16"),
            hashlib.sha512(text.encode("utf-16")).hexdigest(),
        )

    def test_hash_bytes_rejects_unknown_algorithm(self):
        with self.assertRaisesRegex(ValueError, "unsupported hash algorithm"):
            hash_generator.hash_bytes(b"data", "not-a-real-algorithm")

    def test_hash_bytes_supports_shake_digest_size(self):
        self.assertEqual(
            hash_generator.hash_bytes(b"hello", "shake_128", digest_size=16),
            hashlib.shake_128(b"hello").hexdigest(16),
        )

    def test_hash_bytes_rejects_nonpositive_digest_size(self):
        with self.assertRaisesRegex(ValueError, "digest_size must be greater than zero"):
            hash_generator.hash_bytes(b"data", "sha256", digest_size=0)

    def test_hash_file_reads_in_chunks(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "payload.bin"
            data = bytes(range(256)) * 5000
            path.write_bytes(data)

            self.assertEqual(
                hash_generator.hash_file(path, "sha256", chunk_size=128),
                hashlib.sha256(data).hexdigest(),
            )

    def test_main_hashes_text(self):
        result = subprocess.run(
            [sys.executable, "hash_generator.py", "hello", "-a", "sha1"],
            check=True,
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.stdout.strip(), hashlib.sha1(b"hello").hexdigest())

    def test_main_hashes_stdin(self):
        result = subprocess.run(
            [sys.executable, "hash_generator.py", "--stdin", "-a", "sha256"],
            input="hello",
            check=True,
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.stdout.strip(), hashlib.sha256(b"hello").hexdigest())

    def test_main_hashes_with_shake(self):
        result = subprocess.run(
            [
                sys.executable,
                "hash_generator.py",
                "hello",
                "-a",
                "shake_256",
                "--digest-size",
                "16",
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.stdout.strip(), hashlib.shake_256(b"hello").hexdigest(16))

    def test_main_rejects_multiple_sources(self):
        result = subprocess.run(
            [sys.executable, "hash_generator.py", "hello", "--stdin"],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("choose only one source", result.stderr)


if __name__ == "__main__":
    unittest.main()
