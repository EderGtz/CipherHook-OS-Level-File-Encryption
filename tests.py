import base64
import os
import stat
import tempfile
import time
import unittest
from io import BytesIO
from pathlib import Path
from unittest.mock import patch

from Cryptodome.Cipher import AES
from Cryptodome.Random import get_random_bytes
from watchdog.observers import Observer
import zlib

import main


class CipherHookTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.folder = self.root / "files"
        self.folder.mkdir()
        self.keys = self.root / "keys"
        for name, value in (("keys_directory", str(self.keys)), ("print", lambda *_: None)):
            patcher = patch.object(main, name, value, create=True)
            patcher.start()
            self.addCleanup(patcher.stop)
        main.generate_RSA_key(self.keys)

    def create(self, name, content=b"secret"):
        path = self.folder / name
        path.write_bytes(content)
        return path

    def names(self):
        return sorted(path.name for path in self.folder.iterdir())

    def test_same_stem_files_survive_a_round_trip(self):
        contents = {"photo.jpg": b"image", "photo.txt": b"text", "photo": b"none", "a.tar.gz": b"tar"}
        for name, content in contents.items():
            self.assertTrue(main.encrypt_file(self.create(name, content)))
        self.assertEqual(self.names(), sorted(name + main.CRYPT_EXTENSION for name in contents))

        for path in list(self.folder.iterdir()):
            self.assertTrue(main.decrypt_file(path))
        self.assertEqual({p.name: p.read_bytes() for p in self.folder.iterdir()}, contents)

    def test_empty_file_round_trip(self):
        main.encrypt_file(self.create("empty.txt", b""))
        self.assertTrue(main.decrypt_file(self.folder / ("empty.txt" + main.CRYPT_EXTENSION)))
        self.assertEqual((self.folder / "empty.txt").read_bytes(), b"")

    def test_encrypt_does_not_overwrite(self):
        original = self.create("a.txt")
        existing = self.create("a.txt" + main.CRYPT_EXTENSION, b"older")
        self.assertFalse(main.encrypt_file(original))
        self.assertEqual(original.read_bytes(), b"secret")
        self.assertEqual(existing.read_bytes(), b"older")

    def test_decrypt_does_not_overwrite(self):
        main.encrypt_file(self.create("a.txt"))
        newer = self.create("a.txt", b"newer")
        encrypted = self.folder / ("a.txt" + main.CRYPT_EXTENSION)
        self.assertFalse(main.decrypt_file(encrypted))
        self.assertEqual(newer.read_bytes(), b"newer")
        self.assertTrue(encrypted.exists())

    def test_uses_a_256_bit_session_key(self):
        payload = BytesIO(base64.decodebytes(main.encrypt(self.create("a.txt"))))
        cipher, size = main.get_rsa_cipher("pri")
        self.assertEqual(len(cipher.decrypt(payload.read(size))), 32)

    def test_reads_files_made_with_the_old_16_byte_key(self):
        session_key = get_random_bytes(16)
        cipher = AES.new(session_key, AES.MODE_EAX)
        text, tag = cipher.encrypt_and_digest(zlib.compress(b"old file"))
        rsa, _ = main.get_rsa_cipher("pub")
        payload = rsa.encrypt(session_key) + cipher.nonce + tag + text
        old = self.create("text1" + main.CRYPT_EXTENSION, base64.encodebytes(payload))
        self.assertTrue(main.decrypt_file(old))
        self.assertEqual((self.folder / "text1").read_bytes(), b"old file")

    def test_modified_file_is_rejected_and_kept(self):
        main.encrypt_file(self.create("a.txt"))
        encrypted = self.folder / ("a.txt" + main.CRYPT_EXTENSION)
        payload = bytearray(base64.decodebytes(encrypted.read_bytes()))
        payload[-1] ^= 1
        encrypted.write_bytes(base64.encodebytes(bytes(payload)))
        self.assertFalse(main.decrypt_file(encrypted))
        self.assertEqual(self.names(), [encrypted.name])

    def test_original_is_kept_without_keys(self):
        original = self.create("a.txt")
        with patch.object(main, "keys_directory", str(self.root / "missing")):
            self.assertFalse(main.encrypt_file(original))
        self.assertEqual(self.names(), ["a.txt"])

    def test_original_is_kept_when_it_changes_meanwhile(self):
        original = self.create("a.txt")

        def slow_encrypt(path):
            path.write_bytes(b"a longer text saved later")
            return b"stale"

        with patch.object(main, "encrypt", slow_encrypt):
            self.assertFalse(main.encrypt_file(original))
        self.assertEqual(self.names(), ["a.txt"])

    def test_keys_and_links_are_not_encrypted(self):
        self.assertFalse(main.encrypt_file(self.keys / "key.pri"))
        link = self.folder / "link"
        link.symlink_to(self.create("real.txt"))
        self.assertFalse(main.encrypt_file(link))
        self.assertTrue(link.is_symlink())

    def test_existing_keys_are_not_replaced(self):
        before = (self.keys / "key.pri").read_bytes()
        with self.assertRaises(FileExistsError):
            main.generate_RSA_key(self.keys)
        self.assertEqual((self.keys / "key.pri").read_bytes(), before)

    @unittest.skipUnless(os.name == "posix", "POSIX permissions")
    def test_private_key_is_only_for_the_owner(self):
        self.assertEqual(stat.S_IMODE((self.keys / "key.pri").stat().st_mode), 0o600)

    def wait_for(self, name):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if self.names() == [name]:
                return
            time.sleep(0.02)
        self.fail(f"Expected only {name}, found {self.names()}")

    def test_daemon_survives_an_error_and_handles_renames(self):
        observer = Observer()
        observer.schedule(main.FileHandler(main.encrypt_file), str(self.folder), recursive=True)
        observer.start()
        try:
            with patch.object(main, "encrypt", side_effect=ValueError("broken")) as broken:
                failed = self.create("first.txt")
                deadline = time.monotonic() + 5
                while not broken.called and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertTrue(broken.called)
            failed.rename(self.folder / "second.txt")
            self.wait_for("second.txt" + main.CRYPT_EXTENSION)
        finally:
            observer.stop()
            observer.join()


if __name__ == "__main__":
    unittest.main()
