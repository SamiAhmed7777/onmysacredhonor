from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from pykeepass import PyKeePass
from crown.migration import _random_parameters
from crown.vault import VaultSession, EntryData, VaultError, generate_password, _binary_records

KEY = "synthetic preview master passphrase"
SAMPLE = EntryData("Test title", "sample username", "fixture-only-secret",
                   "https://example.invalid", "private fixture note", "Test folder")


class VaultTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.folder = Path(self.tmp.name)
        self.s = VaultSession()

    def test_create_edit_reopen_and_recover_prior_version(self):
        self.s.create(KEY)
        id = self.s.add(SAMPLE)
        self.assertEqual(self.s.list_entries("title")[0].id, id)
        self.assertFalse(self.s.list_entries(SAMPLE.password))
        original = self.folder / "original.kdbx"
        self.s.save_new_version(original)
        before = original.read_bytes()
        self.assertNotIn(SAMPLE.password.encode(), before)
        changed = EntryData("Updated title", "sample username", "another fixture secret",
                            SAMPLE.url, SAMPLE.notes, "Other folder")
        self.s.edit(id, changed)
        version = self.folder / "version.kdbx"
        self.s.save_new_version(version)
        self.assertEqual(original.read_bytes(), before)
        self.s.lock()
        self.s.open(version, KEY)
        self.assertEqual(self.s.get_entry(id), changed)
        reopened = PyKeePass(version, password=KEY)
        self.assertEqual(len(reopened.entries[0].history), 1)
        self.assertEqual(reopened.entries[0].history[0].password, SAMPLE.password)
        self.s.remove(id)
        clean = self.folder / "removed.kdbx"
        self.s.save_new_version(clean)
        self.s.lock()
        self.s.open(clean, KEY)
        self.assertEqual(self.s.list_entries(), [])
        self.s.lock()
        self.s.open(original, KEY)
        self.assertEqual(self.s.get_entry(id), SAMPLE)

    def test_idle_expiration_no_reactivation(self):
        now = [0.0]
        session = VaultSession(idle_seconds=10, clock=lambda: now[0])
        session.create(KEY)
        id = session.add(SAMPLE)
        now[0] = 10.0
        session.touch()
        self.assertFalse(session.unlocked)
        self.assertFalse(session.dirty)
        with self.assertRaises(VaultError):
            session.get_entry(id)
        with self.assertRaises(VaultError):
            session.save_new_version(self.folder / "bad.kdbx")
        self.assertFalse((self.folder / "bad.kdbx").exists())

    def test_refuse_existing_and_race(self):
        self.s.create(KEY)
        self.s.add(SAMPLE)
        dest = self.folder / "existing.kdbx"
        dest.write_bytes(b"existing")
        with self.assertRaises(VaultError):
            self.s.save_new_version(dest)
        self.assertEqual(dest.read_bytes(), b"existing")
        race = self.folder / "race.kdbx"
        def create_race(staged, target):
            target.write_bytes(b"other writer")
            raise FileExistsError()
        with patch("crown.vault.os.link", side_effect=create_race):
            with self.assertRaises(VaultError):
                self.s.save_new_version(race)
        self.assertEqual(race.read_bytes(), b"other writer")
        self.assertTrue(self.s.dirty)

    def test_backup_keeps_metadata_binaries_and_fresh_parameters(self):
        self.s.create(KEY)
        self.s.add(SAMPLE)
        base = self.folder / "base.kdbx"
        self.s.save_new_version(base)
        self.s.lock()
        # Independent fixture editor adds data the desktop doesn't expose.
        db = PyKeePass(base, password=KEY)
        db.entries[0].set_custom_property("fixture custom", "fixture value", protect=True)
        attachment = db.add_binary(b"synthetic attachment", protected=True)
        db.entries[0].add_attachment(attachment, "fixture.txt")
        db.save()
        frozen = base.read_bytes()
        self.s.open(base, KEY)
        backup = self.folder / "backup.kdbx"
        self.s.save_new_version(backup)
        self.assertEqual(base.read_bytes(), frozen)
        new = PyKeePass(backup, password=KEY)
        old = PyKeePass(base, password=KEY)
        self.assertEqual(new.entries[0].get_custom_property("fixture custom"), "fixture value")
        self.assertEqual(new.binaries, old.binaries)
        self.assertEqual(_binary_records(new), _binary_records(old))
        self.assertTrue(all(a != b for a,b in zip(_random_parameters(new), _random_parameters(old))))

    def test_wrong_password_and_failed_copy(self):
        self.s.create(KEY)
        self.s.add(SAMPLE)
        path = self.folder / "valid.kdbx"
        with patch("crown.vault._xml_bytes", side_effect=[b"first", b"different"]):
            with self.assertRaises(VaultError):
                self.s.save_new_version(path)
        self.assertFalse(path.exists())
        self.s.save_new_version(path)
        self.s.lock()
        with self.assertRaises(VaultError):
            self.s.open(path, "wrong password")
        self.assertFalse(self.s.unlocked)

    def test_password_generator_and_invalid_lengths(self):
        for _ in range(20):
            password = generate_password()
            self.assertEqual(len(password), 24)
            self.assertTrue(any(c.islower() for c in password))
            self.assertTrue(any(c.isupper() for c in password))
            self.assertTrue(any(c.isdigit() for c in password))
            self.assertTrue(any(not c.isalnum() for c in password))
        for invalid in (0, 15, 129, True):
            with self.assertRaises(VaultError):
                generate_password(invalid)


if __name__ == "__main__":
    unittest.main()
