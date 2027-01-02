import csv
import io
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from pykeepass import PyKeePass
from pykeepass.exceptions import CredentialsError

from crown.migration import MigrationError, migrate, parse_export, _random_parameters

HEADER = ["url", "username", "password", "extra", "name", "grouping", "fav"]
KEY = "disposable preview passphrase only"
ROWS = [
    ["https://example.invalid", "fixture-user", "synthetic-secret-123", "line one\nline two, ß", "Demo", "Work", "1"],
    ["https://example.invalid", "fixture-user", "different fixture secret", "note", "Demo", "Work", "0"],
    ["http://sn", "", "", "Synthetic secure note", "Note", "", ""],
]


def export(rows=ROWS, headers=HEADER):
    s = io.StringIO(newline="")
    writer = csv.writer(s)
    writer.writerow(headers)
    writer.writerows(rows)
    return s.getvalue().encode("utf-8-sig")


class MigrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.folder = Path(self.tmp.name)
        self.source = self.folder / "synthetic.csv"
        self.target = self.folder / "test.kdbx"
        self.source.write_bytes(export())

    def test_roundtrip_duplicates_unicode_notes_favorites(self):
        original = self.source.read_bytes()
        self.assertEqual(migrate(self.source, self.target, KEY), 3)
        kp = PyKeePass(self.target, password=KEY)
        self.assertEqual(len(kp.entries), 3)
        self.assertEqual(kp.entries[0].notes, ROWS[0][3])
        self.assertEqual(kp.entries[0].get_custom_property("LastPass favorite"), "1")
        self.assertEqual(kp.entries[0].group.name, "Work")
        self.assertEqual(kp.entries[1].password, ROWS[1][2])
        with self.assertRaises(CredentialsError):
            PyKeePass(self.target, password="wrong fixture passphrase")
        vault = self.target.read_bytes()
        for row in ROWS:
            for secret in [row[2], row[3]]:
                if secret:
                    self.assertNotIn(secret.encode(), vault)
        self.assertEqual(self.source.read_bytes(), original)

    def test_independent_vaults_use_fresh_encryption_parameters(self):
        migrate(self.source, self.target, KEY)
        other = self.folder / "other.kdbx"
        migrate(self.source, other, KEY)
        a = _random_parameters(PyKeePass(self.target, password=KEY))
        b = _random_parameters(PyKeePass(other, password=KEY))
        self.assertEqual(len(a), 4)
        self.assertTrue(all(left != right for left, right in zip(a, b)))
        self.assertNotEqual(self.target.read_bytes(), other.read_bytes())

    def test_encrypted_tamper_rejected(self):
        migrate(self.source, self.target, KEY)
        damaged = bytearray(self.target.read_bytes())
        damaged[-32] ^= 1
        other = self.folder / "tampered.kdbx"
        other.write_bytes(damaged)
        with self.assertRaises(Exception):
            PyKeePass(other, password=KEY)

    def test_refuse_existing_target(self):
        self.target.write_bytes(b"unrelated")
        with self.assertRaises(MigrationError):
            migrate(self.source, self.target, KEY)
        self.assertEqual(self.target.read_bytes(), b"unrelated")

    def test_failed_verification_never_publishes(self):
        with patch("crown.migration._snapshot", return_value={}):
            with self.assertRaises(MigrationError):
                migrate(self.source, self.target, KEY)
        self.assertFalse(self.target.exists())
        self.assertEqual(list(self.folder.iterdir()), [self.source])

    def test_unknown_columns_and_ragged_rows(self):
        for bad in [export([ROWS[0] + ["field"]], HEADER+["custom"]),
                    export([ROWS[0][:-1]]), export([ROWS[0]], HEADER[:-1]),
                    b"not csv", b""]:
            with self.subTest():
                with self.assertRaises(MigrationError):
                    parse_export(bad)

    def test_control_character_rejected(self):
        row = ROWS[0].copy()
        row[3] = "test\x00note"
        with self.assertRaises(MigrationError):
            parse_export(export([row]))

    def test_weak_new_passphrase_refused(self):
        with self.assertRaises(MigrationError):
            migrate(self.source, self.target, "short")
        self.assertFalse(self.target.exists())

    def test_racing_destination_is_not_overwritten(self):
        def racing_link(staged, destination):
            destination.write_bytes(b"racing writer")
            raise FileExistsError()
        with patch("crown.migration.os.link", side_effect=racing_link):
            with self.assertRaises(MigrationError):
                migrate(self.source, self.target, KEY)
        self.assertEqual(self.target.read_bytes(), b"racing writer")


if __name__ == "__main__":
    unittest.main()
