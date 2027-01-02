"""Explicit, offline LastPass CSV to a NEW standard KDBX4 vault.

No account connection, browser access, network, plaintext output or in-place
modification. PyKeePass performs all KDBX cryptography.
"""
from collections import Counter
import csv
from dataclasses import dataclass
import io
import os
from pathlib import Path
import stat
import tempfile

from pykeepass import PyKeePass, create_database

MAX_BYTES = 32 * 1024 * 1024
MAX_ROWS = 10000
MAX_FIELD = 256 * 1024
REQUIRED = frozenset(("url", "username", "password", "extra", "name", "grouping"))
ALLOWED = REQUIRED | {"fav"}


class MigrationError(Exception):
    """Only fixed, non-secret messages may leave this module."""


@dataclass(frozen=True, repr=False)
class Row:
    url: str
    username: str
    password: str
    extra: str
    name: str
    grouping: str
    fav: str


def parse_export(raw: bytes) -> list[Row]:
    if not raw or len(raw) > MAX_BYTES:
        raise MigrationError("Export is empty or exceeds the supported size.")
    try:
        stream = io.StringIO(raw.decode("utf-8-sig"), newline="")
        reader = csv.reader(stream, strict=True)
        headers = next(reader)
        if len(headers) != len(set(headers)) or not REQUIRED <= set(headers) <= ALLOWED:
            raise MigrationError("Unsupported CSV columns; no records imported.")
        rows = []
        for fields in reader:
            if len(fields) != len(headers) or len(rows) >= MAX_ROWS:
                raise MigrationError("Malformed or oversized export; no records imported.")
            # KDBX uses XML internally; reject unrepresentable characters rather than dropping them.
            if any(len(v) > MAX_FIELD or any(
                not (c in "\t\r\n" or 0x20 <= ord(c) <= 0xD7FF or
                     0xE000 <= ord(c) <= 0xFFFD or 0x10000 <= ord(c) <= 0x10FFFF)
                for c in v) for v in fields):
                raise MigrationError("Unsupported field contents; no records imported.")
            values = dict(zip(headers, fields))
            if values.get("fav", "") not in ("", "0", "1"):
                raise MigrationError("Unrecognized favorite value; no records imported.")
            rows.append(Row(**{k: values.get(k, "") for k in Row.__annotations__}))
        if not rows:
            raise MigrationError("No records found.")
        return rows
    except (UnicodeError, csv.Error, StopIteration):
        raise MigrationError("Invalid CSV encoding or structure; no records imported.") from None


def read_export(source: Path) -> list[Row]:
    try:
        if not stat.S_ISREG(source.stat().st_mode):
            raise MigrationError("Choose a regular CSV file.")
        with source.open("rb") as f:
            return parse_export(f.read(MAX_BYTES + 1))
    except OSError:
        raise MigrationError("Could not read the selected export.") from None


def _snapshot(kp: PyKeePass) -> Counter:
    for entry in kp.entries:
        grouping = entry.get_custom_property("LastPass grouping") or ""
        if grouping:
            if entry.group.name != grouping or entry.group.parentgroup.uuid != kp.root_group.uuid:
                raise MigrationError("Vault grouping verification did not match.")
        elif entry.group.uuid != kp.root_group.uuid:
            raise MigrationError("Vault grouping verification did not match.")
    return Counter(Row(
        e.url or "", e.username or "", e.password or "", e.notes or "",
        e.title or "", e.get_custom_property("LastPass grouping") or "",
        e.get_custom_property("LastPass favorite") or "",
    ) for e in kp.entries)


def _random_parameters(kp: PyKeePass) -> tuple[bytes, bytes, bytes, bytes]:
    header = kp.kdbx.header.value.dynamic_header
    return (header.master_seed.data, header.encryption_iv.data,
            header.kdf_parameters.data.dict.S.value,
            kp.kdbx.body.payload.inner_header.protected_stream_key.data)


def _check_format(kp: PyKeePass) -> None:
    # Fail closed if a future library template silently downgrades encryption.
    if kp.version[0] != 4 or kp.encryption_algorithm != "aes256" or kp.kdf_algorithm not in ("argon2", "argon2id"):
        raise MigrationError("Unexpected encrypted vault format.")
    params = kp.kdbx.header.value.dynamic_header.kdf_parameters.data.dict
    if params.M.value < 64 * 1024 * 1024 or params.I.value < 3:
        raise MigrationError("Vault key derivation settings are below the minimum.")


def migrate(source: Path, destination: Path, passphrase: str) -> int:
    """Return a count only after complete encrypted reopen and field reconciliation.

    Destination must not exist. A same-directory exclusive hard-link publishes
    the verified file without replacing existing data, including a racing writer.
    Filesystems without that capability fail closed.
    """
    if len(passphrase) < 16 or len(passphrase) > 1024:
        raise MigrationError("Choose a new, strong passphrase of at least 16 characters.")
    if destination.suffix.lower() != ".kdbx" or os.path.lexists(destination):
        raise MigrationError("Choose a new .kdbx file; existing files are never overwritten.")
    rows = read_export(source)
    try:
        with tempfile.TemporaryDirectory(prefix=".crown-", dir=destination.parent) as work:
            staged = Path(work) / "candidate.kdbx"
            kp = create_database(staged, password=passphrase)
            if os.name == "posix":
                staged.chmod(0o600)
            _check_format(kp)
            initial_randomness = _random_parameters(kp)
            groups = {"": kp.root_group}
            for row in rows:
                if row.grouping not in groups:
                    groups[row.grouping] = kp.add_group(kp.root_group, row.grouping)
                entry = kp.add_entry(groups[row.grouping], row.name, row.username,
                                     row.password, url=row.url, notes=row.extra,
                                     force_creation=True)
                entry.set_custom_property("LastPass grouping", row.grouping, protect=True)
                entry.set_custom_property("LastPass favorite", row.fav, protect=True)
            kp.save()
            if os.name == "posix":
                staged.chmod(0o600)
            reopened = PyKeePass(staged, password=passphrase)
            _check_format(reopened)
            if any(a == b for a, b in zip(initial_randomness, _random_parameters(reopened))):
                raise MigrationError("Vault encryption parameters did not refresh.")
            if _snapshot(reopened) != Counter(rows):
                raise MigrationError("Vault verification did not match every source record.")
            with staged.open("rb+") as f:
                os.fsync(f.fileno())
            os.link(staged, destination)
        return len(rows)
    except MigrationError:
        raise
    except Exception:
        # Do not surface backend error messages: they can contain entry fields.
        raise MigrationError("Migration could not complete securely. Check your destination and export.") from None
