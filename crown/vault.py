"""Local-only Crown desktop session preview, for synthetic data.

Every commit writes a verified, new KDBX file. Never modify an input vault.
No networking, account automation, plaintext export, or custom cryptography.
"""
from dataclasses import dataclass, field
from functools import wraps
import io
import os
from pathlib import Path
import secrets
import stat
import string
import tempfile
import time

from lxml import etree
from pykeepass import PyKeePass, create_database

from .migration import _check_format, _random_parameters, MAX_BYTES, MAX_FIELD


class VaultError(Exception):
    pass


def guarded(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except VaultError:
            raise
        except Exception:
            raise VaultError("Vault operation failed; no existing file was replaced.") from None
    return wrapper


@dataclass(frozen=True)
class EntrySummary:
    id: str
    title: str = field(repr=False)
    username: str = field(repr=False)
    group: str = field(repr=False)


@dataclass(frozen=True, repr=False)
class EntryData:
    title: str
    username: str
    password: str
    url: str
    notes: str
    group: str = ""


def generate_password(length: int = 24) -> str:
    if type(length) is not int or not 16 <= length <= 128:
        raise VaultError("Password length must be between 16 and 128.")
    sets = (string.ascii_lowercase, string.ascii_uppercase, string.digits, "!@#$%^&*_-+=")
    alphabet = "".join(sets)
    # Uniform draw, rejection rather than biased fixed-position composition.
    while True:
        result = "".join(secrets.choice(alphabet) for _ in range(length))
        if all(any(c in group for c in result) for group in sets):
            return result


def _validate_fields(data: EntryData):
    if not data.title.strip():
        raise VaultError("An entry needs a title.")
    for value in (data.title, data.username, data.password, data.url, data.notes, data.group):
        if not isinstance(value, str) or len(value) > MAX_FIELD or any(
            not (c in "\t\r\n" or 0x20 <= ord(c) <= 0xD7FF or
                 0xE000 <= ord(c) <= 0xFFFD or 0x10000 <= ord(c) <= 0x10FFFF)
            for c in value):
            raise VaultError("Unsupported entry contents.")


def _xml_bytes(kp):
    # XML stays in process memory; never write it or a digest of secrets to disk.
    raw = kp.xml()
    return etree.tostring(etree.fromstring(raw), method="c14n")


def _binary_records(kp):
    # Preserve KDBX4 attachment bytes and the protection flag, not only content.
    return tuple(bytes(item.data) for item in kp.kdbx.body.payload.inner_header.binary)


def _publish(data: bytes, destination: Path):
    if destination.suffix.lower() != ".kdbx" or os.path.lexists(destination):
        raise VaultError("Choose a new .kdbx file. Existing files are never overwritten.")
    if len(data) > MAX_BYTES:
        raise VaultError("Vault exceeds preview size limit.")
    with tempfile.TemporaryDirectory(prefix=".crown-", dir=destination.parent) as directory:
        staged = Path(directory) / "vault.kdbx"
        fd = os.open(staged, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        if staged.read_bytes() != data:
            raise VaultError("Staged encrypted bytes did not match verified data.")
        os.link(staged, destination)


class VaultSession:
    """Explicit session, with idle lock. Python memory erasure is NOT guaranteed."""
    def __init__(self, idle_seconds=300, clock=time.monotonic):
        if type(idle_seconds) is not int or not 1 <= idle_seconds <= 3600:
            raise VaultError("Invalid idle timeout.")
        self._idle = idle_seconds
        self._clock = clock
        self._last = 0
        self._db = None
        self.dirty = False

    @property
    def unlocked(self):
        self.expire()
        return self._db is not None

    def expire(self):
        if self._db is not None and self._clock() - self._last >= self._idle:
            self.lock()
            return True
        return False

    def lock(self):
        self._db = None
        self.dirty = False

    def _require(self):
        if not self.unlocked:
            raise VaultError("Vault is locked.")
        self._last = self._clock()
        return self._db

    def touch(self):
        if self.unlocked:
            self._last = self._clock()

    @guarded
    def open(self, source: Path, password: str):
        if self.unlocked:
            raise VaultError("Lock the current vault before opening another.")
        if source.suffix.lower() != ".kdbx" or not stat.S_ISREG(source.stat().st_mode):
            raise VaultError("Select a local KDBX file.")
        with source.open("rb") as stream:
            data = stream.read(MAX_BYTES + 1)
        if not data or len(data) > MAX_BYTES:
            raise VaultError("Unsupported vault size.")
        db = PyKeePass(io.BytesIO(data), password=password)
        _check_format(db)
        self._db = db
        self._last = self._clock()
        self.dirty = False

    @guarded
    def create(self, passphrase: str):
        if self.unlocked:
            raise VaultError("Lock the current vault before creating another.")
        if not 16 <= len(passphrase) <= 1024:
            raise VaultError("Choose a strong new passphrase of at least 16 characters.")
        buffer = io.BytesIO()
        db = create_database(buffer, password=passphrase)
        _check_format(db)
        self._db = db
        self._last = self._clock()
        self.dirty = True

    def _entry(self, db, id):
        for item in db.entries:
            if str(item.uuid) == id:
                return item
        raise VaultError("Entry not found.")

    @guarded
    def list_entries(self, search=""):
        db = self._require()
        query = search.casefold()
        rows = []
        for entry in db.entries:
            group = "" if entry.group.uuid == db.root_group.uuid else entry.group.name
            if query and not any(query in (value or "").casefold()
                                 for value in (entry.title, entry.username, entry.url, group)):
                continue
            rows.append(EntrySummary(str(entry.uuid), entry.title or "", entry.username or "", group or ""))
        return rows

    @guarded
    def get_entry(self, id):
        db = self._require()
        entry = self._entry(db, id)
        group = "" if entry.group.uuid == db.root_group.uuid else entry.group.name
        return EntryData(entry.title or "", entry.username or "", entry.password or "",
                         entry.url or "", entry.notes or "", group or "")

    def _group(self, db, name):
        if not name:
            return db.root_group
        for group in db.root_group.subgroups:
            if group.name == name:
                return group
        return db.add_group(db.root_group, name)

    @guarded
    def add(self, data: EntryData):
        _validate_fields(data)
        db = self._require()
        group = self._group(db, data.group)
        entry = db.add_entry(group, data.title, data.username, data.password,
                             url=data.url, notes=data.notes, force_creation=True)
        self.dirty = True
        return str(entry.uuid)

    @guarded
    def edit(self, id, data: EntryData):
        _validate_fields(data)
        db = self._require()
        entry = self._entry(db, id)
        # Do not flatten a nested imported group merely by opening/editing fields.
        old_group = "" if entry.group.uuid == db.root_group.uuid else entry.group.name
        entry.save_history()
        entry.title, entry.username, entry.password = data.title, data.username, data.password
        entry.url, entry.notes = data.url, data.notes
        if data.group != old_group:
            db.move_entry(entry, self._group(db, data.group))
        self.dirty = True

    @guarded
    def remove(self, id):
        db = self._require()
        entry = self._entry(db, id)
        # New-version-only write keeps original vault recoverable.
        db.delete_entry(entry)
        self.dirty = True

    @guarded
    def save_new_version(self, destination: Path):
        db = self._require()
        if destination.suffix.lower() != ".kdbx" or os.path.lexists(destination):
            raise VaultError("Choose a new .kdbx filename.")
        before = _random_parameters(db)
        expected = _xml_bytes(db)
        binaries = _binary_records(db)
        output = io.BytesIO()
        db.save(output)
        data = output.getvalue()
        if len(data) > MAX_BYTES:
            raise VaultError("Vault exceeds preview size limit.")
        verified = PyKeePass(io.BytesIO(data), password=db.password)
        _check_format(verified)
        if any(a == b for a, b in zip(before, _random_parameters(verified))):
            raise VaultError("Encryption parameters did not refresh.")
        if _xml_bytes(verified) != expected or _binary_records(verified) != binaries:
            raise VaultError("Encrypted vault verification failed.")
        _publish(data, destination)
        self.dirty = False
