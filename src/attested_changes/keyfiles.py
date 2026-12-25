"""Ed25519 keys in files, one private and one public per holder (decision I12).

Enforced: a private key file is created with mode 0600 and never overwritten; it
is loaded only if the file that was opened is a regular file, owned by the
current user, with no group or other permission; a symbolic link and a private
key offered as a public one are refused. A refusal never quotes a file.

Not enforced: access lists beyond the mode bits, the directories above the file,
the public key file's permissions, and who else runs as the same user. The key is
not encrypted.
"""

import errno
import os
import stat
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .signing import KeyFormatError, Signer, Verifier

_MAX_KEY_FILE = 16 * 1024


class KeyFileError(ValueError):
    """A key file was refused or not written; the message names the file and why."""


def _create(path: Path, data: bytes, mode: int) -> None:
    """A new file only. A file left half written is removed."""
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    except OSError as exc:
        raise KeyFileError(f"{path}: cannot create: {type(exc).__name__}") from None
    try:
        with os.fdopen(fd, "wb") as file:
            file.write(data)
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def generate(name: str | Path) -> tuple[Path, Path]:
    """Write ``NAME.key`` and ``NAME.pub`` and return both paths.

    Refuses (``KeyFileError``), writing nothing, if either one exists.
    """
    private, public = Path(f"{name}.key"), Path(f"{name}.pub")
    for path in (private, public):
        if os.path.lexists(path):
            raise KeyFileError(f"{path}: already exists; nothing written")
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    _create(private, pem, 0o600)
    try:
        _create(public, Signer(key).public_pem(), 0o644)
    except BaseException:
        private.unlink(missing_ok=True)
        raise
    return private, public


def _read(path: str | Path, *, private: bool) -> bytes:
    """Checks are made on the open file, so the path cannot be swapped after them."""
    # Non-blocking, so that a FIFO is refused instead of waited on.
    flags = os.O_RDONLY | os.O_NONBLOCK | (os.O_NOFOLLOW if private else 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        reason = (
            "is a symbolic link"
            if private and exc.errno == errno.ELOOP
            else f"cannot open: {type(exc).__name__}"
        )
        raise KeyFileError(f"{path}: {reason}") from None
    try:
        found = os.fstat(fd)
        if not stat.S_ISREG(found.st_mode):
            raise KeyFileError(f"{path}: not a regular file")
        if private and found.st_uid != os.geteuid():
            raise KeyFileError(f"{path}: not owned by the current user")
        if private and found.st_mode & 0o077:
            mode = stat.S_IMODE(found.st_mode)
            raise KeyFileError(f"{path}: group or others have permission (mode {mode:04o})")
        return os.read(fd, _MAX_KEY_FILE)
    finally:
        os.close(fd)


def load_signer(path: str | Path) -> Signer:
    """Refuses (``KeyFileError``) a file that is not the user's own and private."""
    pem = _read(path, private=True)
    try:
        return Signer.from_pem(pem)
    except KeyFormatError:
        raise KeyFileError(f"{path}: not an unencrypted Ed25519 private key") from None


def load_verifier(path: str | Path) -> Verifier:
    """Refuses (``KeyFileError``) anything but a public key, and any private key."""
    pem = _read(path, private=False)
    if b"PRIVATE KEY" in pem:
        raise KeyFileError(f"{path}: holds a private key; give the public key")
    try:
        return Verifier.from_pem(pem)
    except KeyFormatError:
        raise KeyFileError(f"{path}: not an Ed25519 public key") from None
