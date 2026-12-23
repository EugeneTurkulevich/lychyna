"""Sealed vault files: AES-256-GCM, with the file's name as associated data.

The name binds each file to its role: a sealed manifest copied over the sealed map
does not open. The key is 32 random bytes in a file kept outside the vault; there
is no passphrase mode, so nothing has to be typed or stretched on every command.
"""
import hashlib
import os
import secrets
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .codebook import Stop


def new_key_file(path):
    """Create a key file; an existing file is never overwritten, a lost key cannot be rebuilt."""
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        raise Stop(f"key file already exists: {path}") from None
    with os.fdopen(fd, "w") as f:
        f.write(secrets.token_hex(32) + "\n")


def read_key(path):
    try:
        key = bytes.fromhex(Path(path).read_text("ascii").strip())
    except (OSError, ValueError):
        raise Stop(f"cannot read a key from {path}") from None
    if len(key) != 32:
        raise Stop(f"{path}: not a vault key")
    return key


def key_id(key):
    """Says which key a vault was sealed with, without helping to find the key."""
    return hashlib.sha256(b"lychyna vault key id\0" + key).hexdigest()[:16]


def seal(key, name, data):
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, data, name.encode())


def unseal(key, name, blob):
    try:
        return AESGCM(key).decrypt(blob[:12], blob[12:], name.encode())
    except (InvalidTag, ValueError):
        raise Stop(f"{name}: cannot be opened: damaged, or put in place of another file") from None
