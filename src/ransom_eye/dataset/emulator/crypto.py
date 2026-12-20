"""Reversible file transformation for the RansomEye training-data emulator.

This module is part of a university final-year project (FYP) that builds a
machine-learning ransomware *detector*. The emulator produces labelled training
data by transforming files inside an isolated sandbox directory using standard
AES-256-GCM, then restoring them with the bundled decrypt tool. Every
transformed file carries a self-identifying header so the decrypt tool can
recognise and restore it without ambiguity.

Safety constraints (docs/DECISIONS.md D-003):
- Operates only inside a sandbox directory verified by sandbox.py.
- The key is saved next to the data so files are always recoverable.
- No network, persistence, spreading, or shadow-copy interaction.
- Intended for use in a VM only.
"""
import hashlib
import os
import struct

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b'REYE_EMU\x00'
HEADER_VERSION = 1
MODE_FULL = 0
MODE_PARTIAL = 1
NONCE_LEN = 12
TAG_LEN = 16
HASH_LEN = 32
HEADER_FMT = f'<{len(MAGIC)}sBBB{NONCE_LEN}s{HASH_LEN}sQQ{TAG_LEN}s'
HEADER_LEN = struct.calcsize(HEADER_FMT)


def generate_key():
    """Return a fresh 256-bit key as raw bytes."""
    return AESGCM.generate_key(bit_length=256)


def key_to_hex(key):
    return key.hex()


def key_from_hex(hex_str):
    raw = bytes.fromhex(hex_str)
    if len(raw) != 32:
        raise ValueError('KEY_LENGTH_INVALID')
    return raw


def is_transformed(data):
    """True when *data* starts with the emulator header magic."""
    return data[:len(MAGIC)] == MAGIC


def _pack_header(version, mode, nonce, plaintext_hash, plaintext_len,
                 break_even, tag):
    return struct.pack(
        HEADER_FMT,
        MAGIC, version, mode, 0,
        nonce, plaintext_hash, plaintext_len, break_even, tag,
    )


def _unpack_header(data):
    if len(data) < HEADER_LEN:
        raise ValueError('HEADER_TOO_SHORT')
    parts = struct.unpack(HEADER_FMT, data[:HEADER_LEN])
    magic = parts[0]
    if magic != MAGIC:
        raise ValueError('NOT_EMULATOR_FILE')
    version = parts[1]
    if version != HEADER_VERSION:
        raise ValueError(f'UNSUPPORTED_VERSION:{version}')
    mode = parts[2]
    nonce = parts[4]
    plaintext_hash = parts[5]
    plaintext_len = parts[6]
    break_even = parts[7]
    tag = parts[8]
    return {
        'version': version,
        'mode': mode,
        'nonce': nonce,
        'plaintext_hash': plaintext_hash,
        'plaintext_len': plaintext_len,
        'break_even': break_even,
        'tag': tag,
    }


def transform_bytes(plaintext, key, *, partial_ratio=1.0):
    """Transform plaintext bytes. Returns the header + ciphertext.

    partial_ratio < 1.0 transforms only the first fraction of the file
    (MODE_PARTIAL); the rest is appended in the clear. This simulates
    partial-file behaviour seen in some real-world scenarios.
    """
    if is_transformed(plaintext):
        raise ValueError('ALREADY_TRANSFORMED')
    plaintext_hash = hashlib.sha256(plaintext).digest()
    plaintext_len = len(plaintext)

    if partial_ratio >= 1.0 or plaintext_len == 0:
        mode = MODE_FULL
        to_transform = plaintext
        leftover = b''
    else:
        mode = MODE_PARTIAL
        cut = max(1, int(plaintext_len * partial_ratio))
        to_transform = plaintext[:cut]
        leftover = plaintext[cut:]

    nonce = os.urandom(NONCE_LEN)
    aes = AESGCM(key)
    ct_with_tag = aes.encrypt(nonce, to_transform, None)
    ciphertext = ct_with_tag[:-TAG_LEN]
    tag = ct_with_tag[-TAG_LEN:]
    break_even = len(to_transform)

    header = _pack_header(HEADER_VERSION, mode, nonce, plaintext_hash,
                          plaintext_len, break_even, tag)
    return header + ciphertext + leftover


def restore_bytes(blob, key):
    """Restore a transformed blob to its original plaintext.

    Raises ValueError on integrity failure (wrong key, corruption, or
    truncation).
    """
    hdr = _unpack_header(blob)
    body = blob[HEADER_LEN:]

    aes = AESGCM(key)
    if hdr['mode'] == MODE_FULL:
        ct_with_tag = body + hdr['tag']
        plaintext = aes.decrypt(hdr['nonce'], ct_with_tag, None)
    elif hdr['mode'] == MODE_PARTIAL:
        ct_portion = body[:hdr['break_even']]
        leftover = body[hdr['break_even']:]
        ct_with_tag = ct_portion + hdr['tag']
        decrypted_portion = aes.decrypt(hdr['nonce'], ct_with_tag, None)
        plaintext = decrypted_portion + leftover
    else:
        raise ValueError(f'UNKNOWN_MODE:{hdr["mode"]}')

    if len(plaintext) != hdr['plaintext_len']:
        raise ValueError('LENGTH_MISMATCH')
    if hashlib.sha256(plaintext).digest() != hdr['plaintext_hash']:
        raise ValueError('HASH_MISMATCH')
    return plaintext


def transform_file(src, dst, key, *, partial_ratio=1.0):
    """Read *src*, transform it, write the result to *dst* (temporary file + replace)."""
    plaintext = src.read_bytes()
    write_atomic(dst, transform_bytes(plaintext, key, partial_ratio=partial_ratio))
    return len(plaintext)


def write_atomic(path, data):
    """Write a temporary file beside *path*, then replace *path* with it."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix('.tmp')
    tmp.write_bytes(data)
    tmp.replace(path)


def write_in_place(path, data):
    """Overwrite the existing file *path* through its own handle: no temporary file, no rename."""
    with path.open('r+b') as stream:
        stream.write(data)
        stream.truncate()


def write_new(path, data):
    """Create *path*, which must not exist, and write *data* to it directly."""
    with path.open('xb') as stream:
        stream.write(data)


def restore_file(src, dst, key):
    """Read a transformed file at *src*, restore it to *dst*."""
    blob = src.read_bytes()
    plaintext = restore_bytes(blob, key)
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst.with_suffix('.tmp')
    tmp.write_bytes(plaintext)
    tmp.replace(dst)
    return len(plaintext)
