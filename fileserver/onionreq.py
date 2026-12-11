"""
Pure-Python onion request decryption and XEd25519 helpers.

This replaces the prebuilt native onion request extension module (its ``junk.Parser`` and
``xed25519``) with an implementation built only on ``cryptography`` (AES-GCM) and ``PyNaCl``
(X25519, XChaCha20-Poly1305, Ed25519 group and scalar operations), so that the servers can be
installed with plain ``pip`` on any platform.  The wire formats are unchanged, so existing BChat
clients keep working.

This file is deliberately self-contained (it imports nothing from the package that contains it) and
is kept byte-for-byte identical in the social group server (``bsgs``) and the file server
(``fileserver``).

Onion request format
====================

The last hop of an onion request (a storage server) hands us the request body as:

    [N][ciphertext][json]

where N is the length of ``ciphertext`` as a 4-byte little-endian unsigned integer, and ``json`` is
a JSON object that carries (among fields meant for the last hop) our ``"ephemeral_key"`` (the
requester's X25519 public key, 64 hex characters) and, optionally, ``"enc_type"``:

``"aes-gcm"`` or ``"gcm"`` (the default when ``enc_type`` is absent)
    The AES-256 key is ``HMAC-SHA256(key=b"BELDEX", msg=X25519(server_sk, ephemeral_key))``.  The
    ciphertext is ``IV (12 bytes) || encrypted data || GCM tag (16 bytes)``.  (Oxen's Session build
    of the native module derives the key the same way, but with ``b"LOKI"`` as the HMAC key; see the
    ``gcm_salt`` argument of `Parser`.)

``"xchacha20"`` or ``"xchacha20-poly1305"``
    The key is the 32-byte BLAKE2b hash of ``X25519(server_sk, ephemeral_key) || ephemeral_key ||
    server_pk``.  The ciphertext is ``nonce (24 bytes) || encrypted data || Poly1305 tag (16
    bytes)``.

The reply is encrypted with the same key and enc_type, with a fresh random IV/nonce, and has the same
layout.

Errors
======

Every failure to parse or decrypt a request raises `OnionReqError`, which is both a `RuntimeError`
and a `ValueError`: callers that were written against the native module (which raised one or the
other depending on how the request was malformed) therefore handle every case.

Differences from the native module
==================================

- The legacy ``aes-cbc``/``cbc`` enc_types, which no BChat client uses and which are
  unauthenticated, are rejected like any other unknown enc_type.
- The JSON trailer must be strict JSON in UTF-8 (the native parser also tolerated things like a
  byte order mark or trailing NUL bytes) and at most `MAX_METADATA_SIZE` bytes; whole requests are
  limited to `MAX_REQUEST_SIZE` bytes.
- `xed25519.sign` clamps the private key like X25519 does, so a signature always verifies under the
  X25519 public key that goes with the private key.  (The native version used its argument as the
  scalar as it was, which is the same thing for keys that are already clamped.)
- `xed25519` raises `ValueError` for arguments of the wrong size, like the native module's deployed
  build.
"""

import hashlib
import hmac
import json
import os
import re
import struct
import types

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import nacl.bindings as sodium
import nacl.exceptions

__all__ = ["OnionReqError", "Parser", "Junk", "xed25519"]

# Upper limit on the size of a request that we will attempt to parse.  Requests carry at most a
# file upload (single-digit MB, plus base64 expansion for v3 requests), so this is generous while
# still bounding the work an unauthenticated request can cause.
MAX_REQUEST_SIZE = 32 * 1024 * 1024

# Upper limit on the JSON trailer; the legitimate content is a handful of short fields.
MAX_METADATA_SIZE = 64 * 1024

# HMAC key used to derive the AES-GCM key from the X25519 shared secret.
GCM_KDF_SALT = b"BELDEX"

GCM_IV_SIZE = 12
GCM_TAG_SIZE = 16
XCHACHA_NONCE_SIZE = 24
XCHACHA_TAG_SIZE = 16

_GCM_TYPES = frozenset(("aes-gcm", "gcm"))
_XCHACHA_TYPES = frozenset(("xchacha20", "xchacha20-poly1305"))

_HEX_KEY_RE = re.compile(r"[0-9a-fA-F]{64}")


class OnionReqError(RuntimeError, ValueError):
    """Raised when an onion request is malformed, or cannot be decrypted."""


def _as_bytes(value, what):
    if isinstance(value, bytes):
        return value
    if isinstance(value, (bytearray, memoryview)):
        return bytes(value)
    raise TypeError("{} must be bytes, not {}".format(what, type(value).__name__))


def _key_bytes(value, what):
    value = _as_bytes(value, what)
    if len(value) != 32:
        raise ValueError("Invalid {}: expected 32 bytes, not {}".format(what, len(value)))
    return value


class Junk:
    """
    A decrypted onion request.  `payload` contains the decrypted request data; `transformReply()`
    encrypts a reply for the requester.
    """

    __slots__ = ("payload", "_xchacha", "_key")

    def __init__(self, payload, xchacha, key):
        self.payload = payload
        self._xchacha = xchacha
        self._key = key

    def transformReply(self, reply):
        """Encrypts `reply` (bytes) so that only the sender of the request can read it."""
        reply = _as_bytes(reply, "reply")
        if self._xchacha:
            nonce = os.urandom(XCHACHA_NONCE_SIZE)
            return nonce + sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
                reply, None, nonce, self._key
            )
        iv = os.urandom(GCM_IV_SIZE)
        return iv + AESGCM(self._key).encrypt(iv, reply, None)


class Parser:
    """
    Parses and decrypts onion requests sent to the server whose X25519 keypair is given.

    `max_size` bounds the size of requests that will be accepted.  `gcm_salt` is the HMAC key that
    AES-GCM keys are derived with; it must match what the clients use (the default is right for
    BChat clients).
    """

    def __init__(self, privkey, pubkey, *, max_size=MAX_REQUEST_SIZE, gcm_salt=GCM_KDF_SALT):
        self._privkey = _key_bytes(privkey, "privkey")
        self._pubkey = _key_bytes(pubkey, "pubkey")
        self._max_size = max_size
        self._gcm_salt = _as_bytes(gcm_salt, "gcm_salt")

    def parse_junk(self, data):
        """
        Parses and decrypts the `[N][ciphertext][json]` request `data`, returning a `Junk`.
        Raises `OnionReqError` if the request is malformed or does not decrypt.
        """
        data = _as_bytes(data, "data")

        if len(data) > self._max_size:
            raise OnionReqError("onion request is too large")
        if len(data) < 4:
            raise OnionReqError("onion request is too small")

        (size,) = struct.unpack_from("<I", data)
        if size > len(data) - 4:
            raise OnionReqError("onion request ciphertext length exceeds the request size")
        ciphertext = data[4 : 4 + size]
        meta = data[4 + size :]

        ephemeral_key, xchacha = self._parse_metadata(meta)

        try:
            shared = sodium.crypto_scalarmult(self._privkey, ephemeral_key)
        except Exception:  # PyNaCl raises RuntimeError for low-order points
            raise OnionReqError("invalid ephemeral_key") from None

        if xchacha:
            if len(ciphertext) < XCHACHA_NONCE_SIZE + XCHACHA_TAG_SIZE:
                raise OnionReqError("ciphertext is too short")
            key = hashlib.blake2b(shared + ephemeral_key + self._pubkey, digest_size=32).digest()
            nonce, encrypted = ciphertext[:XCHACHA_NONCE_SIZE], ciphertext[XCHACHA_NONCE_SIZE:]
            try:
                payload = sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
                    encrypted, None, nonce, key
                )
            except nacl.exceptions.CryptoError:
                raise OnionReqError("decryption failed") from None
        else:
            if len(ciphertext) < GCM_IV_SIZE + GCM_TAG_SIZE:
                raise OnionReqError("ciphertext is too short")
            key = hmac.digest(self._gcm_salt, shared, "sha256")
            iv, encrypted = ciphertext[:GCM_IV_SIZE], ciphertext[GCM_IV_SIZE:]
            try:
                payload = AESGCM(key).decrypt(iv, encrypted, None)
            except InvalidTag:
                raise OnionReqError("decryption failed") from None

        return Junk(payload, xchacha, key)

    @staticmethod
    def _parse_metadata(meta):
        """Returns (ephemeral_key bytes, uses-xchacha20 bool) from the JSON trailer."""
        if len(meta) > MAX_METADATA_SIZE:
            raise OnionReqError("onion request metadata is too large")
        try:
            info = json.loads(meta.decode("utf-8"))
        except (ValueError, RecursionError):  # includes UnicodeDecodeError, JSONDecodeError
            raise OnionReqError("onion request metadata is not valid JSON") from None

        if not isinstance(info, dict):
            raise OnionReqError("onion request metadata is not a JSON object")

        ephemeral_key = info.get("ephemeral_key")
        if not isinstance(ephemeral_key, str) or not _HEX_KEY_RE.fullmatch(ephemeral_key):
            raise OnionReqError("onion request metadata has no valid 'ephemeral_key'")

        enc_type = info.get("enc_type", "aes-gcm")
        if not isinstance(enc_type, str) or enc_type not in _GCM_TYPES | _XCHACHA_TYPES:
            raise OnionReqError("invalid onion request 'enc_type'")
        xchacha = enc_type in _XCHACHA_TYPES

        return bytes.fromhex(ephemeral_key), xchacha


# XEd25519 ###########################################################################################
#
# Signal's XEd25519 (https://signal.org/docs/specifications/xeddsa/) lets an X25519 keypair produce
# and verify Ed25519-compatible signatures.  An X25519 public key u (Montgomery) corresponds to the
# Ed25519 public key with y = (u - 1) / (u + 1) mod p and a sign bit of 0; signing with an X25519
# private key whose Ed25519 public key would have sign bit 1 negates the private scalar so that the
# public key sign bit is 0.  Verification is then simply Ed25519 verification against that key.

_P = 2**255 - 19

# Hash domain separation prefix hash1(X) = SHA512(2^256 - 2 || X): 0xFE followed by 31 0xFF bytes.
_HASH1_PREFIX = b"\xfe" + b"\xff" * 31


def _scalar_reduce(b32_or_b64):
    return sodium.crypto_core_ed25519_scalar_reduce(b32_or_b64.ljust(64, b"\x00"))


def xed25519_pubkey(curve25519_pubkey):
    """Returns the Ed25519 public key (sign bit 0) derived from an X25519 public key."""
    u = int.from_bytes(_key_bytes(curve25519_pubkey, "curve25519_pubkey"), "little")
    # Like the native implementation, ignore the unused high bit and reduce mod p.  An input of
    # u == -1 (for which the point is not defined) maps to y = 0, as it does there.
    u &= (1 << 255) - 1
    denom = (u + 1) % _P
    y = (u - 1) * (pow(denom, -1, _P) if denom else 0) % _P
    return y.to_bytes(32, "little")


def xed25519_sign(curve25519_privkey, msg):
    """
    Creates a 64-byte XEd25519 signature of `msg` using an X25519 private key.  The signature is
    randomized (every call returns a different, valid signature); it verifies under the public key
    `xed25519_pubkey(X25519 public key)` as an ordinary Ed25519 signature.
    """
    k = bytearray(_key_bytes(curve25519_privkey, "curve25519_privkey"))
    msg = _as_bytes(msg, "msg")

    # X25519 clamping gives us the scalar k such that the public key is k*B:
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    k = _scalar_reduce(bytes(k))

    E = sodium.crypto_scalarmult_ed25519_base_noclamp(k)
    if E[31] & 0x80:
        a = sodium.crypto_core_ed25519_scalar_negate(k)
        A = E[:31] + bytes((E[31] & 0x7F,))
    else:
        a = k
        A = E

    r = _scalar_reduce(hashlib.sha512(_HASH1_PREFIX + a + msg + os.urandom(64)).digest())
    R = sodium.crypto_scalarmult_ed25519_base_noclamp(r)
    h = _scalar_reduce(hashlib.sha512(R + A + msg).digest())
    s = sodium.crypto_core_ed25519_scalar_add(r, sodium.crypto_core_ed25519_scalar_mul(h, a))
    return R + s


def xed25519_verify(signature, curve25519_pubkey, msg):
    """
    Verifies an XEd25519 signature of `msg` by the holder of the X25519 private key corresponding to
    `curve25519_pubkey`.  Returns True if valid, False if not.
    """
    signature = _as_bytes(signature, "signature")
    if len(signature) != 64:
        raise ValueError("Invalid signature: expected 64 bytes, not {}".format(len(signature)))
    msg = _as_bytes(msg, "msg")
    ed_pubkey = xed25519_pubkey(curve25519_pubkey)
    try:
        sodium.crypto_sign_open(signature + msg, ed_pubkey)
    except nacl.exceptions.BadSignatureError:
        return False
    return True


# The same names as the native module's `xed25519` submodule had:
xed25519 = types.SimpleNamespace(pubkey=xed25519_pubkey, sign=xed25519_sign, verify=xed25519_verify)
