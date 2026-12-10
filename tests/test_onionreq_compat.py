"""
Tests for the pure Python onion request / XEd25519 implementation (fileserver/onionreq.py), which replaces
the native C++ extension module that provided it.

* The known-answer tests always run.  Their vectors were captured from the native module's CPython
  3.8 build that used to be shipped in contrib/ (md5 ea6bdd874679b45d8702dd7ed12ddfd7) with fixed
  keys and IVs, so they keep checking compatibility with the deployed implementation now that the
  native module is gone.
* The differential tests compare the implementation against the native module, if it is importable
  on random inputs, and are skipped when there is none.  They accommodate quirks of the
  stock Oxen build of the module (it derives AES-GCM keys with the HMAC key "LOKI" rather than
  "BELDEX", rejects non-canonical X25519 keys, and cannot verify messages over 256 bytes).
"""

import hashlib
import hmac
import json
import os
import random
import struct
import types

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import nacl.bindings as sodium
import pytest

from fileserver import crypto, onionreq

try:
    import pyonionreq.junk as native_junk
    import pyonionreq.xed25519 as native_xed25519
except ImportError:
    native_junk = native_xed25519 = None

needs_native = pytest.mark.skipif(
    native_junk is None, reason="native onion request module is not installed"
)

ENC_TYPES = [None, "aes-gcm", "gcm", "xchacha20", "xchacha20-poly1305"]
P = 2**255 - 19
SERVER_PUBKEY = crypto.privkey.public_key.encode()


@pytest.fixture(autouse=True)
def db():
    """
    These tests never touch the database, so replace the conftest.py fixture of the same name that
    would insist on a PostgreSQL server for every test.
    """


def clamp(k):
    k = bytearray(k)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    return bytes(k)


def keypair():
    sk = os.urandom(32)
    return sk, sodium.crypto_scalarmult_base(sk)


class Client:
    """
    The requester side of the protocol, implemented independently of the module under test: this is
    what BChat clients do to build a request for a server with public key `server_pk`, and to read
    its reply.  `enc_type` None omits the field from the request (which means AES-GCM).
    """

    def __init__(self, server_pk, sk=None, gcm_salt=b"BELDEX"):
        self.sk = os.urandom(32) if sk is None else sk
        self.pk = sodium.crypto_scalarmult_base(self.sk)
        self.server_pk = server_pk
        shared = sodium.crypto_scalarmult(self.sk, server_pk)
        self.gcm_key = hmac.digest(gcm_salt, shared, "sha256")
        self.xchacha_key = hashlib.blake2b(shared + self.pk + server_pk, digest_size=32).digest()

    def encrypt(self, enc_type, payload, nonce=None):
        if enc_type in ("xchacha20", "xchacha20-poly1305"):
            nonce = os.urandom(24) if nonce is None else nonce
            return nonce + sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
                payload, None, nonce, self.xchacha_key
            )
        nonce = os.urandom(12) if nonce is None else nonce
        return nonce + AESGCM(self.gcm_key).encrypt(nonce, payload, None)

    def request(self, enc_type, payload, *, nonce=None, extra=None):
        """Builds the `[N][ciphertext][json]` request body"""
        ciphertext = self.encrypt(enc_type, payload, nonce)
        meta = {"ephemeral_key": self.pk.hex(), **(extra or {})}
        if enc_type is not None:
            meta["enc_type"] = enc_type
        return struct.pack("<I", len(ciphertext)) + ciphertext + json.dumps(meta).encode()

    def decrypt_reply(self, enc_type, reply):
        if enc_type in ("xchacha20", "xchacha20-poly1305"):
            return sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
                reply[24:], None, reply[:24], self.xchacha_key
            )
        return AESGCM(self.gcm_key).decrypt(reply[:12], reply[12:], None)


def malformed_requests(client):
    """
    Requests that are malformed in one way or another: every one of these must be rejected by the
    native module and by ours, with an exception that the HTTP handlers turn into a 400.
    """

    def frame(ciphertext, meta, size=None):
        size = len(ciphertext) if size is None else size
        return struct.pack("<I", size) + ciphertext + meta

    def meta(**kw):
        return json.dumps(kw).encode()

    gcm_ct = client.encrypt(None, b"hello")
    xc_ct = client.encrypt("xchacha20", b"hello")
    ek = client.pk.hex()
    ok_meta = meta(ephemeral_key=ek)
    xc_meta = meta(ephemeral_key=ek, enc_type="xchacha20")

    def flipped(ciphertext, pos):
        return ciphertext[:pos] + bytes((ciphertext[pos] ^ 1,)) + ciphertext[pos + 1 :]

    bad = {
        "empty": b"",
        "too short for a length": b"abc",
        "length only": struct.pack("<I", 0),
        "length only, empty object": struct.pack("<I", 0) + b"{}",
        "length beyond the data": struct.pack("<I", 100) + b"x" * 10,
        "length 0xffffffff": frame(gcm_ct, ok_meta, 0xFFFFFFFF),
        "length one short": frame(gcm_ct, ok_meta, len(gcm_ct) - 1),
        "length one long": frame(gcm_ct, ok_meta, len(gcm_ct) + 1),
        "no json": frame(gcm_ct, b""),
        "json garbage": frame(gcm_ct, b"notjson"),
        "json array": frame(gcm_ct, b"[]"),
        "json string": frame(gcm_ct, b'"x"'),
        "json null": frame(gcm_ct, b"null"),
        "json empty object": frame(gcm_ct, b"{}"),
        "json trailing garbage": frame(gcm_ct, ok_meta + b" trailing"),
        "json truncated": frame(gcm_ct, ok_meta[:-2]),
        "json invalid utf8": frame(gcm_ct, ok_meta[:-1] + b"\xff}"),
        "json deeply nested": frame(gcm_ct, b"[" * 100000),
        "ephemeral_key missing": frame(gcm_ct, meta(other=ek)),
        "ephemeral_key int": frame(gcm_ct, meta(ephemeral_key=5)),
        "ephemeral_key null": frame(gcm_ct, meta(ephemeral_key=None)),
        "ephemeral_key short": frame(gcm_ct, meta(ephemeral_key="abcd")),
        "ephemeral_key not hex": frame(gcm_ct, meta(ephemeral_key="zz" * 32)),
        "ephemeral_key too long": frame(gcm_ct, meta(ephemeral_key=ek + "ab")),
        "ephemeral_key 63 chars": frame(gcm_ct, meta(ephemeral_key=ek[:-1])),
        "ephemeral_key padded": frame(gcm_ct, meta(ephemeral_key=" " + ek[:-1])),
        "ephemeral_key 0x": frame(gcm_ct, meta(ephemeral_key="0x" + ek[:-2])),
        "ephemeral_key all zero": frame(gcm_ct, meta(ephemeral_key="00" * 32)),
        "ephemeral_key one": frame(gcm_ct, meta(ephemeral_key="01" + "00" * 31)),
        "ephemeral_key p": frame(gcm_ct, meta(ephemeral_key=(P).to_bytes(32, "little").hex())),
        "enc_type unknown": frame(gcm_ct, meta(ephemeral_key=ek, enc_type="foo")),
        "enc_type int": frame(gcm_ct, meta(ephemeral_key=ek, enc_type=5)),
        "enc_type null": frame(gcm_ct, meta(ephemeral_key=ek, enc_type=None)),
        "enc_type uppercase": frame(gcm_ct, meta(ephemeral_key=ek, enc_type="AES-GCM")),
        "enc_type empty": frame(gcm_ct, meta(ephemeral_key=ek, enc_type="")),
        "enc_type chacha20": frame(xc_ct, meta(ephemeral_key=ek, enc_type="chacha20-poly1305")),
        "gcm ciphertext empty": frame(b"", ok_meta),
        "gcm ciphertext 27 bytes": frame(gcm_ct[:27], ok_meta),
        "gcm ciphertext truncated": frame(gcm_ct[:-1], ok_meta),
        "gcm iv flipped": frame(flipped(gcm_ct, 0), ok_meta),
        "gcm body flipped": frame(flipped(gcm_ct, 12), ok_meta),
        "gcm tag flipped": frame(flipped(gcm_ct, len(gcm_ct) - 1), ok_meta),
        "gcm ciphertext sent as xchacha": frame(gcm_ct, xc_meta),
        "xchacha ciphertext sent as gcm": frame(xc_ct, ok_meta),
        "xchacha ciphertext empty": frame(b"", xc_meta),
        "xchacha ciphertext 39 bytes": frame(xc_ct[:39], xc_meta),
        "xchacha ciphertext truncated": frame(xc_ct[:-1], xc_meta),
        "xchacha nonce flipped": frame(flipped(xc_ct, 0), xc_meta),
        "xchacha body flipped": frame(flipped(xc_ct, 24), xc_meta),
        "xchacha tag flipped": frame(flipped(xc_ct, len(xc_ct) - 1), xc_meta),
    }
    # An otherwise fine request that was meant for a different server:
    other_sk, other_pk = keypair()
    bad["encrypted for another server"] = Client(other_pk, client.sk).request(None, b"hello")
    return bad


# Known-answer tests ##################################################################################

KAT_SERVER_SK = bytes.fromhex("b0" * 16 + "0b" * 16)
KAT_SERVER_PK = sodium.crypto_scalarmult_base(KAT_SERVER_SK)
KAT_CLIENT_SK = bytes.fromhex("0a" * 8 + "5c" * 16 + "a0" * 8)

# (enc_type, request, expected payload, reply, the native module's encryption of reply)
KAT_REQUESTS = [
    (
        None,
        (
            "1c000000000102030405060708090a0b5c202b9dbc2fad544e920ef04900b9be7b2265706865"
            "6d6572616c5f6b6579223a226439333434323435366538343332366365313433653162383737"
            "3362356662626530353262643733623364343065643236323763353464383635313864633263"
            "227d"
        ),
        "",
        "",
        "cbd76ab1d4bb59304cc051b9ac36801312e9469805c204ff360ca4c4",
    ),
    (
        None,
        (
            "55000000000102030405060708090a0b56e368d74cd93946cee18a488a4c194c9443d4634792"
            "5f237cc4272248b2d8fc8aca389739bcd303b6cf8f8ff4d81e422e7ed4fb4196f334b68f852a"
            "846de5604240f001f7b853d78a7b22657068656d6572616c5f6b6579223a2264393334343234"
            "3536653834333236636531343365316238373733623566626265303532626437336233643430"
            "65643236323763353464383635313864633263227d"
        ),
        (
            "6c34393a7b226d6574686f64223a22474554222c22656e64706f696e74223a222f726f6f6d2f"
            "6b6174222c2268656164657273223a7b7d7d65"
        ),
        "7b227374617475735f636f6465223a3230307d",
        (
            "492fc1490fb8eb35c2ece3c485fae1b2c978efa9b9c0dde7352c3fadf34a14fef7e123f4b4af"
            "af530c7eb7b2dc48b4"
        ),
    ),
    (
        'aes-gcm',
        (
            "550000000102030405060708090a0b0cf09fb9be905460ac5ae6bcd76bf9a10045310e30ba53"
            "35fb28df29ae6188e0a40a998b8eb2323ac7e1c84edc909aaf8c53ffd3461b004e25a6aed0f4"
            "2bfd6f13ed2180d4d7b0f22f427b22657068656d6572616c5f6b6579223a2264393334343234"
            "3536653834333236636531343365316238373733623566626265303532626437336233643430"
            "65643236323763353464383635313864633263222c22656e635f74797065223a226165732d67"
            "636d227d"
        ),
        (
            "6c34393a7b226d6574686f64223a22474554222c22656e64706f696e74223a222f726f6f6d2f"
            "6b6174222c2268656164657273223a7b7d7d65"
        ),
        (
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425"
            "262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b"
            "4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f7071"
            "72737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f9091929394959697"
            "98999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbd"
            "bebfc0c1c2c3c4c5c6c7"
        ),
        (
            "10ba53d6c68fccc41833ce2138d28ed45055639611f5a0d0220144b53c188852505106d303c3"
            "12f97130334cbc7e0ee9c0c2b2920750efa8272dbc9da70f1e943afabc1be79a2bb3fe80dee2"
            "5023172d1b1f892b46cd50707d9d3e7dfd976ad402db0f303bd76ca2485d4e2543a627a7e030"
            "621aa4e48d9233983871f2231af6c6850116cc4c3978f8a63fb64d317edf3e9150ba525daf58"
            "b5051bbf60248d44de41741a918887f7a9ebc74fa4f35cf74b90f7998690c4197e9e3a29d519"
            "0f7826aff145a78d41f7e1c3525439431c659aa93346272459d076c7f34073100069fa703a65"
        ),
    ),
    (
        'gcm',
        (
            "4000000002030405060708090a0b0c0d18e179a839d4cf0bc4fe902b643beb062b0427563cd8"
            "40579b928d1c33350e537d063511a90aee7630091740e19598d05e5339307b22657068656d65"
            "72616c5f6b6579223a2264393334343234353665383433323663653134336531623837373362"
            "356662626530353262643733623364343065643236323763353464383635313864633263222c"
            "22656e635f74797065223a2267636d227d"
        ),
        "7b226d6574686f64223a22474554222c22656e64706f696e74223a222f726f6f6d73227d",
        "78",
        "e4a635ad24090a9ea13617662fa369708f6045c977fd31af280bc696d7",
    ),
    (
        'xchacha20',
        (
            "61000000000102030405060708090a0b0c0d0e0f10111213141516179e4610c646cd6eb6cfbc"
            "72bac40aed3d880f7b13317b9b2b4f158d8647671043e5c7962e46d8376a348870d3374fa898"
            "674d3a18d311181ee05b4e2fd06f2dcc8d449a2b04904532b17b22657068656d6572616c5f6b"
            "6579223a22643933343432343536653834333236636531343365316238373733623566626265"
            "30353262643733623364343065643236323763353464383635313864633263222c22656e635f"
            "74797065223a22786368616368613230227d"
        ),
        (
            "6c34393a7b226d6574686f64223a22474554222c22656e64706f696e74223a222f726f6f6d2f"
            "6b6174222c2268656164657273223a7b7d7d65"
        ),
        "7b227374617475735f636f6465223a3230307d",
        (
            "c26911bf72bec18b5b32dbb7818b77217251475ebfb3e01a924927d226f1bd48ae6d1c22709c"
            "620b66a6a31ac50262395328503259cd2aff2c3b4f"
        ),
    ),
    (
        'xchacha20-poly1305',
        (
            "28000000030405060708090a0b0c0d0e0f101112131415161718191a3af5f40b61da06fa7acd"
            "b4851f4504aa7b22657068656d6572616c5f6b6579223a226439333434323435366538343332"
            "3663653134336531623837373362356662626530353262643733623364343065643236323763"
            "353464383635313864633263222c22656e635f74797065223a227863686163686132302d706f"
            "6c7931333035227d"
        ),
        "",
        (
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425"
            "262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b"
            "4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f7071"
            "72737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f9091929394959697"
            "98999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbd"
            "bebfc0c1c2c3c4c5c6c7"
        ),
        (
            "dbf0ed81ab9311c7d832f88ed2d9e25346534f6cdc74074c3bdf3de77185a2ce908c4c2dae31"
            "45117c29f0bdad75990d16ef8be96e549d271ac5d29445e33c16d6b8e63702b4417df399d564"
            "15a1d7cf0383efa980ad0aecdfc4d6cc4ed78f8be844f5424da15ab7176947e3be49e0ea8ef8"
            "dfa01d5c52058f49f5b320da657c1a4b542af4dc08001b94e95a45eedbadf4ac4edfa3a2f4b9"
            "bcdaf4abfd9723bea0e07d2921a221fe08470a984e4ca790757f09f76ab792512dbe8b570665"
            "444e4026b00f539fdc59000b64c456bc50984c5083340aab4655265d55afaffbebc9a007ef7b"
            "7bd58b6946fc3f9b95ed7771"
        ),
    ),
    (
        'xchacha20',
        (
            "2801000005060708090a0b0c0d0e0f101112131415161718191a1b1c42efbe348806b8e418e9"
            "f4c4c0b42b937e753472f8d147638e58d3b79ccaa7da5325cec1aee21d1f9dc9045c4f772e44"
            "77c6f393a9f93b5c2b6058fe8f29927704cde83cd0b1d145abdc7177afd0f8a4e886b29ec9d0"
            "d951f8333fc70a807cada78e439002e44ab575b3b9ba22eb67a70fda653fec7f0398ddcd1d94"
            "463cc1e705078cc38b85e630d0d82561e63807fc791c72008734393e70e057db4a1b2c016b26"
            "5781257d54cb43fbd8712d4601bd6963946cedfe5da766109ca4bf9f3595cd483a9dbfa0290b"
            "8a0d19f2298d385b90c821321de0c8d01fe5034afb879ab82d38017210ed225cd99116895264"
            "a5fb39e3aa6f48e402c02f4a66265d0fadd086499cb607a2e7f1bb7f735d031b9d647b226570"
            "68656d6572616c5f6b6579223a22643933343432343536653834333236636531343365316238"
            "3737336235666262653035326264373362336434306564323632376335346438363531386463"
            "3263222c22656e635f74797065223a22786368616368613230227d"
        ),
        (
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425"
            "262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b"
            "4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f7071"
            "72737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f9091929394959697"
            "98999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbd"
            "bebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3"
            "e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"
        ),
        "",
        ("227a7a0500341027e15e6e6af06023408424c45dbc91ab5e1906ff4b60b17446c0233a07d334" "7530"),
    ),
]

KAT_XED_PUBKEYS = [
    (
        "0000000000000000000000000000000000000000000000000000000000000000",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ),
    (
        "0100000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000000",
    ),
    (
        "0900000000000000000000000000000000000000000000000000000000000000",
        "5866666666666666666666666666666666666666666666666666666666666666",
    ),
    (
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "0000000000000000000000000000000000000000000000000000000000000000",
    ),
    (
        "ebffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "0300000000000000000000000000000000000000000000000000000000000000",
    ),
    (
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "c66b28afa1bc86f21aca6b28afa1bc86f21aca6b28afa1bc86f21aca6b28af21",
    ),
    (
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "c66b28afa1bc86f21aca6b28afa1bc86f21aca6b28afa1bc86f21aca6b28af21",
    ),
    (
        "a27f0b0df576f590ec79b163ff698844f3fc1ae00008c77e7a8508b7fae10222",
        "7d582f236ee2675c8336e8fcf673e1ea90395c0f02694ec32be49ad524dc2968",
    ),
    (
        "950806bfb510750fad3801e8a1a714b6d760a946434e72a397c6337e591bfb46",
        "fd45b3815e217c4bc93f9ce735a84cd16cbf18c6c2bf8121707c45600b36513b",
    ),
    (
        "978864a5539c4b3019f9c48c7cde9308af8d650a572562964a7325056a35cf45",
        "d2b6d0cfafd5301b0e5fc08a0d84bf171c1b25034b9122e481c122f397626517",
    ),
    (
        "34b7ef1f7505713e0d0820a7a98591929a7654102fb99c240a7b00101246e124",
        "68da5d6c1566bd0352f4f92f8a5879d0df8d0999bf091994f5a7aae6cff0b711",
    ),
    (
        "8324b9590711354951eaa77a0b12bf5d1a0b71065e8a41af114360f3b613587f",
        "980b212fbc68780ffc18ae17d4829fed8b606d36e4ea512f2b3b86f1d171fe74",
    ),
    (
        "b9a5ba2645ecfb3554e1c89a86305301f8da394151e0fc81636918d8738ba228",
        "2d2a835533a5b7b37905cbdb40c49151e3726ada20b105e0e0e81c9e5010c267",
    ),
]

KAT_XED_SIGNATURES = [
    (
        "e009ec5fb8db66c5713a4fdaa739a7b84f1bdfb0b85037c3cfb6acb63f624b70",
        "",
        (
            "f7f9268386239fefdfc11eddd01a5e5ed7023b538d8a623ce09ae0f9f6702a9ca89b755bcd94"
            "4fc367773420447826e191bef2281a198d991cccbea7ba836006"
        ),
    ),
    (
        "c0f514e1706bf6e84111804be8afdf52c97a8820eee5416ee14a68f7a8d39c68",
        "48",
        (
            "4fcd6adb0ba231a583cb8cbc102028fafd791d128e4cb7957cd05b132ffcefc17e54841ad122"
            "fe3a94e9a8bb107c1e13a0f095a454ba76a7248f4f2542f1c601"
        ),
    ),
    (
        "60adad9adcfc9eaab670316156e3325801aa5ab14bf6d931e4aaaa2bcaa34268",
        "6abec0ddb4",
        (
            "f68edeb1b47e5db37592f0dad577fcc0c7469640b093738dfa2445cb6efc90eeb4db34343da6"
            "b047406f5ef34ba5a404f4861cddcaf4634adf28481010a4df0b"
        ),
    ),
    (
        "3868dcdc58a866001c80883300854ff3acfabffd2a82c8ce71ee3443bfd9bd6a",
        (
            "778f87a09ec4a1d4c39bc44933bd05ff1ace4e139408f60e6a4c5ef88ea0f2b596934b31c119"
            "fdddcb6566ca2c43755420e021e672ded9b1b3636b8ff4b72d5c"
        ),
        (
            "a33a87e0968cc2b3904a7fc010c5be9f128e4737f49d1c8d6fc561d64b53675f39a295d89fe6"
            "cf39abd841a14228866c2a9fb9cdb82a6b2c99106622155a7d04"
        ),
    ),
    (
        "4035467692d8e3b3612fd3e9efff7a92e4a0e3ea79aa2bfa13883dff7585035d",
        (
            "54cb7e1255a7bb0191ae8846a203955169422a2296eb0c65090c57823a8ec14a28d6700eb2c6"
            "6a3ace301d7c2b4546a85d128feb32c68f2cb35aa7f5d08814bead1db920d323268b1608c283"
            "a5612a5adec8b73b9d9bc2f79c2957c50de457cfa06f304e2dbd1c257fa4f785bbee033b60ea"
            "aecb18c8cbfd3c9171bbca9adfe314e0d129e0e3d62ac6715f4050960b9565054cf22821f102"
            "e149cf8e4b4a1f7e6dcd120a5a299bae51d855a953ced4f70860d0459c3a8c26b1ac04c3dcf0"
            "49bd666b83b7e6c63a2c8668fd0d363da54229d791186f0190f107d63321e6f42ea14c0ffde1"
            "412e94c36e2600eea4098065effdfa72122a963b576f217aea9c17"
        ),
        (
            "e29fdedbd9ed06e7a238dc4494b7e0e62b527dfb5a15693290964786871328015057a85007ae"
            "a5fd611a4899655486d9ce52b53a97c2099be0c5b05950872306"
        ),
    ),
    (
        "5880283bbb927c35b7da196f9c33e7cc2c2279bce53f2cd7af412aa684accc41",
        (
            "eaded98b133c3d863aafb46b65868f123d4052c490557e3018cba007f1096f0f5030ec0ca94a"
            "2f44e6ecab410293874b32b95d1d28586324b24e874232730ef1f5065a3b249b14d5dc61045b"
            "f051e3603e8927c71205072d3638579e41c2f112a5006f1da86f14b1d8f9ba5e7f6c8ee060c4"
            "8fe7a54353b658ce1d45873e10ee083844539e1a45e04e9f9f3e3671aa7185049abe4313c662"
            "1fbc04487ec3f1e6ceb4716dcbedc15282ff3c9ab188ecdfdd1bea4965c6351197ec4774be7d"
            "56ff9815b2050c9015a221dc68316ce2a9a8969404051fcc523734aaa3fe1b03ff6ed4f0e049"
            "2ed622d1c6b049ff2db46a1a4fd72fc06b62a1181344f2864d40d9fc"
        ),
        (
            "7b31efe7fd0ea91adbf90b1c472119bfd6eec2eff072f2e85304acb63235f2950bcca2dc1787"
            "1c3a2d657ea43b9898e8168b0d07635d3bdf3fb75e86ab849a08"
        ),
    ),
    (
        "b828c046ba1f08bf9ad41140796420e34a997b37d8ffdcc5804ed47240804062",
        (
            "2f75482630548220cd803a9d5a9a84123a8e6fc825920056b9c9bb6694cb15026c166c751b15"
            "0131deee16c63d4c311d25bb42b54f2cd38eada430169d1c5206f7d6374c6755810a71a6f740"
            "7a8a9d593759210bb353b2e98df1ace93bd935cfcca0859a6cb779f5299a588e2dba84d8cc88"
            "4e05049b975827206f0b118851f4ac8e4ad55c2c8d54b1f4c5b019ba8c4b08aae8576c32a228"
            "0a2ca01779646dde8b8b615f97a4d5ec60421aeb34fbc75a221043ae19eb015e6350973c971f"
            "9aaafa4afeee4668e52122aae3fbd72149f8b3a9c8c4dbf2068c828843243f69868d20434d6f"
            "be6217d6f65807e57d3a7aa6107fe14d3dc781fd092074cfca11ec5a8ff421f7a4edfd5ac6bd"
            "89fa0a1003d437b9bcee037333a486c3757fa2b70037ba0b9b3827fca36e2fe320f8"
        ),
        (
            "7e09137703b8470b9102f17351445fc5b55144878c1aeaab593eb6cbb4278217b51b3ef12478"
            "64dbd160ed05dfe686ea46f7e8255edaf5107b366da8e3fc210d"
        ),
    ),
    (
        "d8eace8c7549d59b05c5d4b8d0084d0ea008af3f9164d95ff0c27fc322489259",
        (
            "b2e426b0eb08c95493d25f89d733aa6af4ad432d83417ad71463b569b8fd42f59b4d7a008e2c"
            "c5f907b3403b2ce7ace0f4b6d7042887dc384c4152645b6629e2435fc82a01278c767647bcd6"
            "7ba151bba12d539124b09d0c80668eab9627cbf57736801ecbb065fc54c56c885054fa37b410"
            "1639f9a0c23fcbfd6228f83eb668f5f43a57142f0fb90e16a1786137baf94370568101f42ea7"
            "8efea36d98dfa46f5146bcf52b9fec247b915fb0d722f47bfd71762e74af847c98984c89729d"
            "76c7197b08f7ebe6ac74311f587d02616fe3f250d40fba3220e0c81feee88c6df38aeec1fdde"
            "001c2096be3022f438c5c4400558b4f90ff50bc433093138f09afe343684c0012f7643795ad4"
            "5d58eae6563e4a04a5731a2a94f40ad2dfefe136ccdf66eacc48c5d0d65e572fb5ad7855a74d"
            "c9a57aa57e03780741899a17541bfbef07f36cb6edec5fb0e9edb4002c5f5b5d9656ac45f551"
            "eabee4f3efec43632a9ad33baa4fd5e9f6891416ab7b12c914ae331c5863dc52fa38db3e0dd6"
            "218d40cd8f652ad7a601de57503060447fbccb2d2be0b594c8e0ab05a80f27084efc5a78250f"
            "2349a65a94423f50ed3d0f3f406eee1cd39915ce8f2d00a397af31517d625c23ff9dd6fadfc6"
            "3b36ee6dd08274476af6dde03272f13ae3c0488409b737df57f877c8bc34198db4b7092c08fd"
            "3245dcd96f0312162b043f161f13111404b9dceb44ccdfd15fc75f2c7162990c6d2e78328376"
            "52ec135a2cb04fa8d24e990aa337ab330b838d50bfa63c9c771c45dc8d6abe361f08297bcd1e"
            "cac02e33212ba06dd71396e8f3db4314c83d35d584c4ed8904ad9d70ad9b749e45be93f84084"
            "70218fc5bff9768958effac07ac03eca839bde1be02211dee7a4112b9a3ce2df872086956bc2"
            "a84acc0448622fab5ce0e7990d129932c082bf405c21f327a1c77b5991da76f42b575fac3e35"
            "ab4747389c81971abbce7bb292207947a54175f1dde62c37ec9f4dc00785754704d95d03c5ef"
            "60c0209f89458f172363c283d8929b2e895f3127d306cb831a7b1a9be16f4eaa81f1eb66c695"
            "e085bd7cfe009c157494dc96985e3e58521ab0ad06a4f31eca29bf3eb448e59035cc3a907aca"
            "0b4f3761d1ab76d641eadab80e2d34961615612f886fb09f2535916de44ccf1b15e311d454c8"
            "7c243bd381ed1311663f834a7932dd8fcbbb54966ee5969a53bb2b7222be3b2468767b40e15f"
            "b16159139e830b367d85ad880571ade06d880eac37ef177197dda0697a043039133f88a5632b"
            "23a6395062a6d6e8bfa85bb21095c492a27a08c132698e67e7cee0bf2202e550895231455d1f"
            "3f784b755e9fc964ecc9adbd28eeff0712d2fdf795830b85e8e8be5180d14a7609dacebc0b78"
            "2f28dc49eba260540931ab44"
        ),
        (
            "5243fcb165d3a97ae6568881ea45c2d9328e45e0d5ff154fd496307b297dbe3b16ca1e5f8804"
            "4ae0ac7ce745a913054dc71139ade8ebaf028e4e0556a730c309"
        ),
    ),
]


@pytest.mark.parametrize("vector", range(len(KAT_REQUESTS)))
def test_known_answer_requests(vector, monkeypatch):
    enc_type, *hexes = KAT_REQUESTS[vector]
    request, payload, reply, native_reply = map(bytes.fromhex, hexes)
    client = Client(KAT_SERVER_PK, KAT_CLIENT_SK)

    junk = onionreq.Parser(privkey=KAT_SERVER_SK, pubkey=KAT_SERVER_PK).parse_junk(request)
    assert junk.payload == payload

    # What the native module produced is something a client can read...
    assert client.decrypt_reply(enc_type, native_reply) == reply

    # ... and, given the same IV/nonce, we produce exactly the same bytes:
    iv_size = 24 if enc_type and enc_type.startswith("xchacha20") else 12
    monkeypatch.setattr(
        onionreq, "os", types.SimpleNamespace(urandom=lambda n: native_reply[:iv_size])
    )
    assert junk.transformReply(reply) == native_reply


@pytest.mark.parametrize("vector", range(len(KAT_XED_PUBKEYS)))
def test_known_answer_xed25519_pubkey(vector):
    x_pk, ed_pk = (bytes.fromhex(v) for v in KAT_XED_PUBKEYS[vector])
    assert onionreq.xed25519.pubkey(x_pk) == ed_pk


@pytest.mark.parametrize("vector", range(len(KAT_XED_SIGNATURES)))
def test_known_answer_xed25519_signature(vector):
    priv, msg, sig = (bytes.fromhex(v) for v in KAT_XED_SIGNATURES[vector])
    x_pk = sodium.crypto_scalarmult_base(priv)

    assert onionreq.xed25519.verify(sig, x_pk, msg)
    assert not onionreq.xed25519.verify(sig, x_pk, msg + b"\0")
    assert not onionreq.xed25519.verify(sig, sodium.crypto_scalarmult_base(os.urandom(32)), msg)
    for pos in (0, 31, 32, 63):
        assert not onionreq.xed25519.verify(
            sig[:pos] + bytes((sig[pos] ^ 0x10,)) + sig[pos + 1 :], x_pk, msg
        )

    # It is also an ordinary Ed25519 signature for the derived key:
    ed_pk = onionreq.xed25519.pubkey(x_pk)
    assert ed_pk[31] & 0x80 == 0
    assert sodium.crypto_sign_open(sig + msg, ed_pk) == msg


# Unit tests ##########################################################################################


@pytest.mark.parametrize("enc_type", ENC_TYPES)
def test_roundtrip(enc_type):
    sk, pk = keypair()
    parser = onionreq.Parser(privkey=sk, pubkey=pk)
    client = Client(pk)
    for size in (0, 1, 15, 16, 17, 1000, 100_000):
        payload = os.urandom(size)
        junk = parser.parse_junk(client.request(enc_type, payload, extra={"host": "x", "port": 1}))
        assert junk.payload == payload and isinstance(junk.payload, bytes)

        reply = os.urandom(size)
        encrypted = junk.transformReply(reply)
        assert client.decrypt_reply(enc_type, encrypted) == reply
        # A fresh IV/nonce each time:
        assert junk.transformReply(reply) != encrypted


def test_default_enc_type_is_aes_gcm():
    sk, pk = keypair()
    client = Client(pk)
    request = client.request(None, b"payload")
    # Explicitly asking for it must be the same thing:
    explicit = request[:-1] + b', "enc_type": "aes-gcm"}'
    parser = onionreq.Parser(sk, pk)
    assert parser.parse_junk(request).payload == parser.parse_junk(explicit).payload == b"payload"


def test_parser_accepts_bytes_like():
    sk, pk = keypair()
    request = Client(pk).request("xchacha20", b"payload")
    parser = onionreq.Parser(sk, pk)
    assert parser.parse_junk(bytearray(request)).payload == b"payload"
    assert parser.parse_junk(memoryview(request)).payload == b"payload"
    with pytest.raises(TypeError):
        parser.parse_junk(request.decode("latin1"))


def test_wrong_gcm_salt_does_not_decrypt():
    sk, pk = keypair()
    request = Client(pk, gcm_salt=b"LOKI").request(None, b"payload")
    with pytest.raises(onionreq.OnionReqError):
        onionreq.Parser(sk, pk).parse_junk(request)
    assert onionreq.Parser(sk, pk, gcm_salt=b"LOKI").parse_junk(request).payload == b"payload"


def test_malformed_requests_raise_onionreqerror():
    sk, pk = keypair()
    parser = onionreq.Parser(sk, pk)
    # The HTTP handlers catch RuntimeError (v4) or Exception (v3), and the native module raised
    # either that or ValueError, so we are both:
    for name, data in malformed_requests(Client(pk)).items():
        with pytest.raises(onionreq.OnionReqError) as exc:
            parser.parse_junk(data)
        assert isinstance(exc.value, RuntimeError), name
        assert isinstance(exc.value, ValueError), name


def test_stricter_than_native():
    """Things the native module let through, but which no client sends and we refuse"""
    sk, pk = keypair()
    parser = onionreq.Parser(sk, pk)
    client = Client(pk)
    ciphertext = client.encrypt(None, b"payload")
    meta = json.dumps({"ephemeral_key": client.pk.hex()}).encode()

    def parse(meta):
        return parser.parse_junk(struct.pack("<I", len(ciphertext)) + ciphertext + meta)

    assert parse(meta).payload == b"payload"
    assert parse(b"  " + meta + b"\n").payload == b"payload"
    for bad in (
        meta + b"\0",  # trailing NUL
        b"\xef\xbb\xbf" + meta,  # byte order mark
        meta + b" " * 70_000,  # huge json trailer
    ):
        with pytest.raises(onionreq.OnionReqError):
            parse(bad)


def test_ephemeral_key_hex_case_and_high_bit():
    sk, pk = keypair()
    client = Client(pk)
    ciphertext = client.encrypt(None, b"payload")
    parser = onionreq.Parser(sk, pk)

    def parse(ephemeral_key):
        meta = json.dumps({"ephemeral_key": ephemeral_key}).encode()
        return parser.parse_junk(struct.pack("<I", len(ciphertext)) + ciphertext + meta).payload

    assert parse(client.pk.hex()) == b"payload"
    assert parse(client.pk.hex().upper()) == b"payload"
    # X25519 ignores the top bit of the key, so the (otherwise ignored) bit may be set:
    assert parse((client.pk[:31] + bytes((client.pk[31] | 0x80,))).hex()) == b"payload"


def test_size_limits():
    sk, pk = keypair()
    client = Client(pk)
    request = client.request(None, os.urandom(1000))
    assert onionreq.Parser(sk, pk, max_size=len(request)).parse_junk(request)
    with pytest.raises(onionreq.OnionReqError):
        onionreq.Parser(sk, pk, max_size=len(request) - 1).parse_junk(request)
    with pytest.raises(onionreq.OnionReqError):
        onionreq.Parser(sk, pk).parse_junk(b"\0" * (onionreq.MAX_REQUEST_SIZE + 1))


def test_parser_key_validation():
    sk, pk = keypair()
    for bad in (sk[:31], sk + b"\0", b"", "a" * 32, None):
        with pytest.raises((ValueError, TypeError)):
            onionreq.Parser(privkey=bad, pubkey=pk)
        with pytest.raises((ValueError, TypeError)):
            onionreq.Parser(privkey=sk, pubkey=bad)


def test_transform_reply_type():
    sk, pk = keypair()
    junk = onionreq.Parser(sk, pk).parse_junk(Client(pk).request(None, b"x"))
    with pytest.raises(TypeError):
        junk.transformReply("not bytes")


def test_xed25519_matches_ed25519_keys():
    """An Ed25519 key's X25519 form must map back to the same key, with the sign bit cleared"""
    for _ in range(100):
        ed_pk, ed_sk = sodium.crypto_sign_keypair()
        x_pk = sodium.crypto_sign_ed25519_pk_to_curve25519(ed_pk)
        expected = ed_pk[:31] + bytes((ed_pk[31] & 0x7F,))
        assert onionreq.xed25519.pubkey(x_pk) == expected


@pytest.mark.parametrize("clamped", [True, False])
def test_xed25519_sign_verify(clamped):
    for i in range(100):
        sk = os.urandom(32)
        if clamped:
            sk = clamp(sk)
        x_pk = sodium.crypto_scalarmult_base(sk)
        msg = os.urandom(random.Random(i).randrange(0, 600))

        sig = onionreq.xed25519.sign(sk, msg)
        assert len(sig) == 64
        assert onionreq.xed25519.verify(sig, x_pk, msg)
        assert onionreq.xed25519.sign(sk, msg) != sig  # randomized
        assert not onionreq.xed25519.verify(sig, x_pk, msg + b"x")
        assert not onionreq.xed25519.verify(sig[:-1] + bytes((sig[-1] ^ 1,)), x_pk, msg)
        assert not onionreq.xed25519.verify(
            sig, sodium.crypto_scalarmult_base(clamp(os.urandom(32))), msg
        )


def test_xed25519_argument_validation():
    sk, pk = keypair()
    sig = onionreq.xed25519.sign(sk, b"m")
    for bad in (pk[:31], pk + b"\0", b""):
        with pytest.raises(ValueError):
            onionreq.xed25519.pubkey(bad)
        with pytest.raises(ValueError):
            onionreq.xed25519.sign(bad, b"m")
        with pytest.raises(ValueError):
            onionreq.xed25519.verify(sig, bad, b"m")
    for bad in (sig[:63], sig + b"\0", b""):
        with pytest.raises(ValueError):
            onionreq.xed25519.verify(bad, pk, b"m")


def test_xed25519_degenerate_keys_are_handled():
    sig = onionreq.xed25519.sign(os.urandom(32), b"m")
    for u in (0, 1, P - 1, P, P + 1):
        assert not onionreq.xed25519.verify(sig, u.to_bytes(32, "little"), b"m")


@pytest.mark.parametrize("route", ["/beldex/v3/lsrpc", "/beldex/v4/lsrpc"])
def test_malformed_onion_requests_get_a_400(client, route):
    """The HTTP handlers must turn every kind of malformed request into a 400, not a 500"""
    for name, data in malformed_requests(Client(SERVER_PUBKEY)).items():
        r = client.post(route, data=data)
        assert r.status_code == 400, name


# Differential tests ##################################################################################


@pytest.fixture(scope="module")
def native_gcm_salt():
    """The HMAC key the installed native module derives its AES-GCM keys with"""
    sk, pk = keypair()
    for salt in (b"BELDEX", b"LOKI"):
        request = Client(pk, gcm_salt=salt).request(None, b"probe")
        try:
            native_junk.Parser(privkey=sk, pubkey=pk).parse_junk(request)
        except (RuntimeError, ValueError):
            continue
        return salt
    pytest.fail("the native module uses an unknown AES-GCM key derivation")


@needs_native
@pytest.mark.parametrize("enc_type", ENC_TYPES)
def test_native_parses_and_replies_identically(enc_type, native_gcm_salt):
    rnd = random.Random(1234)
    sizes = [0, 1, 11, 12, 13, 15, 16, 17, 255, 256, 257, 65535, 1_000_000]
    sizes += [rnd.randrange(0, 20000) for _ in range(100)]
    for size in sizes:
        sk, pk = keypair()
        client = Client(pk, gcm_salt=native_gcm_salt)
        payload = os.urandom(size)
        extra = {"host": "localhost", "port": rnd.randrange(65536), "target": "/beldex/v4/lsrpc"}
        request = client.request(enc_type, payload, extra=extra if size % 2 else None)

        ours = onionreq.Parser(sk, pk, gcm_salt=native_gcm_salt).parse_junk(request)
        native = native_junk.Parser(privkey=sk, pubkey=pk).parse_junk(request)
        assert ours.payload == native.payload == payload

        # Each side's replies can be read by the client (who is not either implementation) and are
        # byte-for-byte the same size:
        reply = os.urandom(rnd.randrange(0, 3000))
        ours_reply, native_reply = ours.transformReply(reply), native.transformReply(reply)
        assert client.decrypt_reply(enc_type, ours_reply) == reply
        assert client.decrypt_reply(enc_type, native_reply) == reply
        assert len(ours_reply) == len(native_reply)


@needs_native
def test_native_rejects_what_we_reject(native_gcm_salt):
    sk, pk = keypair()
    ours = onionreq.Parser(sk, pk, gcm_salt=native_gcm_salt)
    native = native_junk.Parser(privkey=sk, pubkey=pk)
    for name, data in malformed_requests(Client(pk, gcm_salt=native_gcm_salt)).items():
        with pytest.raises((RuntimeError, ValueError)):
            native.parse_junk(data)
        with pytest.raises(onionreq.OnionReqError):
            ours.parse_junk(data)


@needs_native
def test_native_xed25519_pubkey_matches():
    keys = [sodium.crypto_scalarmult_base(os.urandom(32)) for _ in range(500)]
    # Some special values (all canonical):
    keys += [u.to_bytes(32, "little") for u in (0, 1, 9, 2, P - 1, P - 2, P - 19, 2**254)]
    for x_pk in keys:
        assert onionreq.xed25519.pubkey(x_pk) == native_xed25519.pubkey(x_pk)


@needs_native
def test_native_xed25519_signatures_cross_verify():
    rnd = random.Random(99)
    for i in range(300):
        # (X25519 private keys are clamped by every implementation that generates them; the native
        # `sign` uses its input as the scalar as-is, so it only agrees for keys that already are.)
        sk = clamp(os.urandom(32))
        x_pk = sodium.crypto_scalarmult_base(sk)
        msg = os.urandom(rnd.randrange(0, 256))  # the stock native verify rejects longer messages

        ours = onionreq.xed25519.sign(sk, msg)
        native = native_xed25519.sign(sk, msg)
        for sig in (ours, native):
            assert onionreq.xed25519.verify(sig, x_pk, msg)
            assert native_xed25519.verify(sig, x_pk, msg)

        # And neither accepts anything else:
        flipped = bytearray(native)
        flipped[rnd.randrange(64)] ^= 1 << rnd.randrange(8)
        other_pk = sodium.crypto_scalarmult_base(os.urandom(32))
        for sig, pk, m in (
            (bytes(flipped), x_pk, msg),
            (ours, x_pk, msg + b"\0"),
            (ours, other_pk, msg),
        ):
            assert not onionreq.xed25519.verify(sig, pk, m)
            assert not native_xed25519.verify(sig, pk, m)
