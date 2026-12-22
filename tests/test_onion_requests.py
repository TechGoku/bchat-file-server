from fileserver.web import app
from fileserver import config, crypto, db, utils
from nacl.bindings import (
    crypto_scalarmult,
    crypto_aead_xchacha20poly1305_ietf_encrypt,
    crypto_aead_xchacha20poly1305_ietf_decrypt,
)
from Cryptodome.Cipher import AES
import nacl.utils
import nacl.hashlib
import hmac
import struct
import json
import pytest
import time

from nacl.public import PrivateKey

# ephemeral X25519 keypair for use in tests
a = PrivateKey(bytes.fromhex('ec32fb5766cf52b1b5d7b0bff08e29f5c0c58ca19beaf6a5c7d3dd8ac7ced963'))
A = a.public_key
assert A.encode().hex() == 'd79a50b82ba8ca665f854382b42ba159efd16eef87409e97a8d07395b9492928'

# For xchacha20 we use the libsodium recommended shared key of H(aB || A || B), where H(.) is
# 32-byte Blake2B
shared_xchacha20_key = nacl.hashlib.blake2b(
    crypto_scalarmult(a.encode(), crypto.privkey.public_key.encode())
    + A.encode()
    + crypto.privkey.public_key.encode(),
    digest_size=32,
).digest()

# AES-GCM onion requests use HMAC-SHA256(key="BELDEX", msg=aB) as the symmetric key.  This is the
# BChat wire format (libsession AESGCM.generateSymmetricKey on Android) and what the Beldex build of
# pyonionreq implements; upstream Oxen uses "LOKI" here, so a stock Oxen pyonionreq rejects every
# AES-GCM request from a BChat app.
shared_aes_key = hmac.digest(
    b"BELDEX", crypto_scalarmult(a.encode(), crypto.privkey.public_key.encode()), "sha256"
)


def build_payload(inner_json, inner_body=None, *, v, enc_type, outer_json_extra={}):
    """Encrypt and encode a payload for fileserver"""

    if not isinstance(inner_json, bytes):
        inner_json = json.dumps(inner_json).encode()

    if v == 3:
        assert inner_body is None
        inner_data = inner_json
    elif v == 4:
        inner_data = b''.join(
            (
                b'l',
                str(len(inner_json)).encode(),
                b':',
                inner_json,
                *(() if inner_body is None else (str(len(inner_body)).encode(), b':', inner_body)),
                b'e',
            )
        )
    else:
        raise RuntimeError(f"invalid payload v{v}")

    inner_enc = ()
    if enc_type in ("xchacha20", "xchacha20-poly1305"):
        # For xchacha20 we stick the nonce to the beginning of the encrypted blob
        nonce = nacl.utils.random(24)
        inner_enc = (
            nonce,
            crypto_aead_xchacha20poly1305_ietf_encrypt(
                inner_data, aad=None, nonce=nonce, key=shared_xchacha20_key
            ),
        )
    elif enc_type in ("aes-gcm", "gcm"):
        # For aes-gcm we stick the iv on the beginning of the encrypted blob and the mac tag on the
        # end of it
        iv = nacl.utils.random(12)
        cipher = AES.new(shared_aes_key, AES.MODE_GCM, iv)
        enc, mac = cipher.encrypt_and_digest(inner_data)
        inner_enc = (iv, enc, mac)
    else:
        raise ValueError(f"Invalid enc_type: {enc_type}")

    # The outer request is in storage server onion request format:
    # [N][junk]{json}
    # where we load the fields for the last hop *and* the fields for fileserver into the json.
    outer_json = {
        "host": "localhost",
        "port": 80,
        "protocol": "http",
        "target": f"/beldex/v{v}/lsrpc",
        "ephemeral_key": A.encode().hex(),
        "enc_type": enc_type,
        **outer_json_extra,
    }
    return b''.join(
        (
            struct.pack('<i', sum(len(x) for x in inner_enc)),
            *inner_enc,
            json.dumps(outer_json).encode(),
        )
    )


def decrypt_reply(data, *, v, enc_type):
    """
    Parses a reply; returns the json metadata and the body.  Note for v3 that there is only json;
    body will always be None.
    """
    if v == 3:
        data = utils.decode_base64(data)

    if enc_type in ("xchacha20", "xchacha20-poly1305"):
        assert len(data) > 24
        nonce, enc = data[:24], data[24:]
        data = crypto_aead_xchacha20poly1305_ietf_decrypt(
            enc, aad=None, nonce=nonce, key=shared_xchacha20_key
        )
    elif enc_type in ("aes-gcm", "gcm"):
        assert len(data) > 28
        iv, enc, mac = data[:12], data[12:-16], data[-16:]
        cipher = AES.new(shared_aes_key, AES.MODE_GCM, iv)
        data = cipher.decrypt_and_verify(enc, mac)
    else:
        raise ValueError(f"Invalid enc_type: {enc_type}")

    body = None

    if v == 4:
        assert (data[:1], data[-1:]) == (b'l', b'e')
        data = memoryview(data)[1:-1]
        json_data, data = utils.bencode_consume_string(data)
        json_ = json.loads(json_data.tobytes())
        if data:
            body, data = utils.bencode_consume_string(data)
            assert len(data) == 0
            body = body.tobytes()
    elif v == 3:
        json_ = json.loads(data)

    return json_, body


def update_bchat_desktop_version():
    """
    Fileserver errors if the db update version is more than 24 hours old, so update it to a fake
    version for testing.
    """

    with db.psql.cursor() as cur:
        cur.execute(
            "UPDATE release_versions SET version = %s, updated = NOW() WHERE project = %s",
            ('v1.2.3', 'Beldex-Coin/bchat-desktop'),
        )


def test_v3(client):
    update_bchat_desktop_version()

    # Construct an onion request for /room/test-room
    req = {'method': 'GET', 'endpoint': 'bchat_version?platform=desktop'}
    data = build_payload(req, v=3, enc_type="xchacha20")

    r = client.post("/beldex/v3/lsrpc", data=data)

    assert r.status_code == 200

    v = decrypt_reply(r.data, v=3, enc_type="xchacha20")[0]

    assert -1 < time.time() - v.pop('updated') < 1
    assert v == {'status_code': 200, 'result': 'v1.2.3'}


def test_v4(client):
    update_bchat_desktop_version()

    req = {'method': 'GET', 'endpoint': '/bchat_version?platform=desktop'}
    data = build_payload(req, v=4, enc_type="xchacha20")

    r = client.post("/beldex/v4/lsrpc", data=data)

    assert r.status_code == 200

    info, body = decrypt_reply(r.data, v=4, enc_type="xchacha20")

    assert info == {'code': 200, 'headers': {'content-type': 'application/json'}}

    v = json.loads(body)
    assert -1 < time.time() - v.pop('updated') < 1
    assert v == {'status_code': 200, 'result': 'v1.2.3'}


@app.post("/test_v4_post_body")
def v4_post_body():
    from flask import request, jsonify, Response

    # get_json(silent=True): since Flask 2.1 `request.json` raises 415 Unsupported Media Type for
    # a non-json content type instead of returning None.
    body = request.get_json(silent=True)
    if body is not None:
        return jsonify({"json": body})
    print(f"rd: {request.data}")
    return Response(
        f"not json ({request.content_type}): {request.data.decode()}".encode(),
        mimetype='text/plain',
    )


def test_v4_post_body(client):
    req = {'method': 'POST', 'endpoint': '/test_v4_post_body'}
    content = b'test data'
    req['headers'] = {'content-type': 'text/plain'}

    data = build_payload(req, content, v=4, enc_type="xchacha20")

    r = client.post("/beldex/v4/lsrpc", data=data)

    assert r.status_code == 200

    info, body = decrypt_reply(r.data, v=4, enc_type="xchacha20")

    assert info == {'code': 200, 'headers': {'content-type': 'text/plain; charset=utf-8'}}
    assert body == b'not json (text/plain): test data'

    # Now try with json:
    test_json = {"test": ["json", None], "1": 23}
    content = json.dumps(test_json).encode()
    req['headers'] = {'content-type': 'application/json'}

    data = build_payload(req, content, v=4, enc_type="xchacha20")
    r = client.post("/beldex/v4/lsrpc", data=data)

    assert r.status_code == 200

    info, body = decrypt_reply(r.data, v=4, enc_type="xchacha20")

    assert info == {'code': 200, 'headers': {'content-type': 'application/json'}}
    assert json.loads(body) == {"json": test_json}

    # Now try with json, but with content-type set to something else (this should avoid the json
    req['headers'] = {'content-type': 'x-omg/all-your-base'}
    data = build_payload(req, content, v=4, enc_type="xchacha20")
    r = client.post("/beldex/v4/lsrpc", data=data)

    assert r.status_code == 200

    info, body = decrypt_reply(r.data, v=4, enc_type="xchacha20")

    assert info == {'code': 200, 'headers': {'content-type': 'text/plain; charset=utf-8'}}
    assert body == b'not json (x-omg/all-your-base): ' + content


@pytest.mark.parametrize('enc_type', ['xchacha20', 'aes-gcm'])
def test_v3_android_legacy_upload_download(client, enc_type):
    """
    The exact flow the Android app uses (FileServerAPIV2 + OnionRequestAPI.generatePayload): a v3
    onion request to the legacy "files" endpoint (no leading slash) with the JSON body passed as a
    string, an integer id in the reply, then a GET with the literal "null" body Android sends.
    Done at the maximum file size, which also checks that a max-size upload fits MAX_REQUEST_SIZE.
    """
    import secrets as _secrets

    content = _secrets.token_bytes(config.MAX_FILE_SIZE)
    req = {
        'method': 'POST',
        'endpoint': 'files',
        'body': json.dumps({'file': utils.encode_base64(content)}),
        'headers': {'Content-Type': 'application/json'},
    }
    data = build_payload(req, v=3, enc_type=enc_type)
    assert len(data) < config.MAX_REQUEST_SIZE

    r = client.post("/beldex/v3/lsrpc", data=data)
    assert r.status_code == 200
    reply = decrypt_reply(r.data, v=3, enc_type=enc_type)[0]
    assert reply['status_code'] == 200
    file_id = reply['result']
    assert isinstance(file_id, int) and 0 <= file_id < 2**53

    req = {'method': 'GET', 'endpoint': 'files/{}'.format(file_id), 'body': 'null', 'headers': {}}
    r = client.post("/beldex/v3/lsrpc", data=build_payload(req, v=3, enc_type=enc_type))
    assert r.status_code == 200
    reply = decrypt_reply(r.data, v=3, enc_type=enc_type)[0]
    assert reply['status_code'] == 200
    assert utils.decode_base64(reply['result']) == content

    # Missing files come back as the bare v3 status object:
    req = {'method': 'GET', 'endpoint': 'files/1', 'body': 'null', 'headers': {}}
    r = client.post("/beldex/v3/lsrpc", data=build_payload(req, v=3, enc_type=enc_type))
    assert decrypt_reply(r.data, v=3, enc_type=enc_type)[0] == {'status_code': 404}


def test_aes_gcm_uses_bchat_key_derivation(client):
    """
    BChat apps encrypt onion requests to this server with AES-GCM keyed by
    HMAC-SHA256("BELDEX", aB).  If this fails, the installed onion-request backend implements a
    different derivation (e.g. stock Oxen pyonionreq, which uses "LOKI") and the server cannot read
    requests from BChat apps.
    """
    req = {'method': 'GET', 'endpoint': 'bchat_version?platform=nope'}
    r = client.post("/beldex/v3/lsrpc", data=build_payload(req, v=3, enc_type="aes-gcm"))
    assert r.status_code == 200, "onion backend rejected a BChat (HMAC 'BELDEX') AES-GCM request"
    assert decrypt_reply(r.data, v=3, enc_type="aes-gcm")[0] == {'status_code': 404}


def test_v3_upload_refused_at_storage_cap(client, monkeypatch):
    """With MAX_TOTAL_STORAGE reached the apps see {"status_code": 507} in the onion reply."""
    monkeypatch.setattr(config, "MAX_TOTAL_STORAGE", 500)

    def upload(size):
        req = {
            'method': 'POST',
            'endpoint': 'files',
            'body': json.dumps({'file': utils.encode_base64(bytes(size))}),
        }
        r = client.post("/beldex/v3/lsrpc", data=build_payload(req, v=3, enc_type="xchacha20"))
        assert r.status_code == 200
        return decrypt_reply(r.data, v=3, enc_type="xchacha20")[0]

    assert upload(400)['status_code'] == 200
    assert upload(101) == {'status_code': 507}
    assert upload(100)['status_code'] == 200


@pytest.mark.parametrize("enc_type", ["aes-gcm", "gcm"])
def test_v4_post_body_aes_gcm(client, enc_type):
    # AES-GCM is what the mobile apps use
    req = {'method': 'POST', 'endpoint': '/test_v4_post_body'}
    test_json = {"test": ["json", None], "1": 23}
    content = json.dumps(test_json).encode()
    req['headers'] = {'content-type': 'application/json'}

    data = build_payload(req, content, v=4, enc_type=enc_type)

    r = client.post("/beldex/v4/lsrpc", data=data)

    assert r.status_code == 200

    info, body = decrypt_reply(r.data, v=4, enc_type=enc_type)

    assert info['code'] == 200
    assert info['headers']['content-type'] == 'application/json'
    assert json.loads(body) == {"json": test_json}


def malformed_onion_bodies():
    """
    Requests that are broken in the onion layer itself (framing, metadata or encryption: not the
    inner request, which is answered inside an encrypted reply).  The decryption itself is
    bchat_onionreq's, whose own tests check every way of being malformed; here we check that the
    HTTP handlers turn each of them into a 400 instead of a 500.
    """
    bodies = {"empty": b"", "too short for a length": b"abc", "garbage": b"\x01" * 100}
    for enc_type, other_enc_type in (("aes-gcm", "xchacha20"), ("xchacha20", "aes-gcm")):
        good = build_payload({'method': 'GET', 'endpoint': '/rooms'}, v=4, enc_type=enc_type)
        (n,) = struct.unpack('<i', good[:4])
        ciphertext, meta = good[4 : 4 + n], good[4 + n :]
        fields = json.loads(meta)

        def body(ciphertext=ciphertext, size=None, **changes):
            new = {**fields, **changes}
            new = {k: v for k, v in new.items() if v is not None}
            size = len(ciphertext) if size is None else size
            return struct.pack('<I', size) + ciphertext + json.dumps(new).encode()

        def flipped(pos):
            return ciphertext[:pos] + bytes((ciphertext[pos] ^ 1,)) + ciphertext[pos + 1 :]

        for name, data in {
            "length beyond the data": body(size=len(ciphertext) + 1),
            "length 0xffffffff": body(size=0xFFFFFFFF),
            "no json": good[: 4 + n],
            "json garbage": good[: 4 + n] + b"notjson",
            "json array": good[: 4 + n] + b"[]",
            "ephemeral_key missing": body(ephemeral_key=None),
            "ephemeral_key not hex": body(ephemeral_key="zz" * 32),
            "ephemeral_key all zero": body(ephemeral_key="00" * 32),
            "enc_type unknown": body(enc_type="foo"),
            "enc_type of the other kind": body(enc_type=other_enc_type),
            "ciphertext truncated": body(ciphertext=ciphertext[:-1]),
            "ciphertext too short": body(ciphertext=ciphertext[:10]),
            "first byte flipped": body(ciphertext=flipped(0)),
            "last byte flipped": body(ciphertext=flipped(len(ciphertext) - 1)),
        }.items():
            bodies[f"{enc_type}: {name}"] = data
    return bodies


@pytest.mark.parametrize("route", ["/beldex/v3/lsrpc", "/beldex/v4/lsrpc"])
def test_malformed_onion_requests_get_a_400(client, route):
    for name, data in malformed_onion_bodies().items():
        r = client.post(route, data=data)
        assert r.status_code == 400, name
