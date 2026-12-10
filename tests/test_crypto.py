import os
import stat

import pytest

from fileserver import crypto


def test_key_created_private(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    path = tmp_path / "state" / "key_x25519"
    path.parent.mkdir()
    k = crypto.load_or_create_privkey(str(path))
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    # Loading again returns the same identity:
    assert crypto.load_or_create_privkey(str(path)).encode() == k.encode()


def test_refuses_new_identity_when_legacy_key_exists(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    legacy = crypto.load_or_create_privkey(crypto.LEGACY_KEY_FILE)

    new_path = tmp_path / "state" / "key_x25519"
    new_path.parent.mkdir()
    with pytest.raises(RuntimeError, match="existing server key"):
        crypto.load_or_create_privkey(str(new_path))
    assert not new_path.exists()

    # Once the key has been copied over, the moved install keeps its identity:
    new_path.write_bytes(legacy.encode())
    new_path.chmod(0o600)
    assert crypto.load_or_create_privkey(str(new_path)).encode() == legacy.encode()


def test_rejects_truncated_key(tmp_path):
    path = tmp_path / "key_x25519"
    path.write_bytes(b"short")
    with pytest.raises(RuntimeError, match="expected 32 bytes"):
        crypto.load_or_create_privkey(str(path))
