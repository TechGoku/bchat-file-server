import json
import threading

import pytest

from fileserver import config, ratelimit


class Clock:
    """A clock that only moves when told to."""

    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


@pytest.fixture(autouse=True)
def clock(monkeypatch):
    clock = Clock()
    monkeypatch.setattr(ratelimit, "clock", clock)
    monkeypatch.setattr(ratelimit, "_worker_processes", lambda: 1)
    ratelimit.reset()
    yield clock
    ratelimit.reset()


def upload(client, size=100):
    return client.post("/file", data=bytes(size), content_type="application/octet-stream")


def test_unlimited_by_default():
    assert config.UPLOADS_PER_MINUTE == config.UPLOAD_BYTES_PER_MINUTE == 0
    assert all(ratelimit.allow_upload(config.MAX_FILE_SIZE) for _ in range(1000))
    assert ratelimit._buckets is None


def test_uploads_per_minute(client, clock, monkeypatch):
    monkeypatch.setattr(config, "UPLOADS_PER_MINUTE", 3)

    assert [upload(client).status_code for _ in range(4)] == [200, 200, 200, 429]
    r = upload(client)
    assert json.loads(r.data) == {"status_code": 429}

    # 3 a minute is one token every 20 seconds:
    clock.advance(19)
    assert upload(client).status_code == 429
    clock.advance(1)
    assert upload(client).status_code == 200
    assert upload(client).status_code == 429

    # Idle time doesn't build up more than a minute's worth:
    clock.advance(3600)
    assert [upload(client).status_code for _ in range(4)] == [200, 200, 200, 429]


def test_legacy_endpoint_is_limited_too(client, monkeypatch):
    monkeypatch.setattr(config, "UPLOADS_PER_MINUTE", 1)
    assert client.post("/files", json={"file": "AAAA"}).status_code == 200
    r = client.post("/files", json={"file": "AAAA"})
    assert r.status_code == 429
    assert json.loads(r.data) == {"status_code": 429}


def test_downloads_are_not_limited(client, monkeypatch):
    monkeypatch.setattr(config, "UPLOADS_PER_MINUTE", 1)
    monkeypatch.setattr(config, "UPLOAD_BYTES_PER_MINUTE", 1)
    id = json.loads(upload(client).data)["id"]
    assert upload(client).status_code == 429
    for _ in range(10):
        assert client.get("/file/{}".format(id)).status_code == 200


def test_invalid_uploads_do_not_use_up_the_limit(client, monkeypatch):
    monkeypatch.setattr(config, "UPLOADS_PER_MINUTE", 1)
    assert client.post("/file", data=b"").status_code == 413
    assert client.post("/files", json={"file": "not base64!!"}).status_code == 400
    assert upload(client).status_code == 200


def test_bytes_per_minute(clock, monkeypatch):
    monkeypatch.setattr(config, "MAX_FILE_SIZE", 1000)
    monkeypatch.setattr(config, "UPLOAD_BYTES_PER_MINUTE", 6000)

    assert [ratelimit.allow_upload(1000) for _ in range(7)] == [True] * 6 + [False]
    # A smaller file is refused too while there isn't room for it; 6000 a minute is 100 a second:
    clock.advance(5)
    assert not ratelimit.allow_upload(501)
    assert ratelimit.allow_upload(500)
    clock.advance(10)
    assert ratelimit.allow_upload(1000)
    assert not ratelimit.allow_upload(1)


def test_maximum_size_file_always_fits_an_empty_bucket(monkeypatch):
    monkeypatch.setattr(config, "MAX_FILE_SIZE", 1000)
    monkeypatch.setattr(config, "UPLOAD_BYTES_PER_MINUTE", 100)

    assert ratelimit.allow_upload(1000)
    assert not ratelimit.allow_upload(1)


def test_refusal_by_one_limit_consumes_nothing_from_the_other(clock, monkeypatch):
    monkeypatch.setattr(config, "MAX_FILE_SIZE", 1000)
    monkeypatch.setattr(config, "UPLOADS_PER_MINUTE", 5)
    monkeypatch.setattr(config, "UPLOAD_BYTES_PER_MINUTE", 1000)

    assert ratelimit.allow_upload(1000)
    (uploads, _), (nbytes, _) = ratelimit._buckets
    assert (uploads.tokens, nbytes.tokens) == (4, 0)

    for _ in range(10):
        assert not ratelimit.allow_upload(10)
    assert (uploads.tokens, nbytes.tokens) == (4, 0)


def test_limits_are_split_between_worker_processes(monkeypatch):
    monkeypatch.setattr(ratelimit, "_worker_processes", lambda: 4)
    monkeypatch.setattr(config, "UPLOADS_PER_MINUTE", 8)

    assert [ratelimit.allow_upload(1) for _ in range(3)] == [True, True, False]


def test_concurrent_uploads_never_exceed_the_limit(monkeypatch):
    monkeypatch.setattr(config, "UPLOADS_PER_MINUTE", 100)
    allowed = []

    def hammer():
        allowed.append(sum(ratelimit.allow_upload(1) for _ in range(200)))

    threads = [threading.Thread(target=hammer) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert sum(allowed) == 100


def test_rate_limit_and_cap_together(client, db, monkeypatch):
    """A refusal for either reason is the right error, and neither disturbs the other."""
    monkeypatch.setattr(config, "UPLOADS_PER_MINUTE", 3)
    monkeypatch.setattr(config, "MAX_TOTAL_STORAGE", 250)

    assert upload(client, 100).status_code == 200
    assert upload(client, 100).status_code == 200
    assert upload(client, 100).status_code == 507
    assert upload(client, 100).status_code == 429
