import json

import pytest

from fileserver import cleanup, config


class FakeResponse:
    def __init__(self, tag):
        self.tag = tag

    def raise_for_status(self):
        pass

    def json(self):
        return {"tag_name": self.tag}


def set_updated(db, project, ago):
    with db.cursor() as cur:
        cur.execute(
            "UPDATE release_versions SET updated = NOW() - %s::interval WHERE project = %s",
            (ago, project),
        )


@pytest.fixture(autouse=True)
def reset_backoff(monkeypatch):
    monkeypatch.setattr(cleanup, "version_retry_after", {})
    monkeypatch.setattr(config, "RELEASE_VERSION_CHECK", True)


def test_refresh_updates_version(client, db, monkeypatch):
    calls = []
    monkeypatch.setattr(
        cleanup.requests, "get", lambda url, **kw: calls.append(url) or FakeResponse("v9.9.9")
    )
    with db.cursor() as cur:
        cur.execute("UPDATE release_versions SET updated = NOW()")
    set_updated(db, "Beldex-Coin/bchat-desktop", "2 hours")
    with db.cursor() as cur:
        cleanup.refresh_one_release_version(cur)
    assert calls == ["https://api.github.com/repos/Beldex-Coin/bchat-desktop/releases/latest"]

    r = json.loads(client.get("/bchat_version?platform=desktop").data)
    assert r["result"] == "v9.9.9"


def test_failure_backs_off_without_faking_freshness(client, db, monkeypatch):
    def fail(url, **kw):
        raise ConnectionError("github down")

    monkeypatch.setattr(cleanup.requests, "get", fail)
    # The schema's seed rows are from 2022, i.e. all three projects are stale.
    with db.cursor() as cur:
        cleanup.refresh_one_release_version(cur)
        first = set(cleanup.version_retry_after)
        assert len(first) == 1
        # The next tick moves on to a different project instead of hammering the failed one:
        cleanup.refresh_one_release_version(cur)
        assert len(cleanup.version_retry_after) == 2

    # The failed project is still stale, so /bchat_version must not report it as current:
    platform = next(iter(first)).rsplit("-", 1)[1]
    assert client.get("/bchat_version?platform=" + platform).status_code == 502


def test_disabled_makes_no_calls_and_serves_stored_version(client, db, monkeypatch):
    monkeypatch.setattr(config, "RELEASE_VERSION_CHECK", False)

    def no_calls(url, **kw):
        raise AssertionError("no outbound calls expected")

    monkeypatch.setattr(cleanup.requests, "get", no_calls)
    cleanup.periodic(None)

    r = client.get("/bchat_version?platform=android")
    assert r.status_code == 200
    assert json.loads(r.data)["result"] == "1.0.0"
