"""Regression tests for the control panel's local-only request checks.

Run: python3 -m pytest controlpanel/test_app.py   (needs fastapi, httpx)
"""
import os
import subprocess
import sys
import tempfile
from pathlib import Path

os.environ["R2DP_CLICKOPS_TOKEN"] = "t0ken-for-tests"
sys.path.insert(0, str(Path(__file__).resolve().parent))

import app as cp  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

LOCAL = "http://127.0.0.1:8123"
TOK = {"X-R2DP-Token": "t0ken-for-tests"}
c = TestClient(cp.app, base_url=LOCAL)


def test_foreign_host_refused():
    assert c.get("/api/status", headers={"host": "evil.example:8123"}).status_code == 403


def test_post_without_token_refused():
    assert c.post("/api/build-all?confirm=1").status_code == 403


def test_post_foreign_origin_refused():
    h = dict(TOK, origin="http://evil.example")
    assert c.post("/api/build-all?confirm=1", headers=h).status_code == 403


def test_option_like_refs_refused():
    assert c.post("/api/push?branch=-x&confirm=1", headers=TOK).status_code == 400
    assert c.post("/api/branch/create?name=-x&confirm=1", headers=TOK).status_code == 400
    assert c.post("/api/branch/create?name=ok&base=--upload-pack=x&confirm=1",
                  headers=TOK).status_code == 400
    assert c.get("/api/branch/--output=x/log").status_code == 400


def _git(*a, cwd):
    subprocess.run(["git", *a], cwd=cwd, check=True, capture_output=True)


def test_push_fast_forwards_existing_branch_only():
    with tempfile.TemporaryDirectory() as d:
        bare, wt = Path(d, "o.git"), Path(d, "wt")
        _git("init", "-q", "--bare", str(bare), cwd=d)
        _git("init", "-q", "-b", "main", str(wt), cwd=d)
        for k, v in (("user.name", "t"), ("user.email", "t@example.invalid")):
            _git("config", k, v, cwd=wt)
        _git("commit", "-q", "--allow-empty", "-m", "1", cwd=wt)
        _git("remote", "add", "origin", str(bare), cwd=wt)
        _git("push", "-q", "origin", "main", cwd=wt)
        _git("commit", "-q", "--allow-empty", "-m", "2", cwd=wt)
        old = cp.REPO
        cp.REPO = wt
        try:
            h = dict(TOK, origin=LOCAL)
            r = c.post("/api/push?branch=main&confirm=1", headers=h)
            assert r.status_code == 200 and r.json()["ok"], r.text
            _git("branch", "newbr", cwd=wt)
            r = c.post("/api/push?branch=newbr&confirm=1", headers=h)
            assert r.status_code == 400          # never creates a remote branch
            _git("reset", "-q", "--hard", "HEAD~1", cwd=wt)
            _git("commit", "-q", "--allow-empty", "-m", "2b", cwd=wt)
            r = c.post("/api/push?branch=main&confirm=1", headers=h)
            assert not r.json()["ok"]             # non-fast-forward is rejected
        finally:
            cp.REPO = old
