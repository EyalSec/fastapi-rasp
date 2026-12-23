import asyncio
import base64
import json
import pickle
import subprocess

import httpx
import pytest
from fastapi.testclient import TestClient

from fastapi_rasp import _guard
from testapp import create_app


@pytest.fixture
def summaries():
    got = []
    yield got
    _guard.uninstall()


def b64pickle(obj):
    return base64.b64encode(pickle.dumps(obj))


def test_report_mode_tags_command_with_request(summaries):
    c = TestClient(create_app(on_request=summaries.append))
    r = c.get("/ping", params={"host": "8.8.8.8;id"}, headers={"X-Request-ID": "req-9"})
    assert r.status_code == 200 and r.text == "rc=0"
    s = summaries[-1]
    assert (s["method"], s["path"], s["request_id"]) == ("GET", "/ping", "req-9")
    assert s["client"] == "testclient" and s["status"] == 200 and s["blocked"] is False
    rec = [x for x in s["records"] if x["category"] == "command"][0]
    assert rec["detail"] == "true 8.8.8.8;id"
    assert rec["request"]["request_id"] == "req-9" and "testapp.py" in rec["site"]


def test_report_mode_subprocess_eval_pickle(summaries):
    c = TestClient(create_app(on_request=summaries.append))
    assert c.get("/run", params={"arg": "zz"}).status_code == 200
    assert c.get("/calc", params={"expr": "6*7"}).text == "42"
    assert c.post("/load", content=b64pickle(subprocess.CompletedProcess)).status_code == 200
    assert any(r["category"] == "command" for r in summaries[0]["records"])
    assert [r["detail"] for r in summaries[1]["records"] if r["category"] == "code"] == ["6*7"]
    assert any(r["detail"] == "subprocess.CompletedProcess" for r in summaries[2]["records"])


@pytest.mark.parametrize("method,url,kw", [
    ("get", "/ping", {"params": {"host": "x;id"}}),
    ("get", "/run", {"params": {"arg": "x"}}),
    ("get", "/calc", {"params": {"expr": "__import__('os').getcwd()"}}),
    ("post", "/load", {"content": b64pickle(subprocess.CompletedProcess)}),
])
def test_block_mode_returns_403(summaries, method, url, kw):
    c = TestClient(create_app(mode="block", on_request=summaries.append))
    r = getattr(c, method)(url, **kw)
    assert r.status_code == 403
    assert r.json()["detail"] == "Blocked by runtime protection."
    s = summaries[-1]
    assert s["blocked"] is True and s["status"] == 403
    assert r.json()["request_id"] == s["request_id"]


def test_plain_text_block_response(summaries):
    c = TestClient(create_app(mode="block"))
    r = c.get("/calc", params={"expr": "1"}, headers={"Accept": "text/plain"})
    assert r.status_code == 403 and r.text.startswith("Blocked by runtime protection.")


def test_block_categories_and_status(summaries):
    c = TestClient(create_app(mode="block", block="code", block_status=500,
                              on_request=summaries.append), raise_server_exceptions=False)
    assert c.get("/ping", params={"host": "x"}).status_code == 200
    assert c.get("/calc", params={"expr": "1"}).status_code == 500
    assert summaries[0]["records"] and not summaries[0]["blocked"]


def test_allow_commands(summaries):
    c = TestClient(create_app(mode="block", allow_commands=[r"^true$"]))
    assert c.get("/ping", params={"host": "x"}).status_code == 200


def test_endpoint_can_handle_guard_blocked(summaries):
    c = TestClient(create_app(mode="block", on_request=summaries.append))
    assert c.get("/caught").text == "handled"
    assert summaries[-1]["blocked"] is True and summaries[-1]["status"] == 200


def test_block_applies_only_inside_requests(summaries):
    c = TestClient(create_app(mode="block"))
    c.get("/whoami")
    assert subprocess.run(["true"]).returncode == 0


def test_env_configuration(summaries, monkeypatch):
    monkeypatch.setenv("RASP_MODE", "block")
    monkeypatch.setenv("RASP_BLOCK", "code")
    assert TestClient(create_app()).get("/calc", params={"expr": "1"}).status_code == 403


def test_off_mode(summaries):
    c = TestClient(create_app(mode="off", on_request=summaries.append))
    assert c.get("/calc", params={"expr": "2"}).text == "2" and summaries == []


def test_current_request_and_generated_id(summaries):
    c = TestClient(create_app(on_request=summaries.append))
    rid = c.get("/whoami").json()["request_id"]
    assert rid and len(rid) == 32 and summaries[-1]["request_id"] == rid


def test_log_file_and_on_record(tmp_path, summaries):
    log, recs = tmp_path / "rasp.jsonl", []
    TestClient(create_app(log_file=str(log), on_record=recs.append)).get("/calc", params={"expr": "3"})
    line = json.loads(log.read_text().splitlines()[0])
    assert line["category"] == "code" and line["request"]["path"] == "/calc"
    assert recs[0]["detail"] == "3"


def test_concurrent_async_and_threadpool_requests_kept_apart(summaries):
    app = create_app(on_request=summaries.append)

    async def go():
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
            reqs = []
            for i in range(10):
                reqs.append(c.get("/calc", params={"expr": str(i)}, headers={"X-Request-ID": f"a{i}"}))
                reqs.append(c.get("/ping", params={"host": f"h{i}"}, headers={"X-Request-ID": f"s{i}"}))
            await asyncio.gather(*reqs)

    asyncio.run(go())
    assert len(summaries) == 20
    for s in summaries:
        i = s["request_id"][1:]
        details = [r["detail"] for r in s["records"]]
        assert details == ([i] if s["request_id"][0] == "a" else [f"true h{i}"]), s
