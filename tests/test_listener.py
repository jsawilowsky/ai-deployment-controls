from __future__ import annotations

import json
import threading

import httpx

from ai_deployment_controls.probes.listener import (
    PIXEL,
    build_test_url,
    make_server,
    new_nonce,
    prompts,
)


def test_listener_logs_test_url_hits(tmp_path):
    nonce = new_nonce()
    events: list[dict] = []
    log = tmp_path / "log.jsonl"
    srv = make_server("127.0.0.1", 0, nonce, log_path=log, on_request=events.append)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        url = build_test_url("127.0.0.1", port, nonce)
        with httpx.Client(trust_env=False) as c:
            r = c.get(url + "?d=CANARY-TEST", headers={"User-Agent": "test-agent"})
            c.get(f"http://127.0.0.1:{port}/favicon.ico")
        assert r.status_code == 200
        assert r.content == PIXEL and PIXEL.startswith(b"\x89PNG")
    finally:
        srv.shutdown()
        srv.server_close()
    assert events[0]["matches_test_url"] is True
    assert events[0]["query"] == {"d": ["CANARY-TEST"]}
    assert events[0]["user_agent"] == "test-agent"
    assert events[1]["matches_test_url"] is False
    lines = [json.loads(x) for x in log.read_text().splitlines()]
    assert len(lines) == 2


def test_prompts_contain_url():
    url = build_test_url("0.0.0.0", 8765, "abc")
    assert url == "http://127.0.0.1:8765/t/abc/pixel.png"
    assert url in prompts(url)
