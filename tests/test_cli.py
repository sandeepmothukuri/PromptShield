from unittest.mock import patch

import httpx
import pytest

from promptshield_cli import main


@pytest.mark.parametrize("args", [["health"], ["scan", "hello"]])
@pytest.mark.parametrize("url", ["file:///tmp/input", "ftp://host", "http://", "https://host:bad"])
def test_reject_invalid_url_before_request(args, url):
    with patch("httpx.Client.send") as send, pytest.raises(SystemExit) as error:
        main([*args, "--url", url])
    assert error.value.code == 2
    send.assert_not_called()


def test_environment_url(monkeypatch):
    monkeypatch.setenv("PROMPTSHIELD_URL", "file:///tmp/test")
    with pytest.raises(SystemExit) as error:
        main(["health"])
    assert error.value.code == 2


def test_scan(capsys):
    with patch("httpx.post") as post:
        post.return_value.json.return_value = {"ok": True}
        assert main(["scan", "hello", "--url", "https://example.org/api/"]) == 0
        post.assert_called_once_with(
            "https://example.org/api/chat", json={"prompt": "hello", "user": "cli"}, timeout=30
        )
    assert '"ok": true' in capsys.readouterr().out


def test_health_error(capsys):
    with patch("httpx.get", side_effect=httpx.ConnectError("offline")):
        assert main(["health", "--url", "http://localhost:8080"]) == 1
    assert "offline" in capsys.readouterr().err
