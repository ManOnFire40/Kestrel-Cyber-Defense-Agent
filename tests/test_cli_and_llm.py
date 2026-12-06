import httpx
import pytest

from kestrel.cli import main
from kestrel.config import LLMConfig
from kestrel.llm import LLMError, LocalLLM
from kestrel.net import EgressPolicy, HttpFactory
from tests.conftest import MemorySecrets


def test_init_and_audit_verify(tmp_path, capsys):
    assert main(["--home", str(tmp_path), "init"]) == 0
    assert (tmp_path / "config" / "kestrel.yaml").exists()
    assert (tmp_path / "data" / "kestrel.db").exists()
    assert main(["--home", str(tmp_path), "audit", "verify"]) == 0
    assert main(["--home", str(tmp_path), "connectors", "list"]) == 0
    assert "OK" in capsys.readouterr().out


def test_llm_refuses_remote_host():
    with pytest.raises(LLMError, match="local-only"):
        LocalLLM(LLMConfig(base_url="https://api.example-cloud.com/v1"),
                 HttpFactory(EgressPolicy([])), EgressPolicy([]), MemorySecrets())


def test_llm_local_chat():
    def handler(req):
        if req.url.path.endswith("/models"):
            return httpx.Response(200, json={"data": [{"id": "small-model"}]})
        return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": "hi"}}]})

    http = HttpFactory(EgressPolicy([]), transport=httpx.MockTransport(handler))
    llm = LocalLLM(LLMConfig(fast_model="small-model"), http, EgressPolicy([]), MemorySecrets())
    assert llm.models() == ["small-model"]
    assert llm.chat([{"role": "user", "content": "hello"}])["content"] == "hi"
