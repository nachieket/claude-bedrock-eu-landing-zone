"""Lambda model service handler, loaded by file path. Bedrock is faked via monkeypatching _bedrock."""

import importlib.util

import pytest
from botocore.exceptions import ParamValidationError

from tests.conftest import REPO

HANDLER_PATH = REPO / "lambda" / "model_service" / "handler.py"


@pytest.fixture
def mod(monkeypatch):
    monkeypatch.setenv("MODEL_ID", "env.example-model-v1:0")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "eu-west-2")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    spec = importlib.util.spec_from_file_location("handler", HANDLER_PATH)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def response(request_id="req-123"):
    return {
        "output": {
            "message": {
                "role": "assistant",
                "content": [{"text": "Hello, "}, {"toolUse": {"name": "x"}}, {"text": "world"}, {"text": "!"}],
            }
        },
        "stopReason": "end_turn",
        "usage": {"inputTokens": 7, "outputTokens": 3, "totalTokens": 10},
        "ResponseMetadata": {"RequestId": request_id, "HTTPStatusCode": 200},
    }


class FakeBedrock:
    def __init__(self, fail_first_with=None):
        self.calls: list[dict] = []
        self.fail_first_with = fail_first_with

    def converse(self, **kwargs):
        self.calls.append(kwargs)
        if self.fail_first_with is not None and len(self.calls) == 1:
            raise self.fail_first_with
        return response()


@pytest.fixture
def fake(mod, monkeypatch):
    f = FakeBedrock()
    monkeypatch.setattr(mod, "_bedrock", lambda: f)
    return f


@pytest.mark.parametrize(
    "event",
    [
        {},
        {"prompt": ""},
        {"prompt": None},
        {"prompt": "x" * 20_001},
        {"prompt": "hi", "correlation_id": "has spaces"},
        {"prompt": "hi", "correlation_id": "a" * 65},
        {"prompt": "hi", "correlation_id": "café-123"},
        {"prompt": "hi", "correlation_id": ""},
        {"prompt": "hi", "correlation_id": "abc_def"},
        {"prompt": "hi", "correlation_id": "abc\n"},
    ],
    ids=[
        "missing-prompt",
        "empty-prompt",
        "none-prompt",
        "overlong-prompt",
        "cid-spaces",
        "cid-65-chars",
        "cid-unicode",
        "cid-empty",
        "cid-underscore",
        "cid-trailing-newline",
    ],
)
def test_rejects_bad_input_without_calling_bedrock(mod, fake, event):
    out = mod.handler(event)
    assert "error" in out, out
    assert fake.calls == []


def test_prompt_at_limit_accepted(mod, fake):
    out = mod.handler({"prompt": "x" * 20_000, "correlation_id": "abc"})
    assert "error" not in out
    assert len(fake.calls) == 1


def test_cid_64_chars_accepted(mod, fake):
    cid = "A1-" + "b" * 61
    assert len(cid) == 64
    out = mod.handler({"prompt": "hi", "correlation_id": cid})
    assert out["correlation_id"] == cid


def test_happy_path(mod, fake):
    out = mod.handler({"prompt": "Say hello", "correlation_id": "req-abc-123"})
    assert out["text"] == "Hello, world!"
    assert out["bedrock_request_id"] == "req-123"
    assert out["correlation_id"] == "req-abc-123"
    assert out["model_id"] == "env.example-model-v1:0"
    assert out["usage"] == {"inputTokens": 7, "outputTokens": 3, "totalTokens": 10}
    assert out["request_metadata_logged"] is True
    assert len(fake.calls) == 1
    kw = fake.calls[0]
    assert kw["modelId"] == "env.example-model-v1:0"
    assert kw["inferenceConfig"]["maxTokens"] == 512
    assert kw["requestMetadata"] == {"correlation_id": "req-abc-123"}
    msgs = kw["messages"]
    assert msgs[0]["role"] == "user"
    assert "Say hello" in str(msgs[0]["content"])


def test_param_validation_error_retries_without_metadata(mod, monkeypatch):
    f = FakeBedrock(fail_first_with=ParamValidationError(report="Unknown parameter requestMetadata"))
    monkeypatch.setattr(mod, "_bedrock", lambda: f)
    out = mod.handler({"prompt": "hi", "correlation_id": "cid-1"})
    assert len(f.calls) == 2
    assert "requestMetadata" in f.calls[0]
    assert "requestMetadata" not in f.calls[1]
    assert f.calls[1]["inferenceConfig"]["maxTokens"] == 512
    assert out["request_metadata_logged"] is False
    assert out["text"] == "Hello, world!"
    assert out["bedrock_request_id"] == "req-123"


def test_other_errors_not_retried(mod, monkeypatch):
    f = FakeBedrock(fail_first_with=RuntimeError("boom"))
    monkeypatch.setattr(mod, "_bedrock", lambda: f)
    with pytest.raises(RuntimeError):
        mod.handler({"prompt": "hi", "correlation_id": "cid-1"})
    assert len(f.calls) == 1


def test_event_model_id_overrides_env(mod, fake, monkeypatch):
    # Amendment 1 item 10: the override must be listed in ALLOWED_MODEL_IDS.
    monkeypatch.setenv("ALLOWED_MODEL_IDS", "env.example-model-v1:0,event.example-model-v2:0")
    out = mod.handler({"prompt": "hi", "correlation_id": "c", "model_id": "event.example-model-v2:0"})
    assert fake.calls[0]["modelId"] == "event.example-model-v2:0"
    assert out["model_id"] == "event.example-model-v2:0"


def test_bedrock_client_is_lazy(monkeypatch):
    """Importing the module must not create a boto3 client."""
    import boto3

    created = []
    monkeypatch.setattr(boto3, "client", lambda *a, **k: created.append(a) or object())
    spec = importlib.util.spec_from_file_location("handler_lazy", HANDLER_PATH)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    assert created == []
    assert callable(m._bedrock)


# ---------------------------------------------------------------- Amendment 1 item 10: ALLOWED_MODEL_IDS


def test_event_model_id_not_allowed_by_default(mod, fake, monkeypatch):
    monkeypatch.delenv("ALLOWED_MODEL_IDS", raising=False)
    out = mod.handler({"prompt": "hi", "correlation_id": "c", "model_id": "other.example-model-v9:0"})
    assert "error" in out
    assert fake.calls == []


def test_event_model_id_equal_to_env_allowed_by_default(mod, fake, monkeypatch):
    monkeypatch.delenv("ALLOWED_MODEL_IDS", raising=False)
    out = mod.handler({"prompt": "hi", "correlation_id": "c", "model_id": "env.example-model-v1:0"})
    assert "error" not in out
    assert fake.calls[0]["modelId"] == "env.example-model-v1:0"


def test_event_model_id_not_in_allow_list_rejected(mod, fake, monkeypatch):
    monkeypatch.setenv("ALLOWED_MODEL_IDS", "env.example-model-v1:0,event.example-model-v2:0")
    out = mod.handler({"prompt": "hi", "correlation_id": "c", "model_id": "global.example-model-v2:0"})
    assert "error" in out
    assert fake.calls == []


def test_event_model_id_prefix_of_allowed_rejected(mod, fake, monkeypatch):
    monkeypatch.setenv("ALLOWED_MODEL_IDS", "env.example-model-v1:0,event.example-model-v2:0")
    out = mod.handler({"prompt": "hi", "correlation_id": "c", "model_id": "event.example-model-v2"})
    assert "error" in out
    assert fake.calls == []


def test_no_event_model_id_uses_env(mod, fake, monkeypatch):
    monkeypatch.setenv("ALLOWED_MODEL_IDS", "env.example-model-v1:0")
    out = mod.handler({"prompt": "hi", "correlation_id": "c"})
    assert out["model_id"] == "env.example-model-v1:0"
    assert fake.calls[0]["modelId"] == "env.example-model-v1:0"
