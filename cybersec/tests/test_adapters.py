# cybersec/tests/test_adapters.py
import pytest
from unittest.mock import patch, MagicMock
from cybersec.domain.llm_adapter import LLMAdapter, Message
from cybersec.infrastructure.adapters.gemini import GeminiAdapter

def test_gemini_implements_llm_adapter():
    assert issubclass(GeminiAdapter, LLMAdapter)

def test_gemini_supports_tools():
    assert GeminiAdapter(api_key="fake").supports_tools() is True

@patch("cybersec.infrastructure.adapters.gemini.genai")
def test_gemini_chat_returns_text(mock_genai):
    mock_client = MagicMock()
    mock_genai.Client.return_value = mock_client
    mock_resp = MagicMock()
    mock_resp.text = "Sistema analizado."
    mock_resp.function_calls = []
    mock_client.models.generate_content.return_value = mock_resp

    result = GeminiAdapter(api_key="fake").chat([Message(role="user", content="analiza")])

    assert result.role == "assistant"
    assert result.content == "Sistema analizado."
    assert result.tool_calls is None

@patch("cybersec.infrastructure.adapters.gemini.genai")
def test_gemini_chat_uses_autonomous_system_instruction(mock_genai):
    mock_client = MagicMock()
    mock_genai.Client.return_value = mock_client
    mock_resp = MagicMock()
    mock_resp.text = "ok"
    mock_resp.function_calls = []
    mock_client.models.generate_content.return_value = mock_resp

    GeminiAdapter(api_key="fake").chat([Message(role="user", content="analiza")])

    config = mock_client.models.generate_content.call_args.kwargs["config"]
    assert "confirmaci" in config.system_instruction.lower()


@patch("cybersec.infrastructure.adapters.gemini.genai")
def test_gemini_forces_function_call_on_first_message(mock_genai):
    mock_client = MagicMock()
    mock_genai.Client.return_value = mock_client

    fc = MagicMock()
    fc.name = "scan_ports"
    fc.args = {"host": "localhost"}

    mock_resp = MagicMock()
    mock_resp.text = None
    mock_resp.function_calls = [fc]
    mock_client.models.generate_content.return_value = mock_resp

    tools = [{"name": "scan_ports", "description": "Escanea puertos", "parameters": {
        "host": {"type": "string", "description": "Host objetivo"}
    }}]
    GeminiAdapter(api_key="fake").chat([Message(role="user", content="analiza")], tools=tools)

    config = mock_client.models.generate_content.call_args.kwargs["config"]
    assert config.tool_config.function_calling_config.mode == "ANY"


@patch("cybersec.infrastructure.adapters.gemini.genai")
def test_gemini_does_not_force_function_call_on_later_messages(mock_genai):
    mock_client = MagicMock()
    mock_genai.Client.return_value = mock_client
    mock_resp = MagicMock()
    mock_resp.text = "Diagnóstico final."
    mock_resp.function_calls = []
    mock_client.models.generate_content.return_value = mock_resp

    tools = [{"name": "scan_ports", "description": "Escanea puertos", "parameters": {
        "host": {"type": "string", "description": "Host objetivo"}
    }}]
    messages = [
        Message(role="user", content="analiza"),
        Message(role="assistant", content="", tool_calls=[{"name": "scan_ports", "args": {"host": "localhost"}}]),
        Message(role="tool", content="", tool_results=[{"name": "scan_ports", "content": "22/tcp open"}]),
    ]
    GeminiAdapter(api_key="fake").chat(messages, tools=tools)

    config = mock_client.models.generate_content.call_args.kwargs["config"]
    assert config.tool_config is None


@patch("cybersec.infrastructure.adapters.gemini.genai")
def test_gemini_chat_returns_tool_call(mock_genai):
    mock_client = MagicMock()
    mock_genai.Client.return_value = mock_client

    fc = MagicMock()
    fc.name = "scan_ports"
    fc.args = {"host": "localhost"}

    part = MagicMock(function_call=fc, thought_signature=None)
    mock_resp = MagicMock()
    mock_resp.text = None
    mock_resp.function_calls = [fc]
    mock_resp.candidates = [MagicMock(content=MagicMock(parts=[part]))]
    mock_client.models.generate_content.return_value = mock_resp

    tools = [{"name": "scan_ports", "description": "Escanea puertos", "parameters": {
        "host": {"type": "string", "description": "Host objetivo"}
    }}]
    result = GeminiAdapter(api_key="fake").chat([Message(role="user", content="escanea")], tools=tools)

    assert result.tool_calls is not None
    assert result.tool_calls[0]["name"] == "scan_ports"
    assert result.tool_calls[0]["args"] == {"host": "localhost"}


@patch("cybersec.infrastructure.adapters.gemini.genai")
def test_gemini_chat_includes_thought_signature_in_tool_call(mock_genai):
    mock_client = MagicMock()
    mock_genai.Client.return_value = mock_client

    fc = MagicMock()
    fc.name = "scan_ports"
    fc.args = {"host": "localhost"}

    part = MagicMock(function_call=fc, thought_signature=b"sig-123")
    mock_resp = MagicMock()
    mock_resp.text = None
    mock_resp.function_calls = [fc]
    mock_resp.candidates = [MagicMock(content=MagicMock(parts=[part]))]
    mock_client.models.generate_content.return_value = mock_resp

    tools = [{"name": "scan_ports", "description": "Escanea puertos", "parameters": {
        "host": {"type": "string", "description": "Host objetivo"}
    }}]
    result = GeminiAdapter(api_key="fake").chat([Message(role="user", content="escanea")], tools=tools)

    assert result.tool_calls[0]["thought_signature"] == b"sig-123"


@patch("cybersec.infrastructure.adapters.gemini.genai")
def test_gemini_chat_replays_thought_signature_for_tool_call_message(mock_genai):
    mock_client = MagicMock()
    mock_genai.Client.return_value = mock_client
    mock_resp = MagicMock()
    mock_resp.text = "Diagnóstico final."
    mock_resp.function_calls = []
    mock_client.models.generate_content.return_value = mock_resp

    tools = [{"name": "scan_ports", "description": "Escanea puertos", "parameters": {
        "host": {"type": "string", "description": "Host objetivo"}
    }}]
    messages = [
        Message(role="user", content="analiza"),
        Message(role="assistant", content="", tool_calls=[
            {"name": "scan_ports", "args": {"host": "localhost"}, "thought_signature": b"sig-123"}
        ]),
        Message(role="tool", content="", tool_results=[{"name": "scan_ports", "content": "22/tcp open"}]),
    ]
    GeminiAdapter(api_key="fake").chat(messages, tools=tools)

    contents = mock_client.models.generate_content.call_args.kwargs["contents"]
    model_content = contents[1]
    assert model_content.parts[0].thought_signature == b"sig-123"


@patch("cybersec.infrastructure.adapters.gemini.genai")
def test_gemini_chat_passes_temperature_when_configured(mock_genai):
    mock_client = MagicMock()
    mock_genai.Client.return_value = mock_client
    mock_resp = MagicMock()
    mock_resp.text = "ok"
    mock_resp.function_calls = []
    mock_client.models.generate_content.return_value = mock_resp

    GeminiAdapter(model="gemini-3.5-flash", api_key="fake", temperature=0.0).chat([Message(role="user", content="analiza")])

    config = mock_client.models.generate_content.call_args.kwargs["config"]
    assert config.temperature == 0.0


@patch("cybersec.infrastructure.adapters.gemini.genai")
def test_gemini_chat_omits_temperature_by_default(mock_genai):
    mock_client = MagicMock()
    mock_genai.Client.return_value = mock_client
    mock_resp = MagicMock()
    mock_resp.text = "ok"
    mock_resp.function_calls = []
    mock_client.models.generate_content.return_value = mock_resp

    GeminiAdapter(api_key="fake").chat([Message(role="user", content="analiza")])

    config = mock_client.models.generate_content.call_args.kwargs["config"]
    assert config.temperature is None


@patch("cybersec.infrastructure.adapters.gemini.genai")
def test_gemini_chat_passes_top_p_and_top_k_when_configured(mock_genai):
    mock_client = MagicMock()
    mock_genai.Client.return_value = mock_client
    mock_resp = MagicMock()
    mock_resp.text = "ok"
    mock_resp.function_calls = []
    mock_client.models.generate_content.return_value = mock_resp

    GeminiAdapter(model="gemini-3.5-flash", api_key="fake", top_p=0.1, top_k=1).chat([Message(role="user", content="analiza")])

    config = mock_client.models.generate_content.call_args.kwargs["config"]
    assert config.top_p == 0.1
    assert config.top_k == 1


@patch("cybersec.infrastructure.adapters.gemini.genai")
def test_gemini_chat_omits_top_p_and_top_k_by_default(mock_genai):
    mock_client = MagicMock()
    mock_genai.Client.return_value = mock_client
    mock_resp = MagicMock()
    mock_resp.text = "ok"
    mock_resp.function_calls = []
    mock_client.models.generate_content.return_value = mock_resp

    GeminiAdapter(api_key="fake").chat([Message(role="user", content="analiza")])

    config = mock_client.models.generate_content.call_args.kwargs["config"]
    assert config.top_p is None
    assert config.top_k is None


from cybersec.infrastructure.adapters.anthropic_vertex import AnthropicVertexAdapter, _to_anthropic_tool
from cybersec.infrastructure.adapters.openai_compat import OpenAICompatAdapter

def test_anthropic_vertex_implements_llm_adapter():
    assert issubclass(AnthropicVertexAdapter, LLMAdapter)

def test_anthropic_vertex_supports_tools():
    assert AnthropicVertexAdapter().supports_tools() is True

def test_to_anthropic_tool_converts_schema():
    spec = {
        "name": "scan_ports",
        "description": "Escanea puertos",
        "parameters": {
            "host": {"type": "string", "description": "Host objetivo", "required": True},
        }
    }
    result = _to_anthropic_tool(spec)
    assert result["name"] == "scan_ports"
    assert result["input_schema"]["properties"]["host"]["type"] == "string"
    assert "host" in result["input_schema"]["required"]

@patch("cybersec.infrastructure.adapters.anthropic_vertex.AnthropicVertex")
def test_anthropic_vertex_returns_text(mock_av):
    mock_client = MagicMock()
    mock_av.return_value = mock_client
    mock_block = MagicMock(type="text", text="Sistema analizado.")
    mock_resp = MagicMock(content=[mock_block])
    mock_client.messages.create.return_value = mock_resp

    result = AnthropicVertexAdapter().chat([Message(role="user", content="analiza")])

    assert result.role == "assistant"
    assert result.content == "Sistema analizado."
    assert result.tool_calls is None

@patch("cybersec.infrastructure.adapters.anthropic_vertex.AnthropicVertex")
def test_anthropic_vertex_returns_tool_call(mock_av):
    mock_client = MagicMock()
    mock_av.return_value = mock_client
    mock_block = MagicMock(type="tool_use", input={"host": "localhost"}, id="toolu_abc")
    mock_block.name = "scan_ports"
    mock_resp = MagicMock(content=[mock_block])
    mock_client.messages.create.return_value = mock_resp

    tools = [{"name": "scan_ports", "description": "Escanea puertos", "parameters": {
        "host": {"type": "string", "description": "Host objetivo"}
    }}]
    result = AnthropicVertexAdapter().chat([Message(role="user", content="escanea")], tools=tools)

    assert result.tool_calls is not None
    assert result.tool_calls[0]["name"] == "scan_ports"
    assert result.tool_calls[0]["args"] == {"host": "localhost"}
    assert result.tool_calls[0]["id"] == "toolu_abc"

@patch("cybersec.infrastructure.adapters.anthropic_vertex.AnthropicVertex")
def test_anthropic_vertex_forces_tool_on_first_message(mock_av):
    mock_client = MagicMock()
    mock_av.return_value = mock_client
    mock_block = MagicMock(type="tool_use", input={}, id="toolu_1")
    mock_block.name = "scan_ports"
    mock_resp = MagicMock(content=[mock_block])
    mock_client.messages.create.return_value = mock_resp

    tools = [{"name": "scan_ports", "description": "...", "parameters": {}}]
    AnthropicVertexAdapter().chat([Message(role="user", content="escanea")], tools=tools)

    kwargs = mock_client.messages.create.call_args.kwargs
    assert kwargs.get("tool_choice") == {"type": "any"}

@patch("cybersec.infrastructure.adapters.anthropic_vertex.AnthropicVertex")
def test_anthropic_vertex_replays_tool_id_in_result(mock_av):
    mock_client = MagicMock()
    mock_av.return_value = mock_client
    mock_block = MagicMock(type="text", text="Diagnóstico.")
    mock_resp = MagicMock(content=[mock_block])
    mock_client.messages.create.return_value = mock_resp

    messages = [
        Message(role="user", content="analiza"),
        Message(role="assistant", content="", tool_calls=[
            {"name": "scan_ports", "args": {"host": "localhost"}, "id": "toolu_xyz"}
        ]),
        Message(role="tool", content="", tool_results=[{"name": "scan_ports", "content": "22/tcp open"}]),
    ]
    AnthropicVertexAdapter().chat(messages)

    contents = mock_client.messages.create.call_args.kwargs["messages"]
    tool_result_msg = contents[-1]
    assert tool_result_msg["role"] == "user"
    assert tool_result_msg["content"][0]["tool_use_id"] == "toolu_xyz"

@patch("cybersec.infrastructure.adapters.anthropic_vertex.AnthropicVertex")
def test_anthropic_vertex_passes_temperature(mock_av):
    mock_client = MagicMock()
    mock_av.return_value = mock_client
    mock_block = MagicMock(type="text", text="ok")
    mock_resp = MagicMock(content=[mock_block])
    mock_client.messages.create.return_value = mock_resp

    AnthropicVertexAdapter(temperature=0.0).chat([Message(role="user", content="analiza")])

    kwargs = mock_client.messages.create.call_args.kwargs
    assert kwargs["temperature"] == 0.0

def test_openai_compat_implements_llm_adapter():
    assert issubclass(OpenAICompatAdapter, LLMAdapter)

@patch("cybersec.infrastructure.adapters.openai_compat.requests.post")
def test_openai_compat_returns_text(mock_post):
    mock_post.return_value = MagicMock(
        json=lambda: {"choices": [{"message": {"role": "assistant", "content": "Hola", "tool_calls": None}}]},
        raise_for_status=lambda: None,
    )
    adapter = OpenAICompatAdapter(base_url="http://localhost:8000", model="Qwen/14B")
    result = adapter.chat([Message(role="user", content="Hola")])
    assert result.content == "Hola"
    assert result.tool_calls is None

@patch("cybersec.infrastructure.adapters.gemini.time.sleep")
@patch("cybersec.infrastructure.adapters.gemini.genai")
def test_gemini_chat_retries_on_429_rate_limit(mock_genai, mock_sleep):
    from google.genai import errors as genai_errors
    mock_client = MagicMock()
    mock_genai.Client.return_value = mock_client
    mock_resp = MagicMock()
    mock_resp.text = "ok"
    mock_resp.function_calls = []
    rate_limit_err = genai_errors.ClientError(
        429, {"error": {"code": 429, "status": "RESOURCE_EXHAUSTED", "message": "Rate limit exceeded"}}
    )
    mock_client.models.generate_content.side_effect = [rate_limit_err, mock_resp]

    result = GeminiAdapter(api_key="fake").chat([Message(role="user", content="analiza")])

    assert mock_client.models.generate_content.call_count == 2
    assert mock_sleep.called
    assert result.content == "ok"


@patch("cybersec.infrastructure.adapters.gemini.time.sleep")
@patch("cybersec.infrastructure.adapters.gemini.genai")
def test_gemini_chat_raises_immediately_on_non_429_client_error(mock_genai, mock_sleep):
    from google.genai import errors as genai_errors
    mock_client = MagicMock()
    mock_genai.Client.return_value = mock_client
    bad_request_err = genai_errors.ClientError(
        400, {"error": {"code": 400, "status": "INVALID_ARGUMENT", "message": "Bad request"}}
    )
    mock_client.models.generate_content.side_effect = bad_request_err

    with pytest.raises(genai_errors.ClientError):
        GeminiAdapter(api_key="fake").chat([Message(role="user", content="analiza")])

    assert mock_client.models.generate_content.call_count == 1
    mock_sleep.assert_not_called()


@patch("cybersec.infrastructure.adapters.openai_compat.requests.post")
def test_openai_compat_sends_authorization_header_when_api_key_given(mock_post):
    mock_post.return_value = MagicMock(
        json=lambda: {"choices": [{"message": {"role": "assistant", "content": "Hola", "tool_calls": None}}]},
        raise_for_status=lambda: None,
    )
    adapter = OpenAICompatAdapter(base_url="http://localhost:8000", model="Qwen/14B", api_key="sk-test")
    adapter.chat([Message(role="user", content="Hola")])
    headers = mock_post.call_args.kwargs["headers"]
    assert headers["Authorization"] == "Bearer sk-test"

@patch("cybersec.infrastructure.adapters.openai_compat.requests.post")
def test_openai_compat_omits_authorization_header_without_api_key(mock_post):
    mock_post.return_value = MagicMock(
        json=lambda: {"choices": [{"message": {"role": "assistant", "content": "Hola", "tool_calls": None}}]},
        raise_for_status=lambda: None,
    )
    adapter = OpenAICompatAdapter(base_url="http://localhost:8000", model="Qwen/14B")
    adapter.chat([Message(role="user", content="Hola")])
    headers = mock_post.call_args.kwargs["headers"]
    assert "Authorization" not in headers

@patch("cybersec.infrastructure.adapters.openai_compat.requests.post")
def test_openai_compat_strips_trailing_v1_from_base_url(mock_post):
    mock_post.return_value = MagicMock(
        json=lambda: {"choices": [{"message": {"role": "assistant", "content": "Hola", "tool_calls": None}}]},
        raise_for_status=lambda: None,
    )
    adapter = OpenAICompatAdapter(base_url="https://openrouter.ai/api/v1", model="openai/gpt-4o")
    adapter.chat([Message(role="user", content="Hola")])
    url = mock_post.call_args.args[0] if mock_post.call_args.args else mock_post.call_args.kwargs.get("url")
    assert url == "https://openrouter.ai/api/v1/chat/completions"

@patch("cybersec.infrastructure.adapters.openai_compat.requests.post")
def test_openai_compat_raises_clear_error_when_response_has_no_choices(mock_post):
    mock_post.return_value = MagicMock(
        json=lambda: {"error": {"message": "Rate limit exceeded", "code": 429}},
        raise_for_status=lambda: None,
    )
    adapter = OpenAICompatAdapter(base_url="http://localhost:8000", model="Qwen/14B")
    with pytest.raises(RuntimeError, match="Rate limit exceeded"):
        adapter.chat([Message(role="user", content="Hola")])

@patch("cybersec.infrastructure.adapters.openai_compat.requests.post")
def test_openai_compat_returns_tool_call(mock_post):
    mock_post.return_value = MagicMock(
        json=lambda: {"choices": [{"message": {
            "role": "assistant", "content": None,
            "tool_calls": [{"function": {"name": "scan_ports", "arguments": '{"host": "localhost"}'}}]
        }}]},
        raise_for_status=lambda: None,
    )
    adapter = OpenAICompatAdapter(base_url="http://localhost:8000", model="Qwen/14B")
    result = adapter.chat([Message(role="user", content="escanea")], tools=[])
    assert result.tool_calls[0]["name"] == "scan_ports"
    assert result.tool_calls[0]["args"] == {"host": "localhost"}


@patch("cybersec.infrastructure.adapters.openai_compat.requests.post")
def test_openai_adapter_adds_tool_max_tokens_only_for_tool_requests(mock_post):
    def capture(**kwargs):
        return {"choices": [{"message": {
            "role": "assistant", "content": "ok",
            "tool_calls": None,
        }}]}

    mock_post.return_value = MagicMock(json=capture, raise_for_status=lambda: None)

    # Con tools + límite: se envía max_tokens
    adapter = OpenAICompatAdapter(
        base_url="http://localhost:8000", model="Qwen/14B", tool_call_max_tokens=256
    )
    tools = [{"name": "scan_ports", "description": "d", "parameters": {"host": {"type": "string"}}}]
    adapter.chat([Message(role="user", content="escanea")], tools=tools)
    sent_payload = mock_post.call_args.kwargs["json"]
    assert sent_payload.get("max_tokens") == 256

    # Sin tools (reporte final): no se envía max_tokens aunque haya límite
    mock_post.reset_mock()
    adapter.chat([Message(role="user", content="reporte final")], tools=None)
    sent_payload = mock_post.call_args.kwargs["json"]
    assert "max_tokens" not in sent_payload


@patch("cybersec.infrastructure.adapters.openai_compat.requests.post")
def test_openai_adapter_no_max_tokens_when_limit_not_configured(mock_post):
    mock_post.return_value = MagicMock(
        json=lambda: {"choices": [{"message": {
            "role": "assistant", "content": "ok",
            "tool_calls": None,
        }}]},
        raise_for_status=lambda: None,
    )
    adapter = OpenAICompatAdapter(base_url="http://localhost:8000", model="Qwen/14B")
    tools = [{"name": "scan_ports", "description": "d", "parameters": {"host": {"type": "string"}}}]
    adapter.chat([Message(role="user", content="escanea")], tools=tools)
    sent_payload = mock_post.call_args.kwargs["json"]
    assert "max_tokens" not in sent_payload


@patch("cybersec.infrastructure.adapters.openai_compat.requests.post")
def test_openai_adapter_preserves_finish_reason_length(mock_post):
    mock_post.return_value = MagicMock(
        json=lambda: {"choices": [{"message": {
            "role": "assistant", "content": "texto sin tool call",
            "tool_calls": None,
        }, "finish_reason": "length"}]},
        raise_for_status=lambda: None,
    )
    adapter = OpenAICompatAdapter(
        base_url="http://localhost:8000", model="Qwen/14B", tool_call_max_tokens=256
    )
    tools = [{"name": "scan_ports", "description": "d", "parameters": {"host": {"type": "string"}}}]
    result = adapter.chat([Message(role="user", content="escanea")], tools=tools)
    meta = result.provider_metadata or {}
    assert meta.get("finish_reason") == "length"
    assert result.tool_calls is None
    assert result.content == "texto sin tool call"


@patch("cybersec.infrastructure.adapters.openai_compat.requests.post")
def test_openai_pairs_tool_result_with_tool_call_id(mock_post):
    mock_post.return_value = MagicMock(
        json=lambda: {"choices": [{"message": {"role": "assistant", "content": "ok", "tool_calls": None}}]},
        raise_for_status=lambda: None,
    )
    messages = [
        Message(role="user", content="analiza"),
        Message(role="assistant", content="", tool_calls=[
            {"name": "request_evidence", "args": {"request": "lista", "reason": "ver"}}
        ]),
        Message(role="tool", content="", tool_results=[
            {"name": "request_evidence", "content": "evidencia"}
        ]),
    ]
    OpenAICompatAdapter(base_url="http://lfm3:8080/v1", model="lfm3").chat(messages)
    payload = mock_post.call_args.kwargs["json"]
    assistant = next(item for item in payload["messages"] if item.get("tool_calls"))
    tool_message = next(item for item in payload["messages"] if item["role"] == "tool")
    assert assistant["tool_calls"][0]["id"]
    assert tool_message["tool_call_id"] == assistant["tool_calls"][0]["id"]


@patch("cybersec.infrastructure.adapters.openai_compat.requests.post")
def test_openai_renders_unpaired_tool_result_as_user_text(mock_post):
    mock_post.return_value = MagicMock(
        json=lambda: {"choices": [{"message": {"role": "assistant", "content": "ok", "tool_calls": None}}]},
        raise_for_status=lambda: None,
    )
    messages = [
        Message(role="user", content="analiza"),
        Message(role="tool", content="", tool_results=[
            {"name": "scan_code_security", "content": "bandit ok"}
        ]),
    ]
    OpenAICompatAdapter(base_url="http://lfm3:8080/v1", model="lfm3").chat(messages)
    payload = mock_post.call_args.kwargs["json"]
    assert all(item["role"] != "tool" for item in payload["messages"])
    assert any(item["role"] == "user" and "bandit ok" in item["content"] for item in payload["messages"])


@patch("cybersec.infrastructure.adapters.openai_compat.requests.post")
def test_openai_sends_temperature_when_configured(mock_post):
    mock_post.return_value = MagicMock(
        json=lambda: {"choices": [{"message": {"role": "assistant", "content": "ok", "tool_calls": None}}]},
        raise_for_status=lambda: None,
    )
    OpenAICompatAdapter(base_url="http://lfm3:8080/v1", model="lfm3", temperature=0).chat(
        [Message(role="user", content="hola")]
    )
    assert mock_post.call_args.kwargs["json"]["temperature"] == 0


def test_gemini_omits_parameters_for_tools_without_arguments():
    """La API rechaza en algunas versiones un OBJECT con properties vacías."""
    from cybersec.infrastructure.adapters.gemini import _to_fn_declaration
    assert _to_fn_declaration({"name": "check_configs", "description": "x", "parameters": {}}).parameters is None
