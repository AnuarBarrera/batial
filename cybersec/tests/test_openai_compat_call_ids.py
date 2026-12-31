"""Cada llamada a herramienta necesita un id único en toda la conversación (Meta rechaza los repetidos)."""
from unittest.mock import MagicMock, patch

from cybersec.domain.llm_adapter import Message
from cybersec.infrastructure.adapters.openai_compat import OpenAICompatAdapter


def test_tool_call_ids_are_unique_across_rounds_and_match_their_results():
    messages = [Message(role="user", content="hola")]
    for size in (2, 3):
        messages.append(Message(role="assistant", content="", tool_calls=[{"name": "t", "args": {}}] * size))
        messages.append(Message(role="tool", content="", tool_results=[{"name": "t", "content": "x"}] * size))
    reply = MagicMock(status_code=200)
    reply.json.return_value = {"choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}]}
    with patch("cybersec.infrastructure.adapters.openai_compat.requests.post", return_value=reply) as post:
        OpenAICompatAdapter("http://x", "m").chat(messages)
    sent = post.call_args.kwargs["json"]["messages"]
    calls = [c["id"] for m in sent for c in m.get("tool_calls") or []]
    assert len(calls) == len(set(calls)) == 5
    assert [m["tool_call_id"] for m in sent if m["role"] == "tool"] == calls
