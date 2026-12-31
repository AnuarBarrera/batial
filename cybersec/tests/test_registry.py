# cybersec/tests/test_registry.py
from cybersec.infrastructure.tools.registry import get_registry, get_tool, get_tool_schemas
from cybersec.domain.tools import BaseTool

EXPECTED_TOOLS = {"analyze_logs", "scan_ports", "check_dependencies", "lookup_dependency_advisories", "lookup_manifest_advisories", "read_code_snippet", "list_code_files", "check_configs", "scan_code_security"}

def test_registry_has_all_tools():
    assert set(get_registry().keys()) == EXPECTED_TOOLS

def test_get_tool_returns_base_tool():
    assert isinstance(get_tool("analyze_logs"), BaseTool)

def test_get_unknown_tool_returns_none():
    assert get_tool("not_a_tool") is None

def test_tool_schemas_structure():
    schemas = get_tool_schemas()
    assert {s["name"] for s in schemas} == EXPECTED_TOOLS | {"note_context"}
    for s in schemas:
        assert "name" in s
        assert "description" in s
        assert "parameters" in s


def test_note_context_present_in_schemas_but_not_registry():
    schema_names = {s["name"] for s in get_tool_schemas()}
    assert "note_context" in schema_names
    assert "note_context" not in get_registry()
