# tests/integration/test_yara.py
# © 2026 CYBERDUDEBIVASH Ecosystem (Bivash Kumar) – All Rights Reserved
# Integration Tests – YARA Scanning Engine

import pytest
import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "backend"))


@pytest.fixture
def temp_rule_file():
    rule_content = """
    rule TestRule {
        meta:
            description = "Test rule for CYBERDUDEBIVASH CI"
        strings:
            $text = "cyberdudebivash_test_string" nocase
        condition:
            $text
    }
    """
    with tempfile.NamedTemporaryFile(mode="w", delete=False, suffix=".yar") as f:
        f.write(rule_content)
        path = f.name
    yield path
    os.unlink(path)


@pytest.fixture
def malicious_sample(tmp_path):
    """Create a fake file containing a trigger string."""
    f = tmp_path / "sample.txt"
    f.write_text("This file contains cyberdudebivash_test_string for testing.")
    return str(f)


@pytest.fixture
def clean_sample(tmp_path):
    """Create a file with no matching strings."""
    f = tmp_path / "clean.txt"
    f.write_text("This is a completely clean file with no suspicious content.")
    return str(f)


def test_yara_import():
    try:
        import yara
        assert yara is not None
    except ImportError:
        pytest.skip("yara-python not installed")


def test_yara_rule_compilation(temp_rule_file):
    yara = pytest.importorskip("yara")
    rules = yara.compile(temp_rule_file)
    assert rules is not None


def test_yara_match_positive(temp_rule_file, malicious_sample):
    yara = pytest.importorskip("yara")
    rules = yara.compile(temp_rule_file)
    matches = rules.match(malicious_sample)
    assert len(matches) == 1
    assert matches[0].rule == "TestRule"


def test_yara_match_negative(temp_rule_file, clean_sample):
    yara = pytest.importorskip("yara")
    rules = yara.compile(temp_rule_file)
    matches = rules.match(clean_sample)
    assert len(matches) == 0


def test_mcp_yara_tool_file_not_found():
    os.environ.setdefault("DB_URL", "sqlite:///:memory:")
    from mcp_engine import MCPEngine
    mcp = MCPEngine()
    result = mcp.execute("yara_scan", {"file_path": "/nonexistent/path/file.exe", "rules_path": "rules/default.yar"})
    assert "error" in result


def test_mcp_yara_tool_match(temp_rule_file, malicious_sample):
    yara = pytest.importorskip("yara")
    os.environ.setdefault("DB_URL", "sqlite:///:memory:")
    from mcp_engine import MCPEngine
    mcp = MCPEngine()
    result = mcp.execute("yara_scan", {"file_path": malicious_sample, "rules_path": temp_rule_file})
    assert "match_count" in result
    assert result["match_count"] == 1
