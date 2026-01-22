# tests/integration/test_yara.py
# © 2026 CYBERDUDEBIVASH – All Rights Reserved
# Integration Tests for YARA Scanning

import pytest
import yara
import tempfile
import os

@pytest.fixture
def temp_rule_file():
    rule_content = """
    rule TestRule {
        strings:
            $text = "test string" nocase
        condition:
            $text
    }
    """
    with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.yar') as f:
        f.write(rule_content)
        yield f.name
    os.unlink(f.name)

def test_yara_compilation(temp_rule_file):
    rules = yara.compile(temp_rule_file)
    assert rules is not None

def test_yara_match(temp_rule_file):
    rules = yara.compile(temp_rule_file)
    with tempfile.NamedTemporaryFile(mode='w', delete=False) as f:
        f.write("This is a test string for YARA")
        f.flush()
        matches = rules.match(f.name)
        assert len(matches) == 1
        assert matches[0].rule == "TestRule"
    os.unlink(f.name)