"""Unit tests for SecurePy Security Rule Engine and detection rules."""

import pytest
from backend.engine.models.finding import Confidence, Severity
from backend.engine.rules import (
    BaseRule,
    RuleEngine,
    RuleRegistry,
    default_registry,
)


@pytest.fixture
def engine() -> RuleEngine:
    return RuleEngine()


# --- Registry and Engine Tests ---

def test_default_registry_contains_two_core_rules():
    """Verify registry initializes with the 2 core injection rules (Eval & SQLi)."""
    registry = RuleRegistry()
    rules = registry.get_all_rules()
    rule_ids = {r.rule_id for r in rules}
    assert len(rules) == 2
    assert rule_ids == {"SEC-R002", "SEC-R004"}


def test_custom_rule_registration(engine: RuleEngine):
    """Verify custom rules can be dynamically added to registry."""
    class CustomRule(BaseRule):
        rule_id = "CUSTOM-001"
        title = "Custom Test Rule"
        category = "Test"
        cwe_id = "CWE-000"
        default_severity = Severity.LOW
        default_confidence = Confidence.LOW

        def check(self, ir_mod, parsed=None):
            return [self.create_finding(line_number=1, description="Test", evidence="evidence", remediation="fix")]

    reg = RuleRegistry(load_defaults=False)
    reg.register(CustomRule())
    custom_engine = RuleEngine(registry=reg)

    findings = custom_engine.run_on_code("x = 1\n")
    assert len(findings) == 1
    assert findings[0].rule_id == "CUSTOM-001"


# --- Rule SEC-R002: Dangerous Functions (eval/exec) ---

def test_dangerous_eval_exec_vulnerable(engine: RuleEngine):
    """Dynamic eval/exec calls should be flagged with CRITICAL severity."""
    vulnerable_code = (
        "user_input = input()\n"
        "eval(user_input)\n"
        "exec('print(' + user_input + ')')\n"
    )
    findings = engine.run_on_code(vulnerable_code)
    eval_findings = [f for f in findings if f.rule_id == "SEC-R002"]

    assert len(eval_findings) == 2
    assert all(f.severity == Severity.CRITICAL for f in eval_findings)
    assert all(f.cwe_id == "CWE-95" for f in eval_findings)


def test_dangerous_eval_static_string(engine: RuleEngine):
    """Static literal eval should be flagged with lower severity."""
    code = "eval('1 + 1')\n"
    findings = engine.run_on_code(code)
    eval_findings = [f for f in findings if f.rule_id == "SEC-R002"]

    assert len(eval_findings) == 1
    assert eval_findings[0].severity == Severity.LOW


def test_safe_literal_eval(engine: RuleEngine):
    """ast.literal_eval is safe and should not trigger SEC-R002."""
    code = "import ast\nres = ast.literal_eval('[1, 2, 3]')\n"
    findings = engine.run_on_code(code)
    eval_findings = [f for f in findings if f.rule_id == "SEC-R002"]
    assert len(eval_findings) == 0


# --- Rule SEC-R004: SQL Injection ---

def test_sql_injection_dynamic_queries(engine: RuleEngine):
    """Direct concatenation and f-strings in SQL should trigger SEC-R004."""
    code = (
        "name = input()\n"
        "cursor.execute('SELECT * FROM users WHERE name = ' + name)\n"
        "cursor.execute(f'DELETE FROM accounts WHERE id = {name}')\n"
        "q = 'SELECT * FROM items WHERE id = ' + name\n"
        "cursor.execute(q)\n"
    )
    findings = engine.run_on_code(code)
    sql_findings = [f for f in findings if f.rule_id == "SEC-R004"]

    assert len(sql_findings) >= 2
    assert all(f.cwe_id == "CWE-89" for f in sql_findings)


def test_sql_injection_safe_parameterized_query(engine: RuleEngine):
    """Parameterized queries using ? or %s placeholders should be safe."""
    code = (
        "user_id = 42\n"
        "cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))\n"
    )
    findings = engine.run_on_code(code)
    sql_findings = [f for f in findings if f.rule_id == "SEC-R004"]
    assert len(sql_findings) == 0
