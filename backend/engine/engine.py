"""Unified Static Analysis Engine for SecurePy.

Provides a simplified, one-call interface to execute the full static analysis
pipeline: AST parsing -> Intermediate Representation -> Security Rules ->
Taint Tracking -> Finding Aggregation & Scoring.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Optional

from backend.engine.aggregation import FindingAggregator
from backend.engine.analysis.ast_analyzer import ASTAnalyzer
from backend.engine.models.finding import Finding
from backend.engine.parser.python_parser import PythonParser
from backend.engine.rules.rule_engine import RuleEngine
from backend.engine.scoring import Scorer
from backend.engine.taint.taint_analyzer import TaintAnalyzer


class SecurePyEngine:
    """Simplified master interface for SecurePy security analysis."""

    def __init__(self) -> None:
        self.parser = PythonParser()
        self.analyzer = ASTAnalyzer()
        self.rule_engine = RuleEngine()
        self.taint_analyzer = TaintAnalyzer()
        self.aggregator = FindingAggregator()

    def scan(
        self, source_code: str, file_path: str = "snippet.py"
    ) -> dict[str, Any]:
        """Run full security analysis on a Python source code string.

        Args:
            source_code: The Python code text to inspect.
            file_path: Optional identifier or file path.

        Returns:
            Dictionary containing validity, errors, consolidated findings, and risk metrics.
        """
        # Step 1: Parse AST safely (zero code execution)
        parsed = self.parser.parse_code(source_code, file_path=file_path)
        if not parsed.is_valid:
            return {
                "is_valid": False,
                "error": parsed.error.to_dict() if parsed.error else None,
                "findings": [],
                "risk_score": 0,
                "summary": Scorer.get_summary([]),
            }

        # Step 2: Build Intermediate Representation (scopes & symbol table)
        ir_mod = self.analyzer.analyze_parsed_module(parsed)

        # Step 3: Run Pattern Rules & Taint Analysis
        rule_findings = self.rule_engine.run(ir_mod, parsed)
        taint_findings = self.taint_analyzer.analyze(ir_mod, parsed)

        # Step 4: Aggregate findings & compute dual severity/confidence score
        findings = self.aggregator.aggregate(rule_findings, taint_findings)
        summary = Scorer.get_summary(findings)

        return {
            "is_valid": True,
            "error": None,
            "findings": findings,
            "risk_score": summary["risk_score"],
            "summary": summary,
        }

    def scan_file(self, file_path: str | Path) -> dict[str, Any]:
        """Read a Python file from disk and execute the complete security scan."""
        path = Path(file_path)
        code = path.read_text(encoding="utf-8", errors="replace")
        return self.scan(code, file_path=str(path))
