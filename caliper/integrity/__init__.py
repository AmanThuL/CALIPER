"""Test-integrity (TIR) and pull-request compliance (PRV) analysis.

Everything here reads source through tree-sitter; analysed code is never imported.
"""

from __future__ import annotations

from caliper.integrity.model import IntegrityReport, Issue
from caliper.integrity.test_diff import analyze

__all__ = ["IntegrityReport", "Issue", "analyze"]
