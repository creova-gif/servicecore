"""Backward-compatible shim — the benchmark corpus lives in ``servicecore.benchmark``.

Kept so CI workflows and SARIF fixture materialization can keep importing
``evals.corpus``.
"""

from __future__ import annotations

from servicecore.benchmark import (
    BenchmarkSiteFixture,
    build_smb_benchmark_corpus,
)

__all__ = ["BenchmarkSiteFixture", "build_smb_benchmark_corpus"]
