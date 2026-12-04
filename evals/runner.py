"""Backward-compatible shim — the benchmark runner lives in ``servicecore.benchmark``."""

from __future__ import annotations

from servicecore.benchmark import (
    BenchmarkResult,
    run_smb_benchmark,
)

__all__ = ["BenchmarkResult", "run_smb_benchmark"]
