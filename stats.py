"""Estatística mínima (só biblioteca padrão) usada na detecção de vazamento."""

from __future__ import annotations

import math
import statistics
from typing import Sequence


def welch_t(a: Sequence[float], b: Sequence[float]) -> float:
    """Estatística t de Welch para duas amostras com variâncias possivelmente diferentes.

    t = (média_a - média_b) / sqrt(var_a/n_a + var_b/n_b)

    Quanto maior |t|, mais improvável que as duas amostras venham da mesma distribuição.
    """
    if len(a) < 2 or len(b) < 2:
        return 0.0
    ma, mb = statistics.fmean(a), statistics.fmean(b)
    va, vb = statistics.variance(a, ma), statistics.variance(b, mb)
    denom = math.sqrt(va / len(a) + vb / len(b))
    if denom == 0.0:
        return 0.0 if ma == mb else math.copysign(math.inf, ma - mb)
    return (ma - mb) / denom


def percentile(sorted_values: Sequence[float], q: float) -> float:
    """Percentil por interpolação linear. `sorted_values` precisa estar ordenado; 0 <= q <= 1."""
    if not sorted_values:
        raise ValueError("lista vazia")
    if not 0.0 <= q <= 1.0:
        raise ValueError("q deve estar entre 0 e 1")
    pos = (len(sorted_values) - 1) * q
    lo, hi = math.floor(pos), math.ceil(pos)
    if lo == hi:
        return float(sorted_values[lo])
    return sorted_values[lo] * (hi - pos) + sorted_values[hi] * (pos - lo)
