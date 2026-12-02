"""Ataque didático de recuperação byte a byte por tempo, contra um oráculo LOCAL de brinquedo.

O atacante só enxerga `oracle(palpite) -> bool` e o tempo que a chamada leva.
Para cada posição, testa todos os candidatos: o que demorar mais é o que passou da
comparação e foi adiante, então é o byte correto.
"""

from __future__ import annotations

import random
import statistics
import time
from dataclasses import dataclass
from typing import Callable, Optional

Oracle = Callable[[bytes], bool]


@dataclass
class Step:
    position: int
    char: int
    margin_ns: float  # mediana do 1º colocado menos mediana do 2º


def recover_secret(
    oracle: Oracle,
    length: int,
    alphabet: bytes,
    reps: int = 120,
    seed: Optional[int] = None,
    on_step: Optional[Callable[[Step], None]] = None,
) -> bytes:
    rng = random.Random(seed)
    now = time.perf_counter_ns
    known = b""
    for pos in range(length):
        samples = {c: [] for c in alphabet}
        order = list(alphabet)
        padding = b"\x00" * (length - pos - 1)  # byte fora do alfabeto: nunca bate
        for _ in range(reps):
            rng.shuffle(order)  # embaralha a ordem a cada rodada para diluir deriva
            for c in order:
                guess = known + bytes([c]) + padding
                t0 = now()
                oracle(guess)
                samples[c].append(now() - t0)
        medians = sorted(((statistics.median(v), c) for c, v in samples.items()), reverse=True)
        best_median, best_char = medians[0]
        margin = best_median - medians[1][0]
        known += bytes([best_char])
        if on_step:
            on_step(Step(pos, best_char, margin))
    return known
