"""Detector de vazamento de tempo no estilo dudect (Reparaz, Balasch e Verbauwhede, 2017).

Ideia: medir o tempo da função para duas classes de entrada e testar, com um teste t de
Welch, se as duas distribuições de tempo são diferentes. Se forem, o tempo depende dos
dados secretos, ou seja, há vazamento.

  classe 0 ("fixa"):      o próprio segredo (todos os bytes batem)
  classe 1 ("aleatória"): bytes aleatórios do mesmo tamanho (erra logo no começo)
"""

from __future__ import annotations

import gc
import random
import statistics
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional

from .stats import percentile, welch_t

CheckFn = Callable[[bytes, bytes], bool]

T_PROBABLE = 4.5   # limiares usados pelo dudect
T_DEFINITE = 10.0
CROP_QUANTILES = (1.0, 0.99, 0.95, 0.90, 0.80)

NO_EVIDENCE = "SEM_EVIDENCIA"
PROBABLE = "PROVAVEL_VAZAMENTO"
LEAK = "VAZAMENTO"


def _finite(x: float) -> float:
    return max(min(x, 1e9), -1e9)


@dataclass
class LeakReport:
    samples_per_class: int
    t_raw: float
    t_max: float
    best_crop: float
    median_fixed_ns: float
    median_random_ns: float
    verdict: str
    fixed_ns: List[int] = field(repr=False, default_factory=list)
    random_ns: List[int] = field(repr=False, default_factory=list)

    @property
    def leaks(self) -> bool:
        return self.verdict != NO_EVIDENCE

    def to_dict(self) -> Dict[str, object]:
        return {
            "samples_per_class": self.samples_per_class,
            "t_raw": _finite(self.t_raw),
            "t_max": _finite(self.t_max),
            "best_crop": self.best_crop,
            "median_fixed_ns": self.median_fixed_ns,
            "median_random_ns": self.median_random_ns,
            "verdict": self.verdict,
        }


def detect_leak(
    check: CheckFn,
    secret: bytes,
    samples: int = 20000,
    warmup: int = 2000,
    seed: Optional[int] = None,
) -> LeakReport:
    """Testa se `check(secret, palpite)` leva tempos diferentes conforme o palpite."""
    n = len(secret)
    if n == 0:
        raise ValueError("o segredo não pode ser vazio")

    rng = random.Random(seed)

    # Classes embaralhadas: evita que deriva de CPU/temperatura vire "diferença entre classes".
    classes = [0] * samples + [1] * samples
    rng.shuffle(classes)

    # Entradas preparadas ANTES de medir. A classe fixa usa CÓPIAS distintas do segredo:
    # se passássemos o mesmo objeto, o CPython tem um atalho de identidade no ==
    # e criaria um "vazamento" que é só artefato da medição.
    inputs = [
        bytes(bytearray(secret)) if c == 0 else rng.getrandbits(8 * n).to_bytes(n, "big")
        for c in classes
    ]

    timings = [0] * len(inputs)
    now = time.perf_counter_ns
    gc_was_enabled = gc.isenabled()
    gc.disable()  # pausas do coletor de lixo são ruído puro
    try:
        for guess in inputs[: min(warmup, len(inputs))]:
            check(secret, guess)
        for i, guess in enumerate(inputs):
            t0 = now()
            check(secret, guess)
            timings[i] = now() - t0
    finally:
        if gc_was_enabled:
            gc.enable()

    fixed = [t for t, c in zip(timings, classes) if c == 0]
    rand = [t for t, c in zip(timings, classes) if c == 1]

    # Como no dudect, também testamos com "cortes" que descartam as maiores medições
    # (outliers causados pelo SO) e ficamos com o maior |t|.
    pooled = sorted(timings)
    t_raw = welch_t(fixed, rand)
    best_t, best_q = t_raw, 1.0
    for q in CROP_QUANTILES[1:]:
        thr = percentile(pooled, q)
        t = welch_t([x for x in fixed if x <= thr], [x for x in rand if x <= thr])
        if abs(t) > abs(best_t):
            best_t, best_q = t, q

    if abs(best_t) >= T_DEFINITE:
        verdict = LEAK
    elif abs(best_t) >= T_PROBABLE:
        verdict = PROBABLE
    else:
        verdict = NO_EVIDENCE

    return LeakReport(
        samples_per_class=samples,
        t_raw=t_raw,
        t_max=best_t,
        best_crop=best_q,
        median_fixed_ns=statistics.median(fixed),
        median_random_ns=statistics.median(rand),
        verdict=verdict,
        fixed_ns=fixed,
        random_ns=rand,
    )
