"""Funções-alvo: comparações de segredo, umas vulneráveis e outras seguras.

Todas têm a assinatura check(segredo, palpite) -> bool.
"""

from __future__ import annotations

import hmac
import time
from dataclasses import dataclass
from typing import Callable, Dict

CheckFn = Callable[[bytes, bytes], bool]


def _spin(ns: int) -> None:
    """Espera ocupada por `ns` nanossegundos (simula trabalho extra por byte)."""
    end = time.perf_counter_ns() + ns
    while time.perf_counter_ns() < end:
        pass


@dataclass(frozen=True)
class Target:
    name: str
    title: str
    expected: str  # "vulnerável" ou "seguro"
    check: CheckFn


def build_targets(amplify_ns: int = 2000) -> Dict[str, Target]:
    """Cria os alvos.

    `amplify_ns` é um atraso artificial, aplicado a cada byte correto no alvo `loop`.
    Ele existe só para o laboratório funcionar de forma confiável em Python: em código
    real (C, Rust, ...) o vazamento por byte é de nanossegundos e exige muito mais
    amostras, mas o princípio é exatamente o mesmo.
    """

    def loop_early_exit(secret: bytes, guess: bytes) -> bool:
        # VULNERÁVEL: retorna no primeiro byte diferente.
        if len(secret) != len(guess):
            return False
        for a, b in zip(secret, guess):
            if a != b:
                return False
            if amplify_ns:
                _spin(amplify_ns)
        return True

    def bytes_eq(secret: bytes, guess: bytes) -> bool:
        # Teoricamente vazável (memcmp sai cedo), mas o vazamento é minúsculo.
        return secret == guess

    def xor_accumulate(secret: bytes, guess: bytes) -> bool:
        # SEGURO: percorre sempre todos os bytes e só decide no final.
        if len(secret) != len(guess):
            return False
        diff = 0
        for a, b in zip(secret, guess):
            diff |= a ^ b
        return diff == 0

    def hmac_digest(secret: bytes, guess: bytes) -> bool:
        # SEGURO: comparação em tempo constante da biblioteca padrão.
        return hmac.compare_digest(secret, guess)

    items = [
        Target("loop", "loop Python com saída antecipada (early exit)", "vulnerável", loop_early_exit),
        Target("bytes_eq", "operador == em bytes (memcmp do CPython)", "vazamento minúsculo", bytes_eq),
        Target("xor", "acumulador XOR sobre todos os bytes", "seguro", xor_accumulate),
        Target("hmac", "hmac.compare_digest", "seguro", hmac_digest),
    ]
    return {t.name: t for t in items}
