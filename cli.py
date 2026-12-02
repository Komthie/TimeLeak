"""Interface de linha de comando do TimeLeak Lab."""

from __future__ import annotations

import argparse
import json
import secrets
from typing import Dict

from .attack import Step, recover_secret
from .detector import LEAK, NO_EVIDENCE, PROBABLE, LeakReport, detect_leak
from .targets import Target, build_targets

ALPHABET = b"abcdefghijklmnopqrstuvwxyz0123456789"

LABELS = {
    NO_EVIDENCE: "sem evidência de vazamento (|t| < 4,5)",
    PROBABLE: "PROVÁVEL vazamento (|t| >= 4,5)",
    LEAK: "VAZAMENTO (|t| >= 10)",
}


def _us(ns: float) -> str:
    return f"{ns / 1000:.2f} µs"


def _make_secret(args: argparse.Namespace) -> bytes:
    if getattr(args, "secret", None):
        return args.secret.encode()
    return bytes(secrets.choice(ALPHABET) for _ in range(args.length))


def _print_report(target: Target, report: LeakReport, secret_len: int) -> None:
    print(f"Alvo ........ {target.name}  ({target.title})")
    print(f"Segredo ..... {secret_len} bytes")
    print(f"Amostras .... {report.samples_per_class} por classe")
    print(f"t bruto ..... {report.t_raw:.1f}")
    print(f"t máximo .... {report.t_max:.1f}  (corte no percentil {report.best_crop * 100:.0f})")
    print(f"Mediana ..... fixa {_us(report.median_fixed_ns)} | aleatória {_us(report.median_random_ns)}")
    print(f"Veredito .... {LABELS[report.verdict]}")


def cmd_list(args: argparse.Namespace) -> int:
    for t in build_targets(args.amplify_ns).values():
        print(f"{t.name:<9} {t.expected:<20} {t.title}")
    return 0


def cmd_detect(args: argparse.Namespace) -> int:
    target = build_targets(args.amplify_ns)[args.target]
    secret = _make_secret(args)
    report = detect_leak(target.check, secret, samples=args.samples, seed=args.seed)
    if args.json:
        print(json.dumps({"target": target.name, **report.to_dict()}, indent=2))
    else:
        _print_report(target, report, len(secret))
    if args.plot:
        from .plot import plot_histogram

        plot_histogram(report, args.plot, title=target.name)
        print(f"Histograma salvo em {args.plot}")
    return 1 if report.leaks else 0  # útil em CI: falha se detectar vazamento


def _run_attack(target: Target, args: argparse.Namespace) -> bool:
    secret = _make_secret(args)

    def oracle(guess: bytes) -> bool:  # o atacante só tem acesso a isto
        return target.check(secret, guess)

    def show(step: Step) -> None:
        print(f"  posição {step.position + 1}/{len(secret)}: '{chr(step.char)}'  (margem {_us(step.margin_ns)})")

    print(f"Atacando '{target.name}' (segredo de {len(secret)} bytes, {args.reps} repetições por candidato)")
    recovered = recover_secret(oracle, len(secret), ALPHABET, reps=args.reps, seed=args.seed, on_step=show)
    ok = oracle(recovered)
    print(f"Recuperado .. {recovered.decode(errors='replace')}")
    print(f"Segredo real  {secret.decode()}")
    print("Resultado ... " + ("SEGREDO RECUPERADO só medindo tempo!" if ok else "falhou (o tempo não carrega informação útil)"))
    return ok


def cmd_attack(args: argparse.Namespace) -> int:
    target = build_targets(args.amplify_ns)[args.target]
    return 0 if _run_attack(target, args) else 1


def cmd_demo(args: argparse.Namespace) -> int:
    targets: Dict[str, Target] = build_targets(args.amplify_ns)
    print("=== Parte 1: detecção estatística de vazamento ===\n")
    print(f"{'alvo':<10}{'|t| máx':>10}  {'mediana fixa':>14}  {'mediana aleat.':>15}  veredito")
    for t in targets.values():
        r = detect_leak(t.check, _make_secret(args), samples=args.samples, seed=args.seed)
        print(f"{t.name:<10}{abs(r.t_max):>10.1f}  {_us(r.median_fixed_ns):>14}  {_us(r.median_random_ns):>15}  {LABELS[r.verdict]}")

    print("\n=== Parte 2: ataque de recuperação por tempo ===\n")
    for name in ("loop", "hmac"):
        _run_attack(targets[name], args)
        print()
    return 0


def build_parser() -> argparse.ArgumentParser:
    names = list(build_targets())
    p = argparse.ArgumentParser(prog="timeleak", description="Laboratório didático de vazamento de tempo (timing side-channel).")
    sub = p.add_subparsers(dest="command", required=True)

    def common(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--amplify-ns", type=int, default=2000, help="atraso artificial por byte correto no alvo 'loop' (padrão: 2000)")
        sp.add_argument("--seed", type=int, default=None, help="semente do embaralhamento (reprodutibilidade)")
        sp.add_argument("--length", type=int, default=8, help="tamanho do segredo aleatório (padrão: 8)")
        sp.add_argument("--secret", default=None, help="segredo fixo (ASCII); padrão: aleatório")

    sp = sub.add_parser("list", help="lista os alvos disponíveis")
    sp.add_argument("--amplify-ns", type=int, default=2000)
    sp.set_defaults(func=cmd_list)

    sp = sub.add_parser("detect", help="detecta vazamento de tempo em um alvo")
    sp.add_argument("target", choices=names)
    sp.add_argument("--samples", type=int, default=20000, help="amostras por classe (padrão: 20000)")
    sp.add_argument("--json", action="store_true", help="saída em JSON")
    sp.add_argument("--plot", metavar="ARQ.png", help="salva histograma (requer matplotlib)")
    common(sp)
    sp.set_defaults(func=cmd_detect)

    sp = sub.add_parser("attack", help="recupera o segredo byte a byte medindo tempo")
    sp.add_argument("target", nargs="?", default="loop", choices=names)
    sp.add_argument("--reps", type=int, default=120, help="repetições por candidato (padrão: 120)")
    common(sp)
    sp.set_defaults(func=cmd_attack)

    sp = sub.add_parser("demo", help="roda detecção em todos os alvos e o ataque contra 'loop' e 'hmac'")
    sp.add_argument("--samples", type=int, default=10000)
    sp.add_argument("--reps", type=int, default=120)
    common(sp)
    sp.set_defaults(func=cmd_demo)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)
