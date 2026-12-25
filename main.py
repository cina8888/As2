"""Hospital security demo.

Examples:
    python main.py demo sqli --mode vulnerable
    python main.py demo sqli --mode secure
    python main.py demo sqli --mode secure --disable validation
    python main.py benchmark --chart
    python main.py log
"""
import argparse
import os

from benchmark import ATTACKS, run_benchmark
from database import reset_database
from security.audit_log import LOG_FILE
from security.authentication import clear_failures
from security.layers import LAYER_NAMES, Layers

RED, GREEN, BOLD, RESET = "\033[91m", "\033[92m", "\033[1m", "\033[0m"


def shorten(text, limit=110):
    text = " ".join(text.split())
    return text if len(text) <= limit else text[:limit - 3] + "..."


def show_output(result):
    """Print long output line by line, short output on one line."""
    lines = [line for line in result.output.splitlines() if line.strip()]
    if len(lines) <= 1:
        print(f"   Output  : {shorten(result.output)}")
        return
    print("   Output  :")
    for line in lines[-4:]:
        print(f"      {shorten(line)}")


def run_demo(attack, layers):
    print(f"\n{BOLD}=== {attack.TITLE} ==={RESET}")
    print(f"STRIDE : {attack.STRIDE}")
    enabled = [name for name in LAYER_NAMES if getattr(layers, name)]
    print(f"Layers : {', '.join(enabled) or 'NONE (vulnerable)'}")

    stopped = 0
    cases = attack.cases()
    for number, case in enumerate(cases, start=1):
        clear_failures()
        result = case.run(layers)
        print(f"\n{BOLD}{number}. {case.name}{RESET}")
        print(f"   Payload : {shorten(case.payload)}")
        if result.executed:
            print(f"   Executed: {shorten(result.executed, 170)}")
        show_output(result)
        if case.succeeded(result):
            print(f"   {RED}[ATTACK SUCCEEDED]{RESET}")
        else:
            stopped += 1
            reason = f"BLOCKED by {result.layer}" if result.layer else "NEUTRALISED, no effect"
            print(f"   {GREEN}[{reason}]{RESET}")
    print(f"\n{BOLD}Stopped {stopped} of {len(cases)} attacks{RESET}")


def show_log(count):
    if not LOG_FILE.exists():
        print("The audit log is empty. Run a demo first.")
        return
    for line in LOG_FILE.read_text(encoding="utf-8").splitlines()[-count:]:
        print(line)


def main():
    parser = argparse.ArgumentParser(description="Hospital security demo")
    commands = parser.add_subparsers(dest="command", required=True)

    demo = commands.add_parser("demo", help="run one attack")
    demo.add_argument("attack", choices=list(ATTACKS))
    demo.add_argument("--mode", choices=["vulnerable", "secure"], default="secure")
    demo.add_argument("--disable", nargs="+", choices=LAYER_NAMES, default=[],
                      help="turn off layers in secure mode")

    bench = commands.add_parser("benchmark", help="compare all layer configurations")
    bench.add_argument("--chart", action="store_true", help="also save a PNG chart")

    log = commands.add_parser("log", help="show the latest audit log entries")
    log.add_argument("--count", type=int, default=5)

    args = parser.parse_args()
    os.system("")  # enables colours in the Windows terminal

    if args.command == "log":
        show_log(args.count)
        return

    reset_database()
    if args.command == "benchmark":
        run_benchmark(args.chart)
    else:
        layers = (Layers.none() if args.mode == "vulnerable"
                  else Layers.without(*args.disable))
        run_demo(ATTACKS[args.attack], layers)


if __name__ == "__main__":
    main()
