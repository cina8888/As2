"""Measures how much each defence layer contributes (ablation study)."""
import csv
import statistics
import time

from attacks import brute_force, path_traversal, shell_injection, sql_injection
from attacks.common import ADMIN, DOCTOR
from database import BASE_DIR
from security.authentication import clear_failures
from security.layers import LAYER_NAMES, Layers
from services import login, ping_device, read_record

ATTACKS = {
    "sqli": sql_injection,
    "shell": shell_injection,
    "path": path_traversal,
    "brute": brute_force,
}
RESULTS_DIR = BASE_DIR / "results"
LOGIN_RUNS = 20
DOCTOR_2 = {"id": 3, "username": "doc2", "role": "doctor"}

# Normal requests that must keep working
LEGITIMATE = [
    lambda layers: login("admin", "admin123", layers),
    lambda layers: login("doc", "doctor123", layers),
    lambda layers: login("doc2", "doctor456", layers),
    lambda layers: login("nur", "nur123", layers),
    lambda layers: login("o'brien", "obrien123", layers),
    lambda layers: ping_device(ADMIN, "127.0.0.1", layers),
    lambda layers: ping_device(ADMIN, "localhost", layers),
    lambda layers: read_record(DOCTOR, "patient_1.txt", layers),
    lambda layers: read_record(DOCTOR, "patient_3.txt", layers),
    lambda layers: read_record(DOCTOR_2, "patient_2.txt", layers),
]


def configurations():
    configs = {"No defence": Layers.none()}
    for name in LAYER_NAMES:
        configs[f"Only {name}"] = Layers.only(name)
    for name in LAYER_NAMES:
        configs[f"All except {name}"] = Layers.without(name)
    configs["All layers"] = Layers()
    return configs


def median_login_ms(layers):
    times = []
    for _ in range(LOGIN_RUNS):
        start = time.perf_counter()
        login("admin", "admin123", layers)
        times.append((time.perf_counter() - start) * 1000)
    return statistics.median(times)


def measure(layers):
    row = {}
    stopped_total = case_total = 0
    for key, attack in ATTACKS.items():
        stopped = 0
        cases = attack.cases()
        for case in cases:
            clear_failures()  # each case starts with no locked accounts
            if not case.succeeded(case.run(layers)):
                stopped += 1
        row[key] = 100 * stopped / len(cases)
        stopped_total += stopped
        case_total += len(cases)
    row["total"] = 100 * stopped_total / case_total

    clear_failures()
    row["legit_rejected"] = sum(run(layers).status != "ALLOWED" for run in LEGITIMATE)
    row["login_ms"] = median_login_ms(layers)
    return row


def run_benchmark(chart=False):
    print(f"{'Configuration':<27}{'SQLi':>7}{'Shell':>7}{'Path':>7}{'Brute':>7}"
          f"{'TOTAL':>8}{'Legit rejected':>17}{'Login ms':>10}")
    rows = []
    for name, layers in configurations().items():
        row = {"configuration": name, **measure(layers)}
        rows.append(row)
        print(f"{name:<27}" + "".join(f"{row[key]:>6.0f}%" for key in ATTACKS)
              + f"{row['total']:>7.0f}%{row['legit_rejected']:>14}/{len(LEGITIMATE)}"
              + f"{row['login_ms']:>10.1f}")

    RESULTS_DIR.mkdir(exist_ok=True)
    csv_file = RESULTS_DIR / "benchmark.csv"
    with open(csv_file, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)
    print(f"\nPercentages show attacks stopped. Saved to {csv_file.relative_to(BASE_DIR)}")
    if chart:
        draw_chart(rows)


def draw_chart(rows):
    try:
        import matplotlib
        matplotlib.use("Agg")  # save to a file, no window needed
        import matplotlib.pyplot as plt
        from matplotlib.colors import LinearSegmentedColormap
    except ImportError:
        print("Chart skipped. Install matplotlib first: pip install matplotlib")
        return

    columns = list(ATTACKS) + ["total"]
    labels = [attack.TITLE for attack in ATTACKS.values()] + ["All attacks"]
    values = [[row[key] for key in columns] for row in rows]
    blues = LinearSegmentedColormap.from_list("blues", ["#eaf2fd", "#86b6ef", "#1c5cab"])

    figure, axes = plt.subplots(figsize=(9, 6))
    axes.pcolormesh(values, cmap=blues, vmin=0, vmax=100, edgecolors="white", linewidth=2)
    for y, line in enumerate(values):
        for x, value in enumerate(line):
            axes.text(x + 0.5, y + 0.5, f"{value:.0f}%", ha="center", va="center",
                      color="white" if value > 65 else "#222222")
    axes.set_xticks([x + 0.5 for x in range(len(labels))], labels)
    axes.set_yticks([y + 0.5 for y in range(len(rows))],
                    [row["configuration"].replace("_", " ") for row in rows])
    axes.invert_yaxis()
    axes.xaxis.tick_top()
    axes.tick_params(length=0)
    for side in axes.spines.values():
        side.set_visible(False)
    axes.set_title("Attacks stopped by each defence configuration", loc="left", pad=16)
    figure.tight_layout()
    chart_file = RESULTS_DIR / "benchmark.png"
    figure.savefig(chart_file, dpi=200)
    print(f"Chart saved to {chart_file.relative_to(BASE_DIR)}")
