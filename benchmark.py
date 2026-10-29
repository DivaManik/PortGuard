"""Benchmark PortGuard (TCP Connect) vs Nmap -sT.

Menjalankan tiap tool N kali pada target & rentang port yang sama, lalu
menyimpan hasil per-run ke CSV dan mencetak ringkasan (waktu rata-rata,
akurasi terhadap ground truth).

Contoh:
    python benchmark.py --target 192.168.10.1 --runs 5
    python benchmark.py --nmap "D:\\nmap\\nmap.exe" --csv hasil_benchmark.csv

Angry IP Scanner diuji manual (GUI) -- catat hasilnya di CSV yang sama.
"""

import argparse
import csv
import re
import shutil
import statistics
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from core.scanner.models import ScanTarget  # noqa: E402
from core.scanner.tcp_connect import TCPConnectScanner  # noqa: E402

# Ground truth diisi lewat --open / --filtered. Bila keduanya tidak diberikan,
# akurasi tidak dihitung dan hanya waktu yang diukur. Hanya port yang ada di
# rentang scan yang dihitung (lihat main()).
GROUND_TRUTH_OPEN: set[int] | None = None
GROUND_TRUTH_FILTERED: set[int] | None = None

CSV_FIELDS = [
    "tool", "run", "duration_s", "open", "closed", "filtered",
    "open_ports", "filtered_ports", "tp_open", "fp_open", "fn_open",
    "filtered_correct",
]


def parse_range(spec: str) -> list[int]:
    start, _, end = spec.partition("-")
    return list(range(int(start), int(end or start) + 1))


def score(open_ports: set[int], filtered_ports: set[int]) -> dict:
    if GROUND_TRUTH_OPEN is None or GROUND_TRUTH_FILTERED is None:
        return {"tp_open": "", "fp_open": "", "fn_open": "", "filtered_correct": ""}
    return {
        "tp_open": len(open_ports & GROUND_TRUTH_OPEN),
        "fp_open": len(open_ports - GROUND_TRUTH_OPEN),
        "fn_open": len(GROUND_TRUTH_OPEN - open_ports),
        "filtered_correct": int(GROUND_TRUTH_FILTERED == filtered_ports),
    }


def row(tool, run, duration, open_p, closed_n, filtered_p, filtered_summarized=0) -> dict:
    return {
        "tool": tool,
        "run": run,
        "duration_s": f"{duration:.3f}",
        "open": len(open_p),
        "closed": closed_n,
        "filtered": len(filtered_p) + filtered_summarized,
        "open_ports": " ".join(map(str, sorted(open_p))),
        # Ringkas bila banyak (mis. semua port filtered) agar CSV terbaca
        "filtered_ports": (
            " ".join(map(str, sorted(filtered_p)))
            if len(filtered_p) <= 20 else f"({len(filtered_p)} ports)"
        ) + (f" (+{filtered_summarized} diringkas Nmap)" if filtered_summarized else ""),
        **score(open_p, filtered_p),
    }


def run_portguard(host, ports, timeout, threads, run, retries=1, fast_refusal=True):
    scanner = TCPConnectScanner(
        timeout=timeout, max_threads=threads, retries=retries,
        fast_refusal=fast_refusal,
    )
    target = ScanTarget(host=host, ports=ports, resolved_ip=host)
    res = scanner.scan(target)
    return row(
        "PortGuard", run, res.scan_duration,
        {r.port for r in res.open_ports},
        len(res.closed_ports),
        {r.port for r in res.filtered_ports},
    )


def run_nmap(nmap, host, port_spec, timeout, run):
    cmd = [
        nmap, "-sT", "-Pn", "-n", "-p", port_spec,
        "--max-rtt-timeout", f"{int(timeout * 1000)}ms",
        "--max-retries", "0", "-oG", "-", host,
    ]
    t0 = time.perf_counter()
    out = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout
    duration = time.perf_counter() - t0

    open_p, filtered_p, closed_n, filtered_summarized = set(), set(), 0, 0
    # Format grepable: "21/open/tcp//ftp///, 22/filtered/tcp//ssh///, ..."
    for m in re.finditer(r"(\d+)/(open|closed|filtered)/tcp", out):
        port, state = int(m.group(1)), m.group(2)
        if state == "open":
            open_p.add(port)
        elif state == "filtered":
            filtered_p.add(port)
        else:
            closed_n += 1
    # Nmap meringkas port MAYORITAS yang statusnya sama (bisa closed ATAU
    # filtered, bergantung host) jadi satu baris "Ignored State: X (N)" --
    # kedua kemungkinan harus ditangani, bukan cuma "closed", atau port
    # yang diringkas hilang sama sekali dari penghitungan. Nmap tidak
    # mencantumkan nomor port individual untuk state yang diringkas, hanya
    # jumlahnya -- disimpan terpisah dari filtered_p (yang berisi nomor
    # port pasti) agar tidak mencemari perbandingan dengan ground truth.
    ign = re.search(r"Ignored State: (closed|filtered) \((\d+)\)", out)
    if ign:
        if ign.group(1) == "closed":
            closed_n += int(ign.group(2))
        else:
            filtered_summarized = int(ign.group(2))
    return row("Nmap -sT", run, duration, open_p, closed_n, filtered_p, filtered_summarized)


def summarize(rows: list[dict]) -> None:
    print(f"\n{'Tool':<12}{'Avg (s)':>9}{'Min':>8}{'Max':>8}{'Stdev':>8}"
          f"{'TP':>4}{'FP':>4}{'FN':>4}{'Filt OK':>9}")
    for tool in dict.fromkeys(r["tool"] for r in rows):
        rs = [r for r in rows if r["tool"] == tool]
        d = [float(r["duration_s"]) for r in rs]
        sd = statistics.stdev(d) if len(d) > 1 else 0.0
        line = (f"{tool:<12}{statistics.mean(d):>9.3f}{min(d):>8.3f}"
                f"{max(d):>8.3f}{sd:>8.3f}")
        if rs[-1]["tp_open"] == "":
            print(line + f"{'-':>4}{'-':>4}{'-':>4}{'-':>9}")
        else:
            print(line + f"{rs[-1]['tp_open']:>4}{rs[-1]['fp_open']:>4}"
                  f"{rs[-1]['fn_open']:>4}"
                  f"{sum(r['filtered_correct'] for r in rs):>6}/{len(rs)}")


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawTextHelpFormatter)
    p.add_argument("--target", default="192.168.10.1")
    p.add_argument("--ports", default="1-1024")
    p.add_argument("--runs", type=int, default=5)
    p.add_argument("--timeout", type=float, default=1.0)
    p.add_argument("--threads", type=int, default=50)
    p.add_argument("--retries", type=int, default=1)
    p.add_argument("--no-fast-refusal", action="store_true",
                   help="matikan pengaturan SYN retransmission Windows (pembanding)")
    p.add_argument("--nmap", default=shutil.which("nmap") or r"D:\nmap\nmap.exe")
    p.add_argument("--csv", default="hasil_benchmark.csv")
    p.add_argument("--no-nmap", action="store_true")
    p.add_argument("--open", default=None,
                   help="Ground truth port OPEN, mis. 21,23,80 (tanpa ini akurasi tidak dihitung)")
    p.add_argument("--filtered", default=None,
                   help="Ground truth port FILTERED, mis. 22 (tanpa ini akurasi tidak dihitung)")
    a = p.parse_args()

    ports = parse_range(a.ports)
    global GROUND_TRUTH_OPEN, GROUND_TRUTH_FILTERED
    if a.open is not None:
        GROUND_TRUTH_OPEN = {int(x) for x in a.open.split(",") if x}
    if a.filtered is not None:
        GROUND_TRUTH_FILTERED = {int(x) for x in a.filtered.split(",") if x}
    in_range = set(ports)
    if GROUND_TRUTH_OPEN is not None:
        GROUND_TRUTH_OPEN &= in_range
    if GROUND_TRUTH_FILTERED is not None:
        GROUND_TRUTH_FILTERED &= in_range
    rows: list[dict] = []
    for i in range(1, a.runs + 1):
        print(f"[run {i}/{a.runs}] PortGuard ...", flush=True)
        rows.append(run_portguard(a.target, ports, a.timeout, a.threads, i, a.retries,
                                  not a.no_fast_refusal))
        if not a.no_nmap:
            print(f"[run {i}/{a.runs}] Nmap -sT ...", flush=True)
            rows.append(run_nmap(a.nmap, a.target, a.ports, a.timeout, i))

    with open(a.csv, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=CSV_FIELDS)
        w.writeheader()
        w.writerows(rows)

    summarize(rows)
    print(f"\nCSV tersimpan: {a.csv}")


if __name__ == "__main__":
    main()
