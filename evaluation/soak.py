"""Sustained reliability and memory test against a running container.

    python3 evaluation/soak.py IMAGE MINUTES OUTPUT_DIR

Sends a mix of valid, replayed, forged, oversized and malformed deliveries from
several threads without restarting the service, and records:

  samples.csv  every 30 s: RSS, heap, CPU, throughput, latency percentiles, errors
  heap.csv     every 5 min: heap after a forced full collection, and native memory by area
  gc.log       the JVM's own collection log (heap before and after each collection)
  report.json  totals and the verdict

The test runs a derived image that adds a JDK (for jcmd) to IMAGE; the application
jar and the Java version line are the same.

Verdict, fixed before the run: memory is "stable" when, comparing the median of the
second quarter with the median of the last quarter, the post-full-GC heap grows by
less than 10 MiB and RSS by less than 30 MiB.
"""
import collections
import concurrent.futures
import csv
import hashlib
import hmac
import json
import re
import secrets
import statistics
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

JDK = "eclipse-temurin:21-jdk-alpine"
HEAP_LIMIT_MIB, RSS_LIMIT_MIB = 10, 30

image, minutes, out = sys.argv[1], float(sys.argv[2]), Path(sys.argv[3])
out.mkdir(parents=True, exist_ok=True)
secret = secrets.token_hex(32)
name = "ast-soak-" + secrets.token_hex(4)


def docker(*args, **kwargs):
    return subprocess.run(["docker", *args], capture_output=True, text=True, check=True, **kwargs).stdout.strip()


def jcmd(*args):
    return docker("exec", name, "jcmd", "1", *args)


def send(base, body, signature):
    request = urllib.request.Request(base + "/api/webhook/github", body, {
        "X-GitHub-Event": "pull_request", "X-Hub-Signature-256": signature})
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return response.status
    except urllib.error.HTTPError as error:
        return error.code
    except (urllib.error.URLError, ConnectionError, TimeoutError) as error:
        return "transport:" + type(getattr(error, "reason", error)).__name__


def sign(body):
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def source(number):
    """Source that exercises every default rule; size and identifiers vary with the number."""
    methods = "".join(
        f"void q{i}_{number}(java.sql.Statement s, String id) throws Exception {{ String q = \"SELECT \"; "
        f"for (int k = 0; k < 3; k++) {{ if (k > {i % 3}) q += id; }} s.execute(q); }}"
        for i in range(number % 40 + 1))
    others = (f"String password{number} = \"hunter{number}\"; "
              "void c(javax.servlet.http.HttpServletRequest r) throws Exception { "
              "String p = r.getParameter(\"p\"); Runtime.getRuntime().exec(\"ping \" + p); "
              "new java.io.File(\"/data/\" + p); javax.crypto.Cipher.getInstance(\"DES\"); }")
    return f"class T{number} {{ " + others + methods + " }"


def ready():
    base = "http://" + docker("port", name, "8080/tcp").splitlines()[0]
    for _ in range(90):
        try:
            urllib.request.urlopen(base + "/readyz", timeout=2)
            return base
        except OSError:
            time.sleep(1)
    raise SystemExit("service did not become ready")


def mib(text):
    for unit, factor in (("GiB", 1024), ("MiB", 1), ("KiB", 1 / 1024)):
        if text.endswith(unit):
            return float(text[:-3]) * factor
    return 0.0


def process_stats():
    cpu, usage = docker("stats", "--no-stream", "--format", "{{.CPUPerc}};{{.MemUsage}}", name).split(";")
    status = docker("exec", name, "cat", "/proc/1/status")
    rss = int(re.search(r"VmRSS:\s+(\d+)", status).group(1)) / 1024
    threads = int(re.search(r"Threads:\s+(\d+)", status).group(1))
    return {"cpu_percent": float(cpu.rstrip("%")), "container_mib": round(mib(usage.split("/")[0].strip()), 1),
            "rss_mib": round(rss, 1), "threads": threads}


def heap_used_mib():
    # G1 prints one total; the serial collector (used under this memory limit) prints one per generation
    used = re.findall(r"(?:generation|garbage-first heap)\s+total.*?used (\d+)K", jcmd("GC.heap_info"))
    if not used:
        raise RuntimeError("unrecognised GC.heap_info output")
    return round(sum(map(int, used)) / 1024, 1)


def after_full_gc():
    jcmd("GC.run")
    row = {"heap_after_full_gc_mib": heap_used_mib()}
    native = jcmd("VM.native_memory", "summary")
    for label, area in (("Total", "native_total_mib"), ("Class", "class_mib"), ("Metaspace", "metaspace_mib"),
                        ("Thread", "thread_mib"), ("Code", "code_mib"), ("GC", "gc_mib"),
                        ("Symbol", "symbol_mib"), ("Internal", "internal_mib")):
        match = re.search(label + r"(?::| \()\s*(?:reserved=\d+KB, )?committed=(\d+)KB", native)
        row[area] = round(int(match.group(1)) / 1024, 1) if match else ""
    return row


def percentile(values, q):
    return round(sorted(values)[min(len(values) - 1, int(len(values) * q))], 3) if values else ""


def append(path, row):
    new = not path.exists()
    with path.open("a", newline="") as stream:
        writer = csv.DictWriter(stream, list(row))
        if new:
            writer.writeheader()
        writer.writerow(row)


for stale in ("samples.csv", "heap.csv"):
    (out / stale).unlink(missing_ok=True)
tag = name + ":jdk"
docker("build", "-q", "-t", tag, "-", input=(
    f"FROM {JDK} AS jdk\nFROM {image}\nUSER root\nCOPY --from=jdk /opt/java/openjdk /opt/java/openjdk\nUSER 10001:10001\n"))
docker("run", "-d", "--name", name, "--read-only", "--tmpfs", "/tmp:exec", "--cap-drop", "ALL",
       "--security-opt", "no-new-privileges:true", "--memory", "768m", "--cpus", "2", "--pids-limit", "256",
       "-p", "127.0.0.1::8080", "-v", name + ":/var/lib/reviewer/replay", "-e", "GITHUB_WEBHOOK_SECRET=" + secret,
       "-e", "JAVA_TOOL_OPTIONS=-XX:MaxRAMPercentage=60 -XX:NativeMemoryTracking=summary -Xlog:gc:stdout:uptime,level",
       tag)
try:
    base = ready()
    counts, unexpected, latencies, window = collections.Counter(), [], [], []
    lock = threading.Lock()
    began = time.monotonic()
    deadline = began + minutes * 60
    serial = 0
    marker = json.dumps({"number": -1, "source_code": source(1)}).encode()
    assert send(base, marker, sign(marker)) == 200
    marked = time.monotonic()

    def worker():
        global serial
        while time.monotonic() < deadline:
            with lock:
                serial += 1
                number = serial
            kind = number % 20
            body = json.dumps({"number": 0, "path": f"T{number}.java", "source_code": source(number),
                               "nonce": name + str(number)}).encode()
            expected, signature = {200}, sign(body)
            if kind == 0:
                signature, expected = "sha256=" + "0" * 64, {401}
            elif kind == 1:
                body = marker
                # After the 10 minute retention window one more acceptance is documented behaviour.
                signature, expected = sign(body), {409} if time.monotonic() - marked < 540 else {200, 409}
            elif kind == 2:
                body = f"not json {number}".encode()
                signature, expected = sign(body), {400}
            elif kind == 3:
                body = b"x" * (1024 * 1024 + 1)
                signature, expected = sign(body), {413, "transport:BrokenPipeError", "transport:ConnectionResetError"}
            started = time.monotonic()
            status = send(base, body, signature)
            with lock:
                counts[status] += 1
                if status == 200:
                    latencies.append(time.monotonic() - started)
                    window.append(time.monotonic() - started)
                # 503 is the documented answer when all review permits are busy.
                if status not in expected | {503}:
                    unexpected.append((number, kind, status))
            time.sleep(0.5)  # stays below the replay store's 10,000 deliveries per 10 minutes

    heaps, samples, previous, next_gc = [], [], 0, began
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        futures = [pool.submit(worker) for _ in range(6)]
        tick = began
        while time.monotonic() < deadline:
            tick = min(tick + 30, deadline)
            time.sleep(max(0, tick - time.monotonic()))
            elapsed = round((time.monotonic() - began) / 60, 2)
            with lock:
                recent, window[:] = list(window), []
                total, busy, bad = sum(counts.values()), counts[503], len(unexpected)
            row = {"minute": elapsed, **process_stats(), "heap_used_mib": heap_used_mib(),
                   "requests": total, "requests_per_second": round((total - previous) / 30, 2),
                   "p50_s": percentile(recent, .5), "p95_s": percentile(recent, .95),
                   "p99_s": percentile(recent, .99), "busy_503": busy, "unexpected": bad}
            previous = total
            samples.append(row)
            append(out / "samples.csv", row)
            if time.monotonic() >= next_gc:
                next_gc += min(300, max(30, minutes * 60 / 8))
                heap = {"minute": elapsed, **after_full_gc()}
                heaps.append(heap)
                append(out / "heap.csv", heap)
        for future in futures:
            future.result()

    state = json.loads(docker("inspect", "-f", "{{json .State}}", name))

    def growth(rows, key):
        def median(low, high):
            values = [r[key] for r in rows if low * minutes <= r["minute"] <= high * minutes]
            return statistics.median(values) if values else None
        early, late = median(.25, .5), median(.75, 1.05)
        return None if early is None or late is None else round(late - early, 1)

    heap_growth, rss_growth = growth(heaps, "heap_after_full_gc_mib"), growth(samples, "rss_mib")
    stable = heap_growth is not None and rss_growth is not None \
        and heap_growth < HEAP_LIMIT_MIB and rss_growth < RSS_LIMIT_MIB
    report = {
        "minutes": minutes, "requests": sum(counts.values()),
        "requests_per_second": round(sum(counts.values()) / (minutes * 60), 2),
        "statuses": {str(k): v for k, v in sorted(counts.items(), key=str)},
        "unexpected": unexpected[:20], "unexpected_total": len(unexpected),
        "latency_seconds": {p: percentile(latencies, q) for p, q in (("p50", .5), ("p95", .95), ("p99", .99))},
        "rss_mib": {"first": samples[0]["rss_mib"], "max": max(r["rss_mib"] for r in samples),
                    "last": samples[-1]["rss_mib"], "growth_between_quarters": rss_growth},
        "heap_after_full_gc_mib": {"first": heaps[0]["heap_after_full_gc_mib"],
                                   "last": heaps[-1]["heap_after_full_gc_mib"],
                                   "growth_between_quarters": heap_growth},
        "cpu_percent_median": statistics.median(r["cpu_percent"] for r in samples),
        "memory_verdict": "stable" if stable else "growing or undetermined",
        "oom_killed": state["OOMKilled"], "running": state["Running"],
    }
    (out / "report.json").write_text(json.dumps(report, indent=1) + "\n")
    print(json.dumps(report, indent=1))
    if unexpected or state["OOMKilled"] or not state["Running"] or not stable:
        raise SystemExit(1)
finally:
    with (out / "gc.log").open("w") as log:
        logs = subprocess.run(["docker", "logs", name], capture_output=True, text=True).stdout
        log.writelines(line + "\n" for line in logs.splitlines() if "GC(" in line)
    for command in (["rm", "-f", name], ["volume", "rm", name], ["rmi", tag]):
        subprocess.run(["docker", *command], capture_output=True)
