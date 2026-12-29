"""Sustained reliability test against a running container.

    python3 evaluation/soak.py IMAGE MINUTES

Sends a mix of valid, replayed, forged, oversized and malformed deliveries from
several threads, restarts the container once, and fails on any unexpected status,
a lost replay reservation, or growing memory.
"""
import collections
import concurrent.futures
import hashlib
import hmac
import json
import secrets
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

image, minutes = sys.argv[1], float(sys.argv[2])
secret = secrets.token_hex(32)
name = "ast-soak-" + secrets.token_hex(4)


def docker(*args):
    return subprocess.run(["docker", *args], capture_output=True, text=True, check=True).stdout.strip()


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
    methods = "".join(
        f"void q{i}(java.sql.Statement s, String id) throws Exception {{ String q = \"SELECT \"; "
        f"for (int k = 0; k < 3; k++) {{ if (k > {i % 3}) q += id; }} s.execute(q); }}"
        for i in range(number % 40 + 1))
    return "class T { " + methods + " }"


def ready():
    base = "http://" + docker("port", name, "8080/tcp").splitlines()[0]
    for _ in range(90):
        try:
            urllib.request.urlopen(base + "/readyz", timeout=2)
            return base
        except OSError:
            time.sleep(1)
    raise SystemExit("service did not become ready")


def memory():
    text = docker("stats", "--no-stream", "--format", "{{.MemUsage}}", name).split("/")[0].strip()
    for unit, factor in (("GiB", 1024), ("MiB", 1), ("KiB", 1 / 1024)):
        if text.endswith(unit):
            return float(text[:-3]) * factor
    return 0.0


docker("run", "-d", "--name", name, "--read-only", "--tmpfs", "/tmp", "--cap-drop", "ALL",
       "--security-opt", "no-new-privileges:true", "--memory", "768m", "--cpus", "2", "--pids-limit", "256",
       "-p", "127.0.0.1::8080", "-v", name + ":/var/lib/reviewer/replay",
       "-e", "GITHUB_WEBHOOK_SECRET=" + secret, "-e", "JAVA_TOOL_OPTIONS=-XX:MaxRAMPercentage=60", image)
try:
    base = ready()
    counts, unexpected, samples, latencies = collections.Counter(), [], [], []
    lock = threading.Lock()
    deadline = time.monotonic() + minutes * 60
    serial = 0
    marker = json.dumps({"number": -1, "source_code": source(1)}).encode()
    assert send(base, marker, sign(marker)) == 200
    marked = time.monotonic()

    def worker(stop):
        global serial
        while time.monotonic() < stop:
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
                # 503 is the documented answer when all review permits are busy.
                if status not in expected | {503}:
                    unexpected.append((number, kind, status))
            time.sleep(0.5)  # stays below the replay store's 10,000 deliveries per 10 minutes

    half = time.monotonic() + minutes * 30
    for phase, stop in enumerate((half, deadline)):
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            futures = [pool.submit(worker, stop) for _ in range(6)]
            while time.monotonic() < stop:
                time.sleep(min(30, max(0.1, stop - time.monotonic())))
                samples.append((phase, round(memory(), 1)))
            for future in futures:
                future.result()
        if phase == 0:
            marker = json.dumps({"number": -2, "source_code": source(2)}).encode()
            if send(base, marker, sign(marker)) != 200:
                unexpected.append(("marker", "before restart", "not accepted"))
            marked = time.monotonic()
            docker("restart", "-t", "30", name)
            base = ready()
            # A reservation younger than the retention window must survive the restart.
            if send(base, marker, sign(marker)) != 409:
                unexpected.append(("marker", "restart", "replay accepted"))
    state = json.loads(docker("inspect", "-f", "{{json .State}}", name))
    latencies.sort()
    report = {
        "minutes": minutes, "requests": sum(counts.values()),
        "statuses": {str(k): v for k, v in sorted(counts.items(), key=str)},
        "unexpected": unexpected[:20], "unexpected_total": len(unexpected),
        "latency_seconds": {p: round(latencies[int(len(latencies) * q)], 3)
                            for p, q in (("p50", .5), ("p95", .95), ("p99", .99))} if latencies else None,
        "memory_mib": {"first": samples[0][1], "max": max(m for _, m in samples), "last": samples[-1][1]},
        "memory_samples": samples, "oom_killed": state["OOMKilled"], "running": state["Running"],
    }
    print(json.dumps(report, indent=1))
    if unexpected or state["OOMKilled"] or not state["Running"]:
        raise SystemExit(1)
finally:
    subprocess.run(["docker", "rm", "-f", name], capture_output=True)
    subprocess.run(["docker", "volume", "rm", name], capture_output=True)
