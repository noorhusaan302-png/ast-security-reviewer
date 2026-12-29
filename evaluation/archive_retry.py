"""Retry failed pinned scans using GitHub commit archives."""
import concurrent.futures
import json
from pathlib import Path
import subprocess
import tempfile
import time
import urllib.request

ROOT = Path(__file__).resolve().parent.parent
JOBS = [
    ("NationalSecurityAgency/ghidra", "c5dfd33d93f7368e8a8b569c18a5d33af834e4f8"),
    ("elastic/elasticsearch", "fe03a021f21ca2e45ed97f5685d4c0a52f13d4e8"),
    ("MisterBooo/LeetCodeAnimation", "a02ec09660df4a867fa419229e7056f19a6aa6b4"),
]
CLASSPATH = "/tmp/noor-ast-docker-classes:" + Path("/tmp/noor-ast-v3-cp").read_text().strip()

def run(job):
    name, revision = job
    started = time.monotonic()
    result = {"repo": name, "revision": revision, "source": "commit archive"}
    try:
        with tempfile.TemporaryDirectory(prefix="noor-archive-") as temp:
            archive = Path(temp) / "source.tar.gz"
            url = f"https://codeload.github.com/{name}/tar.gz/{revision}"
            with urllib.request.urlopen(url, timeout=240) as stream, archive.open("wb") as dest:
                while chunk := stream.read(1024 * 1024):
                    dest.write(chunk)
            subprocess.run(["tar", "-xzf", str(archive), "-C", temp], check=True, timeout=180)
            source = next(path for path in Path(temp).iterdir() if path.is_dir())
            files = sorted(source.rglob("*.java"))
            result.update(java_files=len(files), scanned=0, errors=0, findings=0, severity={})
            lines = []
            for i in range(0, len(files), 100):
                batch = subprocess.run(["java", "-Xmx768m", "-cp", CLASSPATH, "BatchScan",
                                        *map(str, files[i:i + 100])],
                                       capture_output=True, text=True, check=True, timeout=120)
                for line in batch.stdout.splitlines():
                    line = line.replace(str(source) + "/", "")
                    if line.startswith("RESULT\t"):
                        result["scanned"] += 1
                    elif line.startswith("ERROR\t"):
                        result["errors"] += 1
                        lines.append(line)
                    elif line.startswith("FINDING\t"):
                        result["findings"] += 1
                        level = line.split("\t")[3]
                        result["severity"][level] = result["severity"].get(level, 0) + 1
                        lines.append(line)
            output = ROOT / "evaluation" / "results_docker_iteration"
            (output / (name.replace("/", "__") + ".tsv")).write_text("\n".join(lines) + "\n")
    except Exception as exc:
        result["failure"] = str(exc)
    result["seconds"] = round(time.monotonic() - started, 2)
    output = ROOT / "evaluation" / "results_docker_iteration"
    (output / (name.replace("/", "__") + ".json")).write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result), flush=True)

with concurrent.futures.ThreadPoolExecutor(max_workers=3) as executor:
    list(executor.map(run, JOBS))
