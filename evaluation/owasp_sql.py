"""Static-only file-level evaluation against the published OWASP SQL labels."""
import csv
import json
from pathlib import Path
import subprocess
import sys
import time

checkout = Path(sys.argv[1])
classpath = sys.argv[2]
labels = {}
with (checkout / "expectedresults-1.2.csv").open() as stream:
    for row in csv.reader(stream):
        if len(row) >= 4 and row[1] == "sqli":
            labels[row[0]] = row[2].strip() == "true"
files = {p.stem: p for p in (checkout / "src/main/java").rglob("BenchmarkTest*.java")}
assert labels and labels.keys() <= files.keys()
seen, findings, errors = set(), set(), set()
names = sorted(labels)
started = time.monotonic()
for i in range(0, len(names), 100):
    output = subprocess.check_output(["java", "-Xmx512m", "-cp", classpath, "BatchScan",
                                     *(str(files[n]) for n in names[i:i+100])], text=True, timeout=120)
    for line in output.splitlines():
        fields = line.split("\t")
        name = Path(fields[1]).stem
        if fields[0] == "ERROR":
            errors.add(name)
        elif fields[0] == "RESULT":
            seen.add(name)
        elif fields[0] == "FINDING" and fields[4] == "SQL_INJECTION_RISK":
            findings.add(name)
assert not seen & errors and set(labels) == seen | errors
tp = sum(labels[n] for n in seen & findings)
fp = len(seen & findings) - tp
fn = sum(labels[n] for n in seen - findings)
tn = len(seen - findings) - fn
ratio = lambda n, d: n / d if d else None
print(json.dumps(dict(revision=subprocess.check_output(
    ["git", "-C", str(checkout), "rev-parse", "HEAD"], text=True).strip(),
    files=len(labels), parsed=len(seen), errors=sorted(errors),
    true_positive=tp, false_positive=fp, false_negative=fn, true_negative=tn,
    precision=ratio(tp, tp+fp), recall=ratio(tp, tp+fn), f1=ratio(2*tp, 2*tp+fp+fn),
    elapsed_seconds=round(time.monotonic()-started, 2)), indent=2))
