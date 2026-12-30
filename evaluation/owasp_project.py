"""File-level OWASP SQL scoring for the bounded project index."""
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
start = time.monotonic()
result = subprocess.run(["java", "-Xmx2g", "-cp", classpath, "ProjectBatchScan",
                         str(checkout / "src/main/java")], capture_output=True, text=True, check=True, timeout=300)
seen, found, errors = set(), set(), set()
for line in result.stdout.splitlines():
    fields = line.split("\t")
    if len(fields) < 2: continue
    name = Path(fields[1]).stem
    if name not in labels: continue
    if fields[0] == "RESULT": seen.add(name)
    elif fields[0] == "ERROR": errors.add(name)
    elif fields[0] == "FINDING" and fields[4] == "SQL_INJECTION_RISK": found.add(name)
assert labels.keys() == seen | errors and not seen & errors
found &= seen
tp = sum(labels[n] for n in found)
fp = len(found) - tp
fn = sum(labels[n] for n in seen - found)
tn = len(seen - found) - fn
print(json.dumps({"revision": subprocess.check_output(["git", "-C", str(checkout), "rev-parse", "HEAD"], text=True).strip(),
 "files": len(labels), "parsed": len(seen), "errors": sorted(errors), "true_positive": tp,
 "false_positive": fp, "false_negative": fn, "true_negative": tn, "precision": tp/(tp+fp),
 "recall": tp/(tp+fn), "f1": 2*tp/(2*tp+fp+fn), "seconds": round(time.monotonic()-start, 2),
 "index_diagnostics": result.stderr.strip()}, indent=2))
