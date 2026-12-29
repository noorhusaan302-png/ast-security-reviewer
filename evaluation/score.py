"""Labelled SQL-injection scoring.

    python3 evaluation/score.py owasp  BENCHMARK_DIR  CLASSPATH [--errors dev]
    python3 evaluation/score.py juliet JULIET_DIR     CLASSPATH

CLASSPATH must contain the analyzer and the compiled scanner. --scanner picks it:
ScanMethods (default, cross-file analyzer) or ScanRules (default CLI and webhook rules).

OWASP BenchmarkJava: one label per test file. The protocol fixes a split before
analyzer work: even-numbered cases are for development, odd-numbered cases are
held out and their errors are not listed.

NIST Juliet Java CWE-89: scored per flow. Each test case contributes its `bad`
flow (positive) and each `goodG2B*` / `goodB2G*` flow (negative). A flow is
reported when any lead falls in one of its methods, in any file of the case.
"""
import collections
import csv
import json
from pathlib import Path
import re
import subprocess
import sys


SCANNER = sys.argv[sys.argv.index("--scanner") + 1] if "--scanner" in sys.argv else "ScanMethods"


def scan(root, classpath):
    result = subprocess.run(["java", "-Xmx2g", "-cp", classpath, SCANNER, str(root)],
                            capture_output=True, text=True, check=True, timeout=1800)
    findings, scanned, errors = [], set(), []
    for line in result.stdout.splitlines():
        fields = line.split("\t")
        if fields[0] == "FINDING":
            findings.append((Path(fields[1]), fields[2], int(fields[3]), fields[4]))
        elif fields[0] == "RESULT":
            scanned.add(Path(fields[1]))
        elif fields[0] == "ERROR":
            errors.append((fields[1], fields[2]))
    seconds = float(re.search(r"seconds=([\d.]+)", result.stderr).group(1))
    return findings, scanned, errors, seconds


def matrix(pairs):
    """pairs: iterable of (label, reported)."""
    c = collections.Counter(pairs)
    tp, fp, fn, tn = c[True, True], c[False, True], c[True, False], c[False, False]
    ratio = lambda n, d: round(n / d, 4) if d else None
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": ratio(tp, tp + fp),
            "recall": ratio(tp, tp + fn), "f1": ratio(2 * tp, 2 * tp + fp + fn)}


def owasp(checkout, classpath, list_errors):
    with (checkout / "expectedresults-1.2.csv").open() as stream:
        labels = {row[0]: row[2].strip() == "true" for row in csv.reader(stream)
                  if len(row) >= 4 and row[1] == "sqli"}
    findings, scanned, errors, seconds = scan(checkout / "src/main/java", classpath)
    parsed = {p.stem for p in scanned} & labels.keys()
    assert parsed == labels.keys(), sorted(labels.keys() - parsed)[:5]
    leads = {p.stem for p, _, _, _ in findings} & labels.keys()
    high = {p.stem for p, _, _, c in findings if c == "HIGH"} & labels.keys()
    splits = {"development_even": [n for n in labels if int(n[-5:]) % 2 == 0],
              "held_out_odd": [n for n in labels if int(n[-5:]) % 2 == 1],
              "all": list(labels)}
    report = {"corpus": "OWASP BenchmarkJava SQLi, file level", "files": len(labels), "scan_seconds": seconds,
              "file_errors": len(errors)}
    for name, cases in splits.items():
        report[name] = {"all_leads": matrix((labels[n], n in leads) for n in cases),
                        "high_confidence_only": matrix((labels[n], n in high) for n in cases)}
    if list_errors:
        dev = splits["development_even"]
        report["development_false_positives"] = sorted(n for n in dev if n in leads and not labels[n])
        report["development_false_negatives"] = sorted(n for n in dev if n not in leads and labels[n])
    return report


FLOW = re.compile(r"^(bad|goodG2B\d*|goodB2G\d*)(Sink|_source|Source|_sink)?$")
CASE = re.compile(r"^(CWE89_.+?__.+?_\d+)(?:[a-z]|_bad|_base|_good\w*)?$")


def juliet(checkout, classpath):
    root = checkout / "Java/src"
    findings, scanned, errors, seconds = scan(root, classpath)
    flows = collections.defaultdict(set)   # case -> flow names declared in its files
    declaration = re.compile(r"\bvoid\s+(\w+)\s*\(|\b(?:String|StringBuilder)\s+(\w+)\s*\(")
    for path in (root / "testcases").rglob("CWE89_*.java"):
        match = CASE.match(path.stem)
        if not match:
            continue
        for names in declaration.findall(path.read_text(errors="replace")):
            flow = FLOW.match(names[0] or names[1])
            if flow:
                flows[match.group(1)].add(flow.group(1))
    reported = collections.defaultdict(set)
    high = collections.defaultdict(set)
    unattributed = 0
    for path, method, _, confidence in findings:
        match, flow = CASE.match(path.stem), FLOW.match(method)
        if not match:
            continue
        if not flow:
            unattributed += 1
            continue
        reported[match.group(1)].add(flow.group(1))
        if confidence == "HIGH":
            high[match.group(1)].add(flow.group(1))
    units = [(case, flow) for case, names in flows.items() for flow in names]
    pairs = lambda found: ((flow == "bad", flow in found[case]) for case, flow in units)
    return {"corpus": "NIST Juliet Java 1.3 CWE-89, flow level", "cases": len(flows), "flows": len(units),
            "scan_seconds": seconds, "file_errors": len(errors), "leads_outside_scored_methods": unattributed,
            "all_leads": matrix(pairs(reported)), "high_confidence_only": matrix(pairs(high))}


if __name__ == "__main__":
    mode, checkout, classpath = sys.argv[1], Path(sys.argv[2]).resolve(), sys.argv[3]
    if mode == "owasp":
        print(json.dumps(owasp(checkout, classpath, "--errors" in sys.argv), indent=1))
    elif mode == "juliet":
        print(json.dumps(juliet(checkout, classpath), indent=1))
    else:
        raise SystemExit(__doc__)
