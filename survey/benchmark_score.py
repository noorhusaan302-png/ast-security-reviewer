"""Score the scanner against the OWASP Benchmark answer key.

Usage:
  python3 survey/benchmark_score.py <scan-output.txt> <expectedresults.csv> [options]

  --category LIST   comma separated benchmark categories to score (default: every category a rule exists for)
  --split NAME      all (default), dev or heldout. The benchmark is cut once into a development part
                    (30% of each category, picked with a fixed seed) and a held-out part (the other 70%).
                    Rules were designed while looking only at the development part.
  --seed N          seed for the split (default 2026)
  --json FILE       also write the numbers as JSON
  --label TEXT      heading for the table (for example "before" or "after")
  --list-split      print the test names of the chosen split, one per line, and exit
                    (the scan output argument is ignored, pass - for it)

The benchmark marks every test case as a real vulnerability or a safe look-alike, and gives it
one category. A test case counts as "flagged" if the scanner reported the rule for that category
anywhere in its file. Findings of other rules in the same file are ignored, the same way the
benchmark's own scorecard works.

  TPR (detection rate)   = caught / real cases
  FPR (false alarm rate) = wrongly flagged / safe cases
  Benchmark score        = TPR - FPR   (0 is what guessing gets, 100% is perfect)
"""
import csv
import json
import random
import re
import sys

# benchmark category -> the rule that is supposed to catch it
RULE_FOR_CATEGORY = {
    "sqli": "SQL_INJECTION_RISK",
    "cmdi": "COMMAND_INJECTION",
    "pathtraver": "PATH_TRAVERSAL",
    "crypto": "WEAK_CRYPTO",
    "hash": "WEAK_HASH",
    "weakrand": "WEAK_RANDOM",
}

DEV_FRACTION = 0.30


def read_key(path):
    """Returns {test name: (category, is a real vulnerability)}."""
    cases = {}
    with open(path, newline="", encoding="utf-8") as f:
        for row in csv.reader(f):
            if not row or row[0].startswith("#") or len(row) < 3:
                continue
            cases[row[0].strip()] = (row[1].strip(), row[2].strip().lower() == "true")
    return cases


def dev_names(cases, seed):
    """The development part: a seeded 30% of the test cases of every category."""
    by_category = {}
    for name, (category, _) in cases.items():
        by_category.setdefault(category, []).append(name)
    dev = set()
    for category in sorted(by_category):
        names = sorted(by_category[category])
        random.Random(f"{seed}:{category}").shuffle(names)
        dev.update(names[: round(len(names) * DEV_FRACTION)])
    return dev


def read_flags(path):
    """Returns {rule: set of test names in whose file the rule fired}."""
    flagged = {}
    pattern = re.compile(r"(BenchmarkTest\d+)\.java:\d+\s+\[([A-Z_]+)\]")
    for line in open(path, encoding="utf-8", errors="replace"):
        match = pattern.search(line)
        if match:
            flagged.setdefault(match.group(2), set()).add(match.group(1))
    return flagged


def score(cases, flagged, category, keep):
    rule = RULE_FOR_CATEGORY[category]
    hits = flagged.get(rule, set())
    tp = fp = fn = tn = 0
    for name, (cat, real) in cases.items():
        if cat != category or name not in keep:
            continue
        hit = name in hits
        if real and hit:
            tp += 1
        elif real:
            fn += 1
        elif hit:
            fp += 1
        else:
            tn += 1
    real_total, safe_total = tp + fn, fp + tn
    tpr = tp / real_total if real_total else 0.0
    fpr = fp / safe_total if safe_total else 0.0
    return {
        "category": category, "rule": rule,
        "real": real_total, "caught": tp, "missed": fn,
        "safe": safe_total, "falselyFlagged": fp, "leftAlone": tn,
        "tpr": tpr, "fpr": fpr,
        "precision": tp / (tp + fp) if tp + fp else None,
        "score": tpr - fpr,
    }


def main(argv):
    args, opts = [], {}
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--list-split":
            opts[a] = "1"
        elif a.startswith("--") and i + 1 < len(argv):
            opts[a] = argv[i + 1]
            i += 1
        else:
            args.append(a)
        i += 1
    if len(args) != 2:
        print(__doc__)
        return 2
    scan_path, key_path = args

    cases = read_key(key_path)
    seed = int(opts.get("--seed", "2026"))
    split = opts.get("--split", "all")
    dev = dev_names(cases, seed)
    if split == "dev":
        keep = dev
    elif split == "heldout":
        keep = set(cases) - dev
    elif split == "all":
        keep = set(cases)
    else:
        print("--split must be all, dev or heldout")
        return 2

    if "--list-split" in opts:
        wanted = opts.get("--category")
        for name in sorted(keep):
            if wanted is None or cases[name][0] in wanted.split(","):
                print(name)
        return 0

    categories = [c.strip() for c in opts["--category"].split(",")] if "--category" in opts \
        else list(RULE_FOR_CATEGORY)
    for c in categories:
        if c not in RULE_FOR_CATEGORY:
            print(f"No rule for category '{c}'. Known: {', '.join(RULE_FOR_CATEGORY)}")
            return 2

    flagged = read_flags(scan_path)
    rows = [score(cases, flagged, c, keep) for c in categories]
    rows = [r for r in rows if r["real"] + r["safe"] > 0]
    if not rows:
        print("No test cases of these categories found in the answer key.")
        return 1

    part = {"all": "all test cases", "dev": f"development part (30%, seed {seed})",
            "heldout": f"held-out part (70%, seed {seed})"}[split]
    label = opts.get("--label")
    print(f"### OWASP Benchmark, {part}" + (f": {label}" if label else ""))
    print()
    print("| Category | Rule | Real cases | Caught | Safe cases | Wrongly flagged | TPR | FPR | Precision | Score (TPR - FPR) |")
    print("| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
    for r in rows:
        precision = "n/a" if r["precision"] is None else f"{r['precision']:.1%}"
        print(f"| {r['category']} | {r['rule']} | {r['real']} | {r['caught']} | {r['safe']} | {r['falselyFlagged']} "
              f"| {r['tpr']:.1%} | {r['fpr']:.1%} | {precision} | {r['score']:+.1%} |")

    if "--json" in opts:
        with open(opts["--json"], "w", encoding="utf-8") as f:
            json.dump({"split": split, "seed": seed, "devFraction": DEV_FRACTION, "label": label,
                       "categories": rows}, f, indent=2)
            f.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
