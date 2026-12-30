"""Summarize false-positive sink syntax; categories are not root-cause labels."""
import collections
import csv
from pathlib import Path
import re
import sys

checkout, scan = Path(sys.argv[1]), Path(sys.argv[2])
with (checkout / 'expectedresults-1.2.csv').open() as stream:
    labels = {row[0]: row[2].strip() == 'true' for row in csv.reader(stream)
              if len(row) >= 4 and row[1] == 'sqli'}
counts = collections.Counter()
seen = set()
for line in scan.read_text().splitlines():
    fields = line.split('\t')
    if len(fields) < 5 or fields[0] != 'FINDING' or fields[4] != 'SQL_INJECTION_RISK':
        continue
    file = Path(fields[1]); name = file.stem
    if name not in labels or labels[name] or name in seen:
        continue
    seen.add(name)
    source = file.read_text().splitlines()
    at = int(fields[2]) - 1
    if at < 0 or at >= len(source):
        counts['missing_location'] += 1
        continue
    snippet = ' '.join(source[at:at + 6])
    match = re.search(r'\.(queryForObject|queryForList|queryForRowSet|query|update|executeQuery|executeUpdate|execute|prepareCall|prepareStatement)\s*\(', snippet)
    counts[match.group(1) if match else 'unclassified'] += 1
print('False-positive files:', len(seen))
for key, value in sorted(counts.items()): print(key, value)
