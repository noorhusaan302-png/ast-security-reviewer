"""Query OSV using only Maven package identities and resolved versions."""
import json
import re
import sys
import urllib.request
from pathlib import Path

tree = Path(sys.argv[1]).read_text()
coordinates = sorted(set(re.findall(r"([\w.-]+:[\w.-]+):[\w.-]+:(?:[\w.-]+:)?([\w.-]+):(?:compile|runtime|provided|test|system)\b", tree)))
if not coordinates:
    raise SystemExit("No resolved Maven dependencies found")
queries = [{"package": {"ecosystem": "Maven", "name": name}, "version": version}
           for name, version in coordinates]
request = urllib.request.Request("https://api.osv.dev/v1/querybatch",
                                 json.dumps({"queries": queries}).encode(),
                                 headers={"Content-Type": "application/json"})
with urllib.request.urlopen(request, timeout=30) as response:
    results = json.load(response)["results"]
if len(results) != len(coordinates) or any("next_page_token" in result for result in results):
    raise SystemExit("Incomplete OSV response")
findings = [{"package": name, "version": version,
             "advisories": sorted(v["id"] for v in result["vulns"])}
            for (name, version), result in zip(coordinates, results) if result.get("vulns")]
print(json.dumps({"packages_queried": len(coordinates), "matches": findings}, indent=2))
if findings:
    raise SystemExit(1)
