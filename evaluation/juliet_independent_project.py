"""Case-level recall probe on five independently selected NIST SARD mixed SQL cases."""
import io
import json
import subprocess
import sys
import tempfile
import urllib.request
import zipfile
from pathlib import Path

case_ids = [146292, 146303, 146314, 146325, 146336]
classpath = sys.argv[1]
results = []
with tempfile.TemporaryDirectory(prefix="noor-juliet-") as scratch:
    root = Path(scratch)
    for case_id in case_ids:
        url = f"https://samate.nist.gov/SARD/downloads/versions/{case_id}-v1.0.0.zip"
        try:
            request = urllib.request.Request(url, headers={"User-Agent": "curl/8.7.1"})
            data = urllib.request.urlopen(request, timeout=30).read()
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                manifest = json.loads(archive.read("manifest.sarif"))
                run = manifest["runs"][0]
                if run["properties"]["state"] != "mixed" or not any(x.get("ruleId") == "CWE-89" for x in run["results"]):
                    raise ValueError("Case does not have a mixed CWE-89 label")
                paths = []
                for item in run["artifacts"]:
                    path = item["location"]["uri"]
                    if path.startswith("src/main/java/testcases/CWE89_") and path.endswith(".java"):
                        dest = root / str(case_id) / Path(path).name
                        dest.parent.mkdir(parents=True, exist_ok=True)
                        dest.write_bytes(archive.read(path))
                        paths.append(dest)
            if not paths:
                raise ValueError("No CWE-89 Java files")
            out = subprocess.run(["java", "-Xmx512m", "-cp", classpath, "ProjectBatchScan", str(root / str(case_id)), "--all"],
                                 capture_output=True, text=True, check=True, timeout=60).stdout.splitlines()
            failures = sum(line.startswith("ERROR\t") for line in out)
            leads = sum(line.startswith("FINDING\t") and line.split("\t")[4] == "SQL_INJECTION_RISK" for line in out)
            results.append({"case": case_id, "url": url, "files": len(paths), "parse_errors": failures, "sql_leads": leads})
        except Exception as exc:
            results.append({"case": case_id, "url": url, "error": str(exc)})
print(json.dumps({"selection": "five additional fixed IDs spaced by 11; NIST mixed CWE-89 cases; file-level lead counts do not establish precision or recall", "cases": results}, indent=2))
