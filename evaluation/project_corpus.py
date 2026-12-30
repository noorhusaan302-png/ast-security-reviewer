"""Profile bounded project indexing against the original pinned repositories (macOS)."""
import concurrent.futures
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

root = Path(__file__).resolve().parent.parent
classpath = sys.argv[1]
output = root / 'evaluation' / os.environ.get('PROJECT_PROFILE_OUTPUT', 'project_profiles')
output.mkdir(exist_ok=True)
rows = sorted((json.loads(p.read_text()) for p in (root / 'evaluation/results').glob('*.json')), key=lambda x: x['repo'])

def run(baseline):
    repo, revision = baseline['repo'], baseline['revision']
    result = {'repo': repo, 'revision': revision}
    start = time.monotonic()
    try:
        with tempfile.TemporaryDirectory(prefix='ast-project-profile-') as tmp:
            path = Path(tmp) / 'repo'
            subprocess.run(['git','clone','--depth','1','--quiet','https://github.com/'+repo+'.git',str(path)],check=True,capture_output=True,timeout=180)
            current = subprocess.check_output(['git','-C',str(path),'rev-parse','HEAD'],text=True).strip()
            if current != revision:
                subprocess.run(['git','-C',str(path),'fetch','--depth','1','origin',revision],check=True,capture_output=True,timeout=180)
                subprocess.run(['git','-C',str(path),'checkout','--quiet','--detach','FETCH_HEAD'],check=True,capture_output=True,timeout=60)
            command = ['/usr/bin/time','-l','java','-Xmx1536m','-cp',classpath,'ProjectBatchScan',str(path),'--all']
            scan = subprocess.run(command,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,text=True,timeout=240)
            result['exit_code'] = scan.returncode
            match = re.search(r'(?m)^\s*(\d+)\s+maximum resident set size',scan.stderr)
            if match: result['peak_rss_bytes'] = int(match.group(1))
            elapsed = re.search(r'(?m)^\s*([0-9.]+)\s+real\s', scan.stderr)
            if elapsed: result['scan_seconds'] = float(elapsed.group(1))
            result['diagnostics'] = '\n'.join(scan.stderr.splitlines()[:4])[:1200]
    except Exception as exc:
        result['failure'] = type(exc).__name__ + ': ' + str(exc)[:500]
    result['seconds_including_checkout'] = round(time.monotonic()-start,2)
    (output / (repo.replace('/','__')+'.json')).write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(result),flush=True)
    return result

with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
    list(pool.map(run, rows))
