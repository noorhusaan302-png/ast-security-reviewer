"""Fetch deterministic stratified samples from previously recorded revisions."""
import concurrent.futures, json, pathlib, urllib.parse, urllib.request
root=pathlib.Path(__file__).resolve().parent
jobs=[]
for meta in sorted((root/'results_after').glob('*.json')):
 r=json.loads(meta.read_text()); repo=r['repo']; name=repo.replace('/','__'); log=root/'results_after'/f'{name}.tsv'
 if not log.exists(): continue
 errors=[]; findings={}
 for line in log.read_text().splitlines():
  parts=line.split('\t')
  if parts[0]=='ERROR': errors.append(parts)
  if parts[0]=='FINDING': findings.setdefault(parts[4],[]).append(parts)
 for kind, entries in [('error',errors)]+[('finding',x) for x in findings.values()]:
  if not entries: continue
  n=min(0 if kind=='error' else 4,len(entries))
  for i in range(n):
   a=entries[(i*(len(entries)-1))//max(n-1,1)]
   jobs.append((repo,r['revision'],kind,a))
def fetch(job):
 repo,rev,kind,a=job; path=a[1]; dest=root/'sample_after'/kind/repo/path
 try:
  url='https://raw.githubusercontent.com/'+repo+'/'+rev+'/'+urllib.parse.quote(path)
  data=urllib.request.urlopen(url,timeout=30).read(); dest.parent.mkdir(parents=True,exist_ok=True); dest.write_bytes(data)
  return {'repo':repo,'revision':rev,'kind':kind,'path':path,'metadata':a[2:],'local':str(dest.relative_to(root))}
 except Exception as e: return {'repo':repo,'kind':kind,'path':path,'failure':str(e)}
with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool: results=list(pool.map(fetch,jobs))
(root/'sample_after_manifest.json').write_text(json.dumps(results,indent=2)+'\n')
print(len(results),'selected;',sum('failure' in x for x in results),'download failures')
