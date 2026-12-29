import collections, json, pathlib
root=pathlib.Path(__file__).resolve().parent
old={x['repo']:x for x in (json.loads(p.read_text()) for p in (root/'results').glob('*.json'))}
new={x['repo']:x for x in (json.loads(p.read_text()) for p in (root/'results_after').glob('*.json'))}
print('baseline',len(old),'after',len(new))
for label,data in [('baseline',old),('after',new)]:
 counts=collections.Counter()
 for x in data.values():
  for k in ('java_files','scanned','errors','findings','seconds'): counts[k]+=x.get(k,0)
  counts.update(x.get('severity',{}))
 print(label,dict(counts))
print('revisions differ:',[r for r in old.keys() & new.keys() if old[r].get('revision') != new[r].get('revision')])
