"""Download public HEAD archives and run the existing static visitors locally."""
import concurrent.futures, json, os, pathlib, subprocess, tempfile, time, urllib.request
repos = ['NationalSecurityAgency/ghidra','iluwatar/java-design-patterns','macrozheng/mall','spring-projects/spring-boot','elastic/elasticsearch','doocs/advanced-java','MisterBooo/LeetCodeAnimation','termux/termux-app','TheAlgorithms/Java','kdn251/interviews','spring-projects/spring-framework','dbeaver/dbeaver','skylot/jadx','google/guava','jeecgboot/JeecgBoot','ReactiveX/RxJava','ashishps1/awesome-system-design-resources','lysine-dev/retrofit','TeamNewPipe/NewPipe','apache/dubbo']
if os.environ.get('REVIEW_REPOS'):
    repos = os.environ['REVIEW_REPOS'].split(',')
root = pathlib.Path(__file__).resolve().parent.parent
cp = os.environ.get('REVIEW_CLASSPATH') or (
    str(root/'target/classes') + ':' + pathlib.Path('/tmp/noor-ast-classpath').read_text().strip() + ':/tmp'
)
out = root/'evaluation'/os.environ.get('REVIEW_OUTPUT', 'results_after'); out.mkdir(exist_ok=True)
def run(repo):
    name=repo.replace('/','__'); start=time.monotonic(); result={'repo':repo}
    with tempfile.TemporaryDirectory(prefix='ast-eval-') as tmp:
        try:
            clone=subprocess.run(['git','clone','--depth','1','--quiet','https://github.com/'+repo+'.git',tmp+'/repo'],capture_output=True,text=True,timeout=180)
            if clone.returncode: raise RuntimeError('clone failed: '+clone.stderr[-500:])
            path=pathlib.Path(tmp+'/repo'); result['revision']=subprocess.check_output(['git','-C',str(path),'rev-parse','HEAD'],text=True).strip()
            baseline = json.loads((root/'evaluation/results'/f'{name}.json').read_text())
            if result['revision'] != baseline.get('revision'):
                subprocess.run(['git','-C',str(path),'fetch','--depth','1','origin',baseline['revision']],check=True,capture_output=True,timeout=180)
                subprocess.run(['git','-C',str(path),'checkout','--quiet','--detach','FETCH_HEAD'],check=True,timeout=60)
                result['revision']=subprocess.check_output(['git','-C',str(path),'rev-parse','HEAD'],text=True).strip()
            files=sorted(str(x) for x in path.rglob('*.java') if '.git' not in x.parts)
            result['java_files']=len(files); result['scanned']=result['errors']=result['findings']=0; result['severity']={}
            log=[]
            for start_index in range(0,len(files),100):
                proc=subprocess.run(['java','-Xmx768m','-cp',cp,'BatchScan',*files[start_index:start_index+100]],capture_output=True,text=True,timeout=120)
                if proc.returncode: log.append('BATCH_ERROR\t'+proc.stderr[-1000:]); result['errors']+=len(files[start_index:start_index+100]); continue
                for line in proc.stdout.splitlines():
                    line=line.replace(str(path)+'/', '')
                    if line.startswith('RESULT\t'): result['scanned']+=1
                    elif line.startswith('ERROR\t'): result['errors']+=1; log.append(line)
                    elif line.startswith('FINDING\t'):
                        result['findings']+=1; sev=line.split('\t')[3]; result['severity'][sev]=result['severity'].get(sev,0)+1; log.append(line)
            (out/(name+'.tsv')).write_text('\n'.join(log)+'\n')
        except Exception as exc: result['failure']=str(exc)
    result['seconds']=round(time.monotonic()-start,2)
    (out/(name+'.json')).write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(result),flush=True)
with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool: list(pool.map(run,repos))
