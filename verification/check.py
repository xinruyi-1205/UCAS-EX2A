"""Regression test for four independent input demos. No course executable is run."""
from pathlib import Path
import hashlib, csv, json, platform, subprocess, tempfile, sys, os
HERE=Path(__file__).resolve().parent
ROOT=HERE.parent
SOURCES=['advanced/defense/stack_demo.c','ret2text/defense/safe_input.c',
         'ret2shellcode/defense/nx_demo.c','verification/strict_line.c']
FLAGS=['-std=c11','-Wall','-Wextra','-Werror','-O2','-fstack-protector-strong','-D_FORTIFY_SOURCE=2','-fPIE','-pie','-Wl,-z,relro,-z,now']
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def run(cmd,data=None):
    return subprocess.run(cmd,input=data,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10)
def check():
    results=HERE/'results'
    results.mkdir(exist_ok=True)
    cc=os.environ.get('CC','gcc')
    env={'os':platform.freedesktop_os_release()['PRETTY_NAME'],'machine':platform.machine(),
         'python':platform.python_version(),'compiler':run([cc,'--version']).stdout.decode().splitlines()[0],
         'flags':FLAGS,'sha256':{p:sha(ROOT/p) for p in SOURCES}}
    print(env['os'],env['machine'],env['compiler'],flush=True)
    records=[]
    with tempfile.TemporaryDirectory() as tmp:
        for source in SOURCES:
            name=Path(source).stem
            binary=Path(tmp)/name
            subprocess.run([cc,*FLAGS,str(ROOT/source),'-o',str(binary)],check=True)
            argv=name=='stack_demo'
            cases=[('ASCII',b'A'*n) for n in (0,5,62,63,64,65,98,99,100,120,200)]
            cases += [('UTF8','中'.encode()*n) for n in (21,22,33,34)]
            for kind,data in cases:
                n=len(data)
                for end in (['ARG'] if argv else ['LF','EOF']):
                    buf=data+(b'\n' if end=='LF' else b'')
                    p=run([bytes(binary),data] if argv else [bytes(binary)],b'' if argv else buf)
                    if p.returncode==1 and b'Received: ' not in p.stdout:
                        actual='REJECT'
                    elif p.returncode==0 and b'Received: ' in p.stdout:
                        got=p.stdout.split(b'Received: ',1)[1]
                        if name=='nx_demo':got=got.removesuffix(b'Program completed safely.\n')
                        if name=='safe_input':got=got.removesuffix(b'Safe input completed.\n')
                        got=got.removesuffix(b'\n')
                        actual='FULL' if got==data else 'PARTIAL'
                    else:actual='ERROR'
                    if argv:expected='FULL' if n<=63 else 'REJECT'
                    elif end=='EOF' and not n:expected='REJECT'
                    elif name=='nx_demo':expected='FULL' if n<=99 else 'PARTIAL'
                    elif name=='safe_input':expected='FULL' if n<=98 else 'REJECT'
                    else:expected='FULL' if n<=99 else 'REJECT'
                    ok=actual==expected
                    row=dict(program=name,kind=kind,bytes=n,end=end,status=p.returncode,observed=actual,expected=expected,match=ok)
                    records.append(dict(**row,stdout=p.stdout.decode(),stderr=p.stderr.decode()))
                    print(f'{name:12} {kind:5} {n:3} B  {end:3}  exit={p.returncode}  {actual}',flush=True)
    (results/'environment.json').write_text(json.dumps(env,indent=2)+'\n')
    (results/'runs.json').write_text(json.dumps(records,indent=2,ensure_ascii=False)+'\n')
    with (results/'matrix.csv').open('w',newline='') as out:
        w=csv.DictWriter(out,fieldnames=list(row),extrasaction='ignore',lineterminator='\n')
        w.writeheader();w.writerows(records)
    print('Matched predicted behavior:',sum(r['match'] for r in records),'/',len(records))
    return 0 if all(r['match'] for r in records) else 1
if __name__=='__main__':sys.exit(check())
