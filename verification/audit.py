"""Audit the supplied 55 original text records, without running course binaries."""
import hashlib, json, re
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
EXPECTED={'ret2text':14,'ret2shellcode':10,'ret2syscall':8,'ret2libc1':9,'ret2libc2':7,'advanced':7}
def digest(f): return hashlib.sha256(f.read_bytes()).hexdigest()
def audit():
    files={}
    for label,count in EXPECTED.items():
        folder=ROOT/label
        paths=sorted((folder/'evidence').glob('*.txt'))
        if len(paths)!=count: raise ValueError(f'Count mismatch in {label}')
        files.update({p.relative_to(ROOT).as_posix():digest(p) for p in paths})
        if label=='advanced':
            print(f'{label:14}  {count:2} records    independent demo')
            continue
        sha,filename=(folder/'evidence/sha256.txt').read_text().split()
        if filename!=('rop' if label=='ret2syscall' else label):raise ValueError('Unexpected file name')
        if digest(folder/filename)!=sha:raise ValueError(f'Checksum mismatch for {label}')
        output=(folder/'evidence/normal_input.txt').read_text()
        if not re.search(r'Exit status: 0\s*$',output):raise ValueError('Unexpected exit record')
        print(f'{label:14}  {count:2} records    sha256 OK    saved exit=0')
    manifest=ROOT/'verification/results/records.sha256'
    data=''.join(f'{v}  {k}\n' for k,v in sorted(files.items()))
    if manifest.exists() and manifest.read_text()!=data:raise ValueError('Original records changed')
    if not manifest.exists():manifest.write_text(data)
    print(f'Total: {len(files)} records, 5 sample checksums verified')
if __name__=='__main__':audit()
