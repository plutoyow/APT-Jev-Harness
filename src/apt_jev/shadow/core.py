"""Local file protocol. Use a separate root for each run."""
from pathlib import Path
from contextlib import contextmanager
import json, os, hashlib, uuid, fcntl, time
import numpy as np
import orjson

ROOT = Path(os.environ.get("SHADOW_HOME",Path(__file__).resolve().parents[3])).resolve()
WORK,RESULTS = ROOT/"work", ROOT/"results"
now = time.perf_counter
def check(ok, msg):
    if not ok: raise ValueError(msg)

def sha(path):
    h=hashlib.sha256()
    with open(path,'rb') as f:
        for b in iter(lambda:f.read(2**20),b''): h.update(b)
    return h.hexdigest()

def dig(a):
    return hashlib.sha256(np.ascontiguousarray(a).view('u1')).hexdigest()

def read(path):
    return orjson.loads(Path(path).read_bytes())

def syncdir(directory):
    fd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY)
    try: os.fsync(fd)
    finally: os.close(fd)

@contextmanager
def atomic(path):
    path=Path(path)
    check(path.resolve().is_relative_to(ROOT),'write outside run')
    path.parent.mkdir(parents=True,exist_ok=True)
    tmp=path.with_name('.'+path.name+'.'+uuid.uuid4().hex+'.part')
    try:
        with tmp.open('xb',buffering=1<<20) as f:
            yield f
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp,path)
        syncdir(path.parent)
    finally: tmp.unlink(missing_ok=True)

def save(path,data):
    with atomic(path) as f:
        f.write((json.dumps(data,ensure_ascii=False,indent=2,allow_nan=False)+'\n').encode())

def savez(path,**data):
    with atomic(path) as f: np.savez(f,**data)

@contextmanager
def locked(name):
    folder=ROOT/'status'
    folder.mkdir(parents=True,exist_ok=True)
    with (folder/(name+'.lock')).open('a') as f:
        fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
        yield

def scopes():
    a=read(ROOT/'inputs.json')
    check(len(set(z['scene'] for z in a))==len(a) and all(Path(x['scene']).name==x['scene'] and x['scene'] not in ('','.','..') for x in a),'invalid scope')
    return a
