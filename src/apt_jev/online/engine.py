"""APT-Jev model integrity and isolated, offline native Flide inference."""
from __future__ import annotations

import argparse
import contextlib
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path

import signal
import socket
import subprocess
import time


import numpy as np

HERE = Path(__file__).resolve()
APP = HERE.parents[3]
ROOT = Path(os.environ.get("SHADOW_HOME","/data")).resolve()
VENV = Path(os.getenv("JEV_ENGINE_VENV", "/opt/flide"))
LIBS = Path(os.getenv("JEV_ENGINE_DEPS", "/opt/onejev"))
MODEL_DIR = Path(os.getenv("JEV_ENGINE_MODEL", "/models/apt-jev"))
WEIGHTS_SHA = "b645365367528c3231f683fd19a2677939a049f243bc8a94c5a7b26e965ee4fd"
QUESTION_SHA = "02c6ae6b9a6123947f262f4dcaf3d141ba206d90427c5159c91ca148fd402f55"
FRAME = 64 << 20
PINNED = {
    "flide/runtime/engine.py":"4e41d75f4d3e8a19f0f03ca94f3a33371d7e3a0cbf0692e81f30d4be72500373",
    "flide/runtime/schedule.py":"2f8943f99b216363f927a4c092a7b5ca49c8800f96f2a3cb0cd2c2395e16de15",
    "flide_onejev/format.py":"13e27befcbd9463fb636d4feeb83f80fed3ee5949b64673dd6f1ba4591b0bd50",
    "flide_onejev/prompt.py":"f86ba3c97b955a81740751f290f9b1037d7d7b908ee76da104ea0911494c228a",
    "flide/api/server.py":"7ce50cd7e7e0fcdcbe8923fa3d0454a7914a7603d1372d7e62900e50f666383f",
    "flide/api/serve.py":"8b3f48e365e4c2124c161d410aee80d35b5e2a9117954ed719626a97867eede0",
}
clock = time.perf_counter


def require(ok, detail):
    if not ok:
        raise RuntimeError(detail)


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _file_sha(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda:f.read(4<<20), b""):
            h.update(chunk)
    return h.hexdigest()


def _encode(obj):
    return json.dumps(obj,ensure_ascii=False,allow_nan=False,separators=(",",":")).encode()


def _questions():
    # Use only the fixed verdict wording and option order, never a replay graph.
    q = json.loads((APP/"src/configs/scoring.v2.json").read_bytes())["nodes"][0]["questions"]
    require(_sha(_encode(q)) == QUESTION_SHA, "unexpected verdict template")
    return q


def _contract(weights):
    backend = os.getenv("JEV_ENGINE_BACKEND","native")
    budget = int(os.getenv("JEV_ENGINE_BUDGET","8192"))
    require(backend=="native" and budget==8192,
            "unsupported backend or token budget")
    model = Path(weights if weights is not None else MODEL_DIR).expanduser().resolve(strict=True)
    require(model.is_dir(), "expected local merged model directory")
    files = {p.name:p for p in model.iterdir() if p.is_file()}
    require({"decision_config.json","config.json","tokenizer.json","tokenizer_config.json"} <= set(files)
            and not any(n.endswith((".bin",".pt",".pkl",".py")) or n.startswith("adapter_") for n in files),
            "expected OneJev safetensors export, not adapter or executable model")
    decision = json.loads(files["decision_config.json"].read_bytes())
    cfg = json.loads(files["config.json"].read_bytes())
    require(decision["format_id"]=="onejev-slot-v2" and cfg["model_type"]=="qwen3_5"
            and cfg["text_config"]["hidden_size"]==2560 and not cfg.get("auto_map"),
            "incompatible OneJev export")
    blobs = sorted(k for k in files if k.endswith(".safetensors"))
    if "model.safetensors.index.json" in files:
        index = json.loads(files["model.safetensors.index.json"].read_bytes())
        require(blobs and sorted(set(index["weight_map"].values()))==blobs,"shard mismatch")
    else:
        require(blobs==["model.safetensors"],"missing merged model")
    packages, = VENV.glob("lib/python*/site-packages/flide-0.2.2.dist-info")
    for k,expected in PINNED.items():
        require(_file_sha(packages.parent/k)==expected, "unpinned Flide component: "+k)
    require((VENV/"bin/python").exists() and (VENV/"bin/flide").exists(),"missing engine interpreter")
    _questions()
    included = {k:p for k,p in files.items()
                if k.endswith((".json",".safetensors",".jinja",".txt",".model"))}
    def snapshot():
        return {k:(s.st_size,s.st_mtime_ns,s.st_ino) for k,p in included.items() for s in [p.stat()]}
    before = snapshot()
    manifest = {k:_file_sha(included[k]) for k in sorted(included)}
    require(before == snapshot(),"model export changed during inspection")
    require(manifest.get("model.safetensors")==WEIGHTS_SHA and _sha(_encode(manifest))=="639e22d84f9d47fc3a13a8eda1d9085ef3f612d9cd04a38ba78e1134fdf460b1", "unexpected APT-Jev export")
    return model,dict(engine="Flide",version="0.2.2",format="onejev",
                      backend=backend,budget=budget,dtype="bfloat16",max_rows=1024,
                      model_sha256=manifest[blobs[0]] if len(blobs)==1 else _sha(_encode(manifest)),
                      weights_sha256=_sha(_encode(manifest)),files=manifest,questions_sha256=QUESTION_SHA,
                      no_score_cache=True,session_cache_gb=0,flide_files=PINNED,
                      client_sha256=_file_sha(HERE),peer_sha256=_file_sha(HERE.with_name("engine_peer.py")))


def _smi(args):
    return subprocess.check_output(["nvidia-smi",args,"--format=csv,noheader,nounits"],
                                   text=True,timeout=8,stderr=subprocess.DEVNULL).splitlines()


def _processes():
    procs = {}
    for row in _smi("--query-compute-apps=gpu_uuid,pid"):
        if row.strip():
            uid,pid = map(str.strip,row.split(","))
            procs.setdefault(uid,set()).add(int(pid))
    return procs


def _free():
    cards = {}
    info = _smi("--query-gpu=index,uuid,memory.free,memory.total,utilization.gpu")
    procs = _processes()
    for entry in info:
        ordinal,uid,free,total,util = map(str.strip,entry.split(","))
        if (uid.startswith("GPU-") and not procs.get(uid) and int(free)>=20000
                and 0<=int(total)-int(free)<1024 and int(util)==0):
            cards[int(ordinal)] = uid
    return cards


def available() -> list[int]:
    """Strict idle snapshot, checked again on model open. Unknown state is busy."""
    try:
        return sorted(_free())
    except (OSError,subprocess.SubprocessError,ValueError):
        return []


@contextlib.contextmanager
def _reserve(device):
    require(type(device) is int and device>=0,"expected an explicit GPU ordinal")
    uid = _free().get(device)
    require(uid is not None, "GPU busy or missing")
    path = ROOT/"status"/("engine-%d.lock"%device)
    with path.open("a") as stream:
        fcntl.flock(stream,fcntl.LOCK_EX|fcntl.LOCK_NB)
        require(_free().get(device)==uid,"GPU availability changed")
        yield uid


def _env(uid):
    env = {k:v for k,v in os.environ.items() if k in
           ("PATH","HOME","USER","LANG","LC_ALL","LD_LIBRARY_PATH","CUDA_HOME")}
    tag = os.environ.get('JEV_CACHE_OWNER','single')
    require(tag.replace('_','').isalnum() and len(tag)<=64,'bad cache owner')
    cache = ROOT/"tmp"/"engine"/tag
    env.update(CUDA_VISIBLE_DEVICES=uid,CUDA_DEVICE_ORDER="PCI_BUS_ID",TOKENIZERS_PARALLELISM="false",
               PYTHONDONTWRITEBYTECODE="1",PYTHONHASHSEED="42",TMPDIR=str(ROOT/"tmp"),
               HF_HUB_OFFLINE="1",HF_DATASETS_OFFLINE="1",HF_HUB_DISABLE_TELEMETRY="1",
               USE_HUB_KERNELS="0",OMP_NUM_THREADS="2",MKL_NUM_THREADS="1",OPENBLAS_NUM_THREADS="1",
               PYTORCH_CUDA_ALLOC_CONF="expandable_segments:True",TRITON_CACHE_DIR=str(cache/"triton"),
               XDG_CACHE_HOME=str(cache/"xdg"),HF_HOME=str(cache/"hf"),
               TORCHINDUCTOR_CACHE_DIR=str(cache/"inductor"),CUDA_CACHE_PATH=str(cache/"cuda"),
               PYTHONPATH=":".join(str(LIBS/k) for k in ("upstream","kernels","deps")))
    return env


@contextlib.contextmanager
def _child(cmd, env, *, fd=None):
    # Only the child we created can be terminated. Never signal other jobs.
    proc = subprocess.Popen(cmd,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                            stderr=None,start_new_session=True,pass_fds=() if fd is None else (fd,))
    try:
        yield proc
    finally:
        if proc.poll() is None:
            try:
                os.killpg(proc.pid,signal.SIGTERM)
                proc.wait(timeout=20)
            except ProcessLookupError:
                proc.wait()
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid,signal.SIGKILL)
                proc.wait()


def _receive(rd):
    raw = rd.readline(1<<20)
    require(raw.endswith(b"\n"),"engine peer terminated or invalid response")
    answer = json.loads(raw)
    require("error" not in answer,"Flide peer: "+str(answer.get("error","")))
    return answer


@contextlib.contextmanager
def _native(model, uid, contract, *, cpu=False):
    local,child = socket.socketpair()
    local.settimeout(720 if not cpu else 180)
    with local,child,local.makefile("rb") as rx:
        cmd = [str(VENV/"bin/python"),"-Bu",str(HERE.with_name("engine_peer.py")),str(child.fileno())]
        with _child(cmd,_env(uid),fd=child.fileno()) as proc:
            child.close()
            local.sendall(_encode({"mode":"cpu" if cpu else "native","weights":str(model),
                                   "questions":_questions(),"budget":contract["budget"]})+b"\n")
            hello = _receive(rx)
            if cpu:
                require(hello.get("cuda_initialized") is False and hello.get("samples")==1024,
                        "expected CPU planning only")
                yield None,None,hello
                return
            require(hello.get("ready") is True, "Flide not ready")
            def run(states, sequence):
                msg = _encode({"id":sequence,"states":states})+b"\n"
                require(len(msg)<FRAME,"batch exceeds local IPC frame limit")
                local.sendall(msg)
                out = _receive(rx)
                require(out["id"]==sequence and out["input_sha256"]==_sha(msg),
                        "native response does not match input")
                return out["p"],out["metrics"]
            yield proc,run,hello


class _Client:
    def __init__(self,uid,contract,proc,send,hello):
        self.uid = uid
        self.contract = contract
        self.proc,self.send = proc,send
        self.startup,self.last = hello,{}
        self.metrics = {"rows":0,"calls":0,"score_s":0.0}
        self.closed = False
        self.checked = -1e12

    def score(self, states):
        require(not self.closed and self.proc.poll() is None,"engine is closed")
        require(isinstance(states,list) and 1<=len(states)<=1024, "expected 1..1024 states")
        require(all(type(s) is dict and tuple(s)==("source","log")
                    and all(type(v) is str and v for v in s.values()) for s in states),
                "source and log are required in frozen order")
        try:
            if clock()-self.checked>10:
                pids = _processes().get(self.uid,set())
                isolated = os.getenv("APT_JEV_CONTAINER") == "1" and len(pids) <= 1
                require(isolated or not (pids - {self.proc.pid}),
                        "GPU acquired by another workload")
                self.checked=clock()
            t=clock()
            p,info = self.send(states,self.metrics["calls"]+1)
            elapsed=clock()-t
            require(type(p) is list and len(p)==len(states)==info["rows"]
                    and all(type(x) in (float,int) and 0<=x<=1 for x in p),
                    "score count or value invalid")
            require(all(type(x) in (float,int) and math.isfinite(x) and x>=0
                        for x in info.values()),"invalid engine timings")
            self.last = dict(info,score_s=elapsed)
            for k,v in self.last.items():
                if k.startswith("peak_"):
                    self.metrics[k]=max(self.metrics.get(k,0),v)
                else:
                    self.metrics[k]=self.metrics.get(k,0)+v
            self.metrics["calls"]+=1
            return np.asarray(p,dtype="<f8")
        except BaseException:
            self.closed=True
            raise


@contextlib.contextmanager
def open_engine(device:int, weights:Path|None=None):
    """Load one model without any prior event, score or KV cache."""
    t=clock()
    require(device in available(), "requested GPU is not currently idle")
    model,contract=_contract(weights)
    with _reserve(device) as uid:
        create = _native
        with create(model,uid,contract) as (proc,send,hello):
            engine = _Client(uid,contract,proc,send,dict(hello,open_s=clock()-t))
            try:
                yield engine
            finally:
                engine.closed=True


def preflight(weights:Path|None=None):
    """Check local model and tokenizer only. No GPU use or archived inputs."""
    t=clock()
    model,contract=_contract(weights)
    with _native(model,"",contract,cpu=True) as (_,_,report):
        return dict(contract=contract,report=report,wall_s=clock()-t)


if __name__=="__main__":
    parser=argparse.ArgumentParser(description="CPU-only OneJev format and pack checks")
    parser.add_argument("--preflight",required=True,action="store_true")
    parser.add_argument("--weights",type=Path)
    args=parser.parse_args()
    print(json.dumps(preflight(args.weights),indent=2))
