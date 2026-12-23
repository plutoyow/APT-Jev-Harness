"""Flide 0.2.2 local peer. Only an inherited socketpair; no listening socket.

The separate Python process uses the deployment's existing accelerator venv.
This module consumes the caller's already-transformed states exactly once.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import socket
import sys
from time import perf_counter as clock


def wire(obj):
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode() + b"\n"


def plans_for(family, states, questions):
    from flide.formats.base import check_limits
    from flide.runtime.offline import _request

    requests, plans = [], []
    for state in states:
        req = _request({"state": state, "questions": questions})
        check_limits(family, req)
        plan = family.plan(req)
        if plan.vision is not None or len(plan.suffixes) != 1 or plan.tokens <= 0:
            raise ValueError("expected text-only onejev single question")
        requests.append(req)
        plans.append(plan)
    return requests, plans


def predict(engine, states, questions):
    """Engine.run_plans restores original request indices after token packing."""
    import torch
    t = clock()
    reqs, plans = plans_for(engine.format, states, questions)
    t1 = clock()
    outputs, stats = engine.run_plans(plans)
    t2 = clock()
    scores = []
    for req, plan, out in zip(reqs, plans, outputs, strict=True):
        if engine.format.follow_up(req, plan, out) is not None:
            raise RuntimeError("unexpected follow-up")
        answer, _ = engine.format.finish(req, plan, out)
        verdict = answer.model_dump()["answers"]["verdict"]
        probs = verdict["probabilities"]
        if not (verdict["type"] == "choice" and set(probs) == {"attack", "benign"}
                and verdict["choice"] in probs and
                all(type(v) in (int, float) and 0 <= v <= 1 for v in probs.values())
                and abs(sum(probs.values()) - 1) < 2e-5):
            raise ValueError("bad choice probability")
        scores.append(probs["attack"])
    if len(scores) != len(states) or stats["tokens"] != sum(p.tokens for p in plans):
        raise RuntimeError("unexpected token count or missing output")
    measure = dict(rows=len(scores), tokens=int(stats["tokens"]), micro_batches=int(stats["micro_batches"]),
                   planning_s=t1-t, forward_s=float(stats["forward_s"]), run_plans_s=t2-t1,
                   finish_s=clock()-t2, peak_allocated_bytes=torch.cuda.max_memory_allocated(),
                   peak_reserved_bytes=torch.cuda.max_memory_reserved())
    return scores, measure


def plan_preview(model, q):
    """CPU-only packing measurement for fresh synthetic fixtures, never a score."""
    from flide import formats
    from flide.runtime.engine import default_budget
    from flide.runtime.schedule import schedule
    import torch

    if os.environ.get("CUDA_VISIBLE_DEVICES") != "" or torch.cuda.is_initialized():
        raise RuntimeError("unexpected device")
    f = formats.get("onejev")(model)
    t0 = clock()
    samples = [{"source":"linux.syslog", "log":"synthetic cpu fixture " + str(i) +
                (" local process started" * (i % 160))} for i in range(1024)]
    _, plans = plans_for(f, samples, q)
    planner_s = clock() - t0
    rows = []
    for size in (64, 128, 256, 512, 1024):
        for budget in (4096,8192,16384):
            batches = [b for i in range(0,len(plans),size)
                       for b in schedule(plans[i:i+size],budget)]
            used = sum(b.tokens for b in batches)
            if used != sum(p.tokens for p in plans) or any(b.tokens > budget for b in batches):
                raise ValueError("unexpected schedule")
            rows.append({"batch_rows":size,"budget":budget,"micro_batches":len(batches),
                         "token_fill":used/(budget*len(batches))})
    if torch.cuda.is_initialized():
        raise RuntimeError("CUDA must remain unused in preflight")
    return dict(mode="CPU synthetic planner only", samples=len(samples), planner_s=planner_s,
                tokens=used, cuda_initialized=False, packing=rows, default_4090=default_budget(24564<<20))


def main():
    import flide

    if flide.__version__ != "0.2.2":
        raise RuntimeError("wrong flide version")
    fd = int(sys.argv[1])
    with socket.socket(fileno=fd) as sock, sock.makefile("rb") as stdin:
        try:
            options = json.loads(stdin.readline(65536))
            model, q = options["weights"], options["questions"]
            if options["mode"] == "cpu":
                sock.sendall(wire(plan_preview(model,q)))
                return
            if options["mode"] != "native" or not os.environ["CUDA_VISIBLE_DEVICES"].startswith("GPU-"):
                raise RuntimeError("native backend requires a single scoped GPU")
            from flide.runtime.engine import Engine
            from flide.runtime.kcache import tune
            import torch
            t0 = clock()
            core = Engine(model,format="onejev",device="cuda:0",dtype="bfloat16",
                          capture=False,budget=options["budget"],session_cache_gb=0.0,
                          backbone_options={"quantize":None},batch_invariant=False)
            t1 = clock()
            tune()
            core.warmup()
            if core.budget != options["budget"] or core.sessions is not None:
                raise RuntimeError("engine contract drift")
            sock.sendall(wire(dict(ready=True,load_s=t1-t0,warmup_s=clock()-t1,
                                   torch_version=str(torch.__version__),cuda_version=str(torch.version.cuda))))
            while True:
                line = stdin.readline(64<<20)
                if not line:
                    return
                if not line.endswith(b"\n"):
                    raise ValueError("oversize data frame")
                frame = json.loads(line)
                if not 1 <= len(frame["states"]) <= 1024:
                    raise ValueError("invalid batch")
                scores, stats = predict(core,frame["states"],q)
                sock.sendall(wire({"id":frame["id"],"input_sha256":hashlib.sha256(line).hexdigest(),
                                   "p":scores, "metrics":stats}))
        except Exception as exc:
            # Never echo submitted text in errors.
            try:
                sock.sendall(wire({"error":type(exc).__name__}))
            except OSError:
                pass
            raise SystemExit(2) from None


if __name__ == "__main__":
    main()
