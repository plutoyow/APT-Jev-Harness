"""JevHarness V2 for APT-Jev. One trusted policy graph, scalar and NumPy execution.

The model node is materialized by Flide upstream of every batch. Only the
verified scores, feature snapshots and current temporal evidence enter here.
The evaluator supplies no ground truth and this module never opens a log file.
"""
import ast
from functools import lru_cache
import hashlib
import json
import math
from pathlib import Path

import numpy as np

from auto_jev.flow import compile_flow, topological_order
from auto_jev.runtime import PipelineRuntime
from auto_jev.spec import spec_hash, validate_spec


_SEED = Path(__file__).resolve().parents[1] / "configs" / "scoring.v2.json"
_SEED_SHA = "ab1944852308d6fc2857169f7fa5a40879b3abbbc342b1da34d8e79fb5b869fd"
_LINKS = ("uid_files", "uid_conn", "flow_ecar", "guid_stop", "http_conn_sum")
_FLOW = ("windows.ecar/flow.connect", "windows.security/5156",
         "zeek.conn/conn", "windows.sysmon/3")
_DNS = ("windows.sysmon/22", "zeek.dns/dns")
DEFAULTS = dict(cold_net=64, cold_host=16, repeated=512, low=.001, mid=.01,
                weak=.05, joint_cap=.1, flow_cap=.1, flow_joint=.02,
                text_host=.6, text_net=.05, execve_min=.001, enable_execve=True,
                enable_weak=True, enable_demote=True, enable_host=True,
                enable_network=True, enable_agreement=True, enable_links=True)


def _parameters(params):
    if params is None:
        params = {}
    if not isinstance(params, dict) or set(params) - set(DEFAULTS):
        raise ValueError("Unsupported APT-Jev strategy parameter")
    result = {**DEFAULTS, **params}
    for name, value in result.items():
        t = type(DEFAULTS[name])
        if t is bool:
            valid = type(value) is bool
        elif t is int:
            valid = type(value) is int and 0 <= value <= 10**7
        else:
            valid = type(value) in (float, int) and 0 <= value <= 1 and math.isfinite(value)
        if not valid:
            raise ValueError("Invalid policy parameter: " + name)
    return result


def build_spec(params=None, *, text_dtype="float32"):
    """Return a standalone V2 graph; only bounded scalar values may be proposed."""
    raw = _SEED.read_bytes()
    if hashlib.sha256(raw).hexdigest() != _SEED_SHA:
        raise ValueError("Reference seed changed; revalidate the model and question order")
    spec = json.loads(raw)
    spec["name"] = "APT-Jev event-time review"
    p = _parameters(params)
    # Reproduce NumPy's threshold comparison at the stored text precision.
    for key in ("text_host", "text_net"):
        p[key] = float(np.asarray(p[key], dtype=text_dtype))
    link_names = _LINKS if p["enable_weak"] else _LINKS[:-1]
    expr = {
        "links": " or ".join(f"obs['{key}']" for key in link_names),
        "network": ("obs['zeek'] and 0 <= obs['n'] < {cold_net} and "
                    "(obs['common_pos'] == 0 or obs['family_pos'] == 0) and "
                    "(nodes['p'] >= {low} or obs['text'] >= {text_net})"),
        "host": ("obs['host_src'] and not obs['flow'] and not obs['dns'] and "
                 "0 <= obs['n'] < {cold_host} and "
                 "((obs['joint'] >= {mid} and nodes['p'] >= {low}) or obs['text'] >= {text_host})"),
        "agreement": ("(obs['flow'] or obs['dns']) and 0 <= obs['n'] < {repeated} "
                      "and nodes['p'] >= {mid} and obs['joint'] >= {mid}"),
        "execve": "obs['executed'] and nodes['p'] >= {execve_min}",
        "demote": ("obs['n'] >= {repeated} and 0 <= obs['joint'] < {joint_cap} and "
                   "(nodes['p'] < {weak} or (obs['flow'] and nodes['p'] < {flow_cap} "
                   "and obs['joint'] < {flow_joint}))"),
    }
    for node in spec["nodes"]:
        name = node["id"]
        if name in expr:
            node["expression"] = expr[name].format(**p) if p["enable_" + name] else "False"
    return validate_spec(spec)


_CMP = {ast.Eq: np.equal, ast.Lt: np.less, ast.LtE: np.less_equal,
        ast.Gt: np.greater, ast.GtE: np.greater_equal}


def _column(node, context):
    """Lower only the immutable graph's boolean and comparison subset, no eval."""
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Name) and node.id in ("obs", "nodes"):
        return context[node.id]
    if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant):
        return _column(node.value, context)[node.slice.value]
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        return np.logical_not(_column(node.operand, context))
    if isinstance(node, ast.BoolOp):
        op = np.logical_and if isinstance(node.op, ast.And) else np.logical_or
        out = _column(node.values[0], context)
        for part in node.values[1:]:
            out = op(out, _column(part, context))
        return out
    if isinstance(node, ast.Compare):
        left, value = _column(node.left, context), True
        for op, right in zip(node.ops, node.comparators):
            right = _column(right, context)
            value = np.logical_and(value, _CMP[type(op)](left, right))
            left = right
        return value
    if isinstance(node, ast.Dict):
        return {k.value: _column(v, context) for k, v in zip(node.keys, node.values)}
    raise ValueError("Operator outside the batch policy contract")


@lru_cache(maxsize=128)
def _compile(options, text_dtype):
    spec = build_spec(dict(options), text_dtype=text_dtype)
    nodes = {node["id"]: node for node in spec["nodes"]}
    order = topological_order(compile_flow(spec))
    plan = []
    for name in order:
        if name != "scorer":
            plan.append((name, ast.parse(nodes[name]["expression"], mode="eval").body))
    return plan, ast.parse(spec["output"], mode="eval").body


def _prepare(p, tags, source, n, joint, text, common_pos, family_pos, bits):
    cols = [np.asarray(v) for v in (p, tags, source, n, joint, text, common_pos, family_pos, bits)]
    p, tags, source, n, joint, text, common_pos, family_pos, bits = cols
    if p.ndim != 1 or any(c.shape != p.shape for c in cols):
        raise ValueError("Feature columns must be aligned 1D arrays")
    if bits.dtype.kind not in "iu" or (bits < 0).any() or (bits > 31).any():
        raise ValueError("Invalid temporal evidence bitmask")
    if p.dtype.kind not in "iuf" or not np.all(np.isfinite(p) & (p >= 0) & (p <= 1)):
        raise ValueError("Missing or invalid APT-Jev score")
    if source.dtype.kind != "U" or tags.dtype.kind != "U":
        raise ValueError("Unicode source and event tags required")
    obs = {key: (bits & (1 << i)) != 0 for i, key in enumerate(_LINKS)}
    obs.update(zeek=np.char.startswith(source, "zeek."),
               host_src=np.char.startswith(source, "windows.") | (source == "linux.syslog"),
               flow=np.isin(tags, _FLOW), dns=np.isin(tags, _DNS),
               executed=tags == "linux.audit/EXECVE")
    for k, v in (("n", n), ("joint", joint), ("text", text), ("common_pos", common_pos),
                 ("family_pos", family_pos)):
        if v.dtype.kind not in "iuf" or np.isinf(v).any():
            raise ValueError("Invalid numeric column: " + k)
        if k in ("joint", "text") and (((v < 0) & (v != -1)) | (v > 1)).any():
            raise ValueError("Out-of-range score: " + k)
        # The native interpreter accepts finite JSON only. Missing counts are
        # distinct from zero and missing joint scores never allow suppression.
        obs[k] = np.where(np.isnan(v), -1, v) if v.dtype.kind == "f" else v
    if obs["text"].dtype != np.float32:
        obs["text"] = obs["text"].astype("float64", copy=False)
    return p.astype("float64", copy=False), obs


def _run(p, obs, params):
    opts = tuple(sorted(_parameters(params).items()))
    plan, output = _compile(opts, obs["text"].dtype.name)
    nodes = {"scorer": {"verdict": {"probabilities": {"attack": p}}}}
    ctx = {"nodes": nodes, "obs": obs}
    for name, expr in plan:
        x = _column(expr, ctx)
        nodes[name] = x if isinstance(x, np.ndarray) else np.full(len(p), x, dtype=bool)
    result = _column(output, ctx)
    return {**{k: v for k, v in nodes.items() if k != "scorer"}, **result}


def evaluate(p, tags, source, n, joint, text, common_pos, family_pos, bits, params=None):
    """Run a compiled V2 policy against all admitted events."""
    return _run(*_prepare(p, tags, source, n, joint, text, common_pos, family_pos, bits), params)


def evaluate_many(p, tags, source, n, joint, text, common_pos, family_pos, bits, policies):
    """Share input feature preparation across {name: parameter_changes}."""
    p, obs = _prepare(p, tags, source, n, joint, text, common_pos, family_pos, bits)
    return {name: _run(p, obs, params) for name, params in policies.items()}


class _ScoreReplay:
    """The native scalar reference receives only an indexed historical score."""

    def __init__(self, spec):
        self.model = spec["jev_model"]
        self.questions = next(n["questions"] for n in spec["nodes"] if n["id"] == "scorer")
        self.calls = 0

    def judge(self, state, questions, model=None):
        if (model != self.model or questions != self.questions or
                list(questions["verdict"]["criteria"]) != ["attack", "benign"] or
                set(state) != {"source", "log"}):
            raise ValueError("Unexpected model, question or input")
        self.calls += 1
        p = self.score
        return {"answers": {"verdict": {
            "type": "choice", "choice": "attack" if p >= .5 else "benign",
            "probabilities": {"attack": p, "benign": 1.0 - p}}}}


def compare_reference(p, tags, source, n, joint, text, common_pos, family_pos, bits,
                      params=None, *, sample_size=128, seed=42):
    """Cross-check native PipelineRuntime on a deterministic, label-blind sample.

    Reported evaluation metrics must come from evaluate() over the entire input.
    Set sample_size=None to check every row with the scalar reference as well.
    """
    p, obs = _prepare(p, tags, source, n, joint, text, common_pos, family_pos, bits)
    out = _run(p, obs, params)
    if sample_size is None:
        sample_size = len(p)
    if type(sample_size) is not int or sample_size < 1 or not len(p):
        raise ValueError("Non-empty check required")
    if sample_size >= len(p):
        indices = np.arange(len(p))
    else:
        # Check positive examples of rare branches before uniformly sampling.
        rare = [out["demote"] & out["extra"], *(obs[k] for k in _LINKS),
                *(out[k] for k in ("network", "host", "agreement", "execve", "would_withdraw"))]
        ix = [int(np.argmax(col)) for col in rare if col.any()]
        ix.extend(np.random.default_rng(seed).choice(len(p), sample_size, replace=False).tolist())
        indices = np.asarray(list(dict.fromkeys(ix))[:sample_size])
    spec = build_spec(params, text_dtype=obs["text"].dtype.name)
    client = _ScoreReplay(spec)
    runtime = PipelineRuntime(spec, client, max_workers=1)
    diff = dict.fromkeys(out, 0)
    for i in indices:
        row = {k: v[i].item() for k, v in obs.items()}
        row.update(source=str(source[i]), log="historical-score")
        client.score = float(p[i])
        ref = runtime.run(row)
        reference = {**ref["nodes"], **ref["output"]}
        for k, col in out.items():
            diff[k] += int(col[i].item() != reference[k])
    if any(diff.values()) or client.calls != len(indices):
        raise RuntimeError(f"JevHarness V2 mismatch on {len(indices)} rows: {diff}, calls={client.calls}")
    return {"checked": len(indices), "total": len(p), "differences": diff,
            "spec_sha256": spec_hash(spec), "seed": seed, "calls": client.calls,
            "indices_sha256": hashlib.sha256(indices.astype("<i8").tobytes()).hexdigest()}
