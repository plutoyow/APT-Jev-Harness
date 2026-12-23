"""Inference-only event_gate. One physical event stream per call."""
from .gate import config, NAMES
from .gate_bank import support
from .gate_raw import replay_domain

def filter_domain(events,count):
    if count<=0:
        raise ValueError("empty observation domain")
    cfg=config()
    support(-1)
    return replay_domain(events,count,cfg)
