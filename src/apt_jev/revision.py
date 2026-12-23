"""Revision after rejected DNS proxy. Preserve the frozen V2 expressions, restrict the input evidence."""
import numpy as np
from .fusion import FEATURES

DETAIL = {k:list(v) for k,v in FEATURES.items()}
DETAIL['audit_ctx'] += ['host','subject','success','role','regular','repeat','span_s']
DETAIL['conn_ctx'] += ['rej','fail','sf']
DETAIL['dns_ctx'] += ['ok','uid','proc_peer','typed']
DETAIL['process_ctx'] += ['same_n','span_s','gap_s','guid','user','image','host','file','registry','module']

def qualified(f, h, source, side, risk, cuts, calibrator):
    """Require an actual, successful, recurring DNS query plus a prior process or UID observation.

    In particular a stable resolver never suppresses a network connection.
    The subject-only audit path and orphan process repetition remain distinct diagnostics.
    """
    if risk.shape != source.shape or not np.isfinite(risk).all() or np.any((risk<0)&side['supported']) or (risk>1).any():
        raise ValueError('Invalid context scores')
    if any(v.shape!=risk.shape or not np.isfinite(v).all() for v in h.values()):
        raise ValueError('Invalid history')
    guard=cuts['guard']
    eligible = side['supported'] & (side['lr']<guard['lr']) & (side['tree']<guard['tree'])
    # Require agreement across the three risk scores.
    limits=calibrator['global']['cuts']
    global_low = (side['lr']<limits['lr']) & (side['tree']<limits['tree']) & (risk<limits['risk'])
    ctx = dict(f)
    ctx['supported'] = side['supported'] & (~eligible | global_low)
    query = (f['dns_repeat'] & (h['dns_ctx_query']==1) & (h['dns_ctx_typed']==1) & (h['dns_ctx_ok']==1) &
             (((h['dns_ctx_actor']==1) & (h['dns_ctx_proc_peer']==1)) |
              ((h['dns_ctx_uid']==1) & (h['dns_ctx_ambiguous']==0))))
    ctx['dns_repeat'] = query
    # A successful, repeated SYSCALL by the same subject does not establish transaction identity.
    subject = ((h['audit_ctx_host']==1) & (h['audit_ctx_subject']==1) & (h['audit_ctx_role']==1) & (h['audit_ctx_strength']==1) &
               (h['audit_ctx_success']==1) & (h['audit_ctx_priv_change']==0) & (h['audit_ctx_sensitive']==0))
    repeat = ((h['process_ctx_guid']==1) & (h['process_ctx_host']==1) & (h['process_ctx_image']==1) & (h['process_ctx_user']==1) &
               (h['process_ctx_repeat']==1) & (h['process_ctx_conflict']==0) & (h['process_ctx_same_n']>=32) &
               (h['process_ctx_span_s']>=300) & (h['process_ctx_gap_s']>=0) & (h['process_ctx_gap_s']<=120))
    class_low=np.zeros(len(source),bool)
    risk_low=class_low.copy()
    for key,cl in calibrator['sources'].items():
        if cl['active']:
            lim=cl['cuts']
            close = (source==key) & side['supported'] & (risk<lim['risk'])
            risk_low |= close
            class_low |= close & (side['lr']<lim['lr']) & (side['tree']<lim['tree'])
    return ctx,dict(subject=subject,repeat=repeat,class_low=class_low,risk_low=risk_low,
                    ctx_protect=eligible & ~global_low,query=query)
