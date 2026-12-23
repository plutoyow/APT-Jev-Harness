"""APT-Jev Harness DNS witnesses. Read only precomputed transaction evidence, never test labels.

Evaluate each row against one recorded sensor scope. DNS links exactly one
positive typed response to an event within two seconds of evidence time.
We require both a clean, dense local answer reference and additional
endpoint corroboration or a consistent earlier client/resolver history.
Whether to withdraw an alert belongs to the calling JevHarness policy.
"""
from pathlib import Path
from functools import lru_cache
import numpy as np

def _assert(ok, message):
    if not ok:
        raise ValueError('APT-Jev Harness network: ' + message)


def _rule(x, cols, dense, witness):
    """All vectors have the order of the projected DNS positive DNS joins."""
    n = len(dense)
    _assert(dense.shape == witness.shape == (n,) and dense.dtype == witness.dtype == bool,
            'bad evidence layout')
    _assert(x.shape == (n, len(cols)) and len(set(cols)) == len(cols)
            and np.isfinite(x).all(), 'bad history layout')

    def c(k):
        return x[:, cols.index(k)]

    linked = ((c('d4_link_2s') == 1) & (c('d4_ambiguous_2s') == 0)
              & (c('num_answers') >= 1) & (c('time_gap_ms') >= 0)
              & (c('time_gap_ms') <= 2000))
    clean = dense & linked
    # The repeat flag also checks previous failures, elapsed span and prior
    # actor confirmations on endpoint rows. No matching via DNS name alone.
    same = ((c('d4_repeat_2s') == 1) & (c('d4_span_2s') >= 10)
            & (c('d4_prior_2s') >= 3)
            & (c('d4_answer_prior_2s') == c('d4_prior_2s')))
    strict = clean & (witness | same)
    # Diagnostic only. Several clients previously got successful replies,
    # but full endpoint witnesses or equality of historical answers is absent.
    peers = ((c('good_before') >= 3) & (c('good_before') == c('multi_before'))
             & (c('multi_host') >= 2))
    return strict, strict | (clean & peers)
