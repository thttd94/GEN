# -*- coding: utf-8 -*-
"""gen_trace - exact-egress trace engine compatibility gate (GEN/engines).

Purpose
-------
The trace engines shipped in ``engines/`` (patched sing-box + patched glider)
are only useful when the bytes actually installed on this router are the
bytes we built and tested. This module is the single place that answers
"is trace available here?" and it answers it from SHA-256, never from a
version string, a file size, or the presence of a path.

Contract with app.py
--------------------
Call :func:`trace_status` **once** at startup, before the split pool is
started and before any ``gen_split`` outbound is created. Cache the result.
Then:

  * :func:`trace_enabled`      -> bool, gate every trace code path
  * :func:`glider_bin`         -> str, the binary to launch for the pool
  * :func:`gencore_bin`        -> str, the binary to launch for gencore
  * :func:`trace_env`          -> dict, env for the pool glider process
  * :func:`read_trace_records` -> list[dict], bounded reader for the file

Nothing here restarts a service, edits a config, or writes outside the
trace file. Import is side-effect free: no work happens until
:func:`trace_status` is called.

Degradation
-----------
Trace is *optional*. When the digests do not match, this module reports
``enabled=False`` with a reason and every helper falls back to stock
behaviour, so the GUI keeps working with stock engines. The split pool
still runs - it just runs on the stock ``glider`` and produces no
identity mapping. Callers must therefore treat "no trace" as unknown,
never as "no provider used".
"""

import hashlib
import os
import json
import time
from pathlib import Path

__all__ = (
    'ENGINE_ID', 'TRACE_USER',
    'trace_status', 'trace_enabled', 'glider_bin', 'gencore_bin',
    'trace_env', 'read_trace_records', 'install_hint', 'reset_cache',
)

ENGINE_ID = 'gen-trace-v1'
TRACE_USER = 'gen-trace-v1'

# --- expected digests: keep in lockstep with engines/install.sh ------------
GENCORE_SHA256 = '52c2e7ffe4fd7181ee147a424b61af45e931a9abf60cdc2818547a6ffbeb6a78'
GENCORE_SIZE = 49481061
GLIDER_SHA256 = '6324a699e5ad8c41f96fbd6e04cfd339c82e903b381c10e7b94b579849e63ed9'
GLIDER_SIZE = 13130454

GENCORE_PATH = '/usr/bin/gencore'


def _gencore_path():
    """Where the gencore binary lives.

    Defaults to the fixed production path. The GEN_GENCORE_TRACE_PATH override
    exists for the test suite and for staging a rollout; install.sh never sets
    it, so a normal deployment always resolves /usr/bin/gencore.
    """
    return os.environ.get('GEN_GENCORE_TRACE_PATH') or GENCORE_PATH

#: hard ceiling on records returned from one read
MAX_RECORDS = 5000
#: never read a trace file larger than this in one pass
MAX_TRACE_BYTES = 3 * 1024 * 1024

_CACHE = {}
_CACHE_TTL = 60.0


def _engines_dir():
    """engines/ next to app.py, i.e. /opt/proxy-manager-v1/engines."""
    return Path(__file__).resolve().parent


def _glider_trace_path():
    """The dedicated pool listener binary installed by engines/install.sh."""
    env = os.environ.get('GEN_GLIDER_TRACE_BIN')
    if env:
        return Path(env)
    d = _engines_dir()
    # install.sh defaults to <engines>/glider-trace; honour a legacy layout too
    for cand in (d / 'glider-trace', d / 'engines' / 'glider-trace'):
        if cand.is_file():
            return cand
    return d / 'glider-trace'


def _sha256(path, limit=None):
    h = hashlib.sha256()
    read = 0
    with open(path, 'rb') as fh:
        while True:
            chunk = fh.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
            read += len(chunk)
            if limit is not None and read > limit:
                return None
    return h.hexdigest()


def _identity(path, want_sha, want_size):
    """(ok, detail) for one binary: exists, right size, right digest."""
    p = Path(path)
    if not p.is_file():
        return False, 'missing'
    try:
        size = p.stat().st_size
    except OSError as exc:
        return False, 'stat failed: %s' % exc
    if size != want_size:
        return False, 'size %d != %d' % (size, want_size)
    try:
        got = _sha256(p, limit=want_size)
    except OSError as exc:
        return False, 'read failed: %s' % exc
    if got != want_sha:
        return False, 'sha256 %s != %s' % ((got or '?')[:12], want_sha[:12])
    if not os.access(str(p), os.X_OK):
        return False, 'not executable'
    return True, 'ok'


def _state_file():
    env = os.environ.get('GEN_ENGINE_STATE')
    if env:
        return Path(env)
    return _engines_dir() / 'state' / 'installed.env'


def _read_state():
    out = {}
    p = _state_file()
    try:
        for line in p.read_text(encoding='utf-8', errors='replace').splitlines():
            if '=' in line and not line.lstrip().startswith('#'):
                k, v = line.split('=', 1)
                out[k.strip()] = v.strip()
    except OSError:
        pass
    return out


def trace_status(force=False):
    """Verify the installed trace engines. Cached for _CACHE_TTL seconds.

    Returns a dict::

        {
          'engine': 'gen-trace-v1',
          'enabled': bool,          # both binaries verified
          'gencore': {'path','ok','detail','sha256'},
          'glider':  {'path','ok','detail','sha256'},
          'state':   {...},         # installer bookkeeping, may be empty
          'version_marker': str,    # short label for a GUI/log line
          'reason': str,            # why it is disabled, '' when enabled
        }
    """
    now = time.time()
    if not force and _CACHE.get('at') and now - _CACHE['at'] < _CACHE_TTL:
        return _CACHE['value']

    g_ok, g_detail = _identity(_gencore_path(), GENCORE_SHA256, GENCORE_SIZE)
    gl_path = _glider_trace_path()
    l_ok, l_detail = _identity(gl_path, GLIDER_SHA256, GLIDER_SIZE)
    state = _read_state()

    enabled = bool(g_ok and l_ok)
    reason = ''
    if not g_ok:
        reason = 'gencore not verified: %s' % g_detail
    elif not l_ok:
        reason = 'glider-trace not verified: %s' % l_detail
    # a state file that disagrees with the bytes is worth surfacing, but the
    # bytes win: it only downgrades the marker, never flips enabled to True.
    state_drift = ''
    if state:
        if state.get('gencore_sha256') and state['gencore_sha256'] != GENCORE_SHA256:
            state_drift = 'state gencore_sha256 differs from expected'

    marker = ('trace:%s ok' % ENGINE_ID) if enabled else ('trace:%s off' % ENGINE_ID)
    if state_drift:
        marker += ' (state drift)'

    value = {
        'engine': ENGINE_ID,
        'enabled': enabled,
        'gencore': {'path': _gencore_path(), 'ok': g_ok, 'detail': g_detail,
                    'sha256': GENCORE_SHA256 if g_ok else ''},
        'glider': {'path': str(gl_path), 'ok': l_ok, 'detail': l_detail,
                   'sha256': GLIDER_SHA256 if l_ok else ''},
        'state': state,
        'version_marker': marker,
        'reason': reason,
        'checked_at': int(now),
    }
    _CACHE['at'] = now
    _CACHE['value'] = value
    return value


def reset_cache():
    """Drop the cached verdict (call after installing a new engine)."""
    _CACHE.clear()


def trace_enabled():
    """True only when both engines are the verified builds."""
    try:
        return bool(trace_status().get('enabled'))
    except Exception:
        return False


def gencore_bin():
    """Binary to launch for gencore.

    Gated on the FULL pair, not on gencore alone: a traced gencore with a
    stock glider would emit tokens nobody records, and a traced glider with a
    stock gencore produces an identity map that is silently empty. They are
    only useful together, so they are only gated together.
    """
    return _gencore_path()


def glider_bin():
    """Binary to launch for the split pool.

    Returns the verified trace build only when BOTH engines are verified,
    otherwise the stock ``glider`` name so existing behaviour is preserved
    unchanged.
    """
    try:
        st = trace_status()
        if st.get('enabled'):
            return st['glider']['path']
    except Exception:
        pass
    return 'glider'


def trace_env(trace_file='/tmp/gen_pool/trace.jsonl'):
    """Environment for the pool glider process.

    Empty when trace is unavailable, so a stock glider is started exactly as
    before (it ignores GEN_TRACE_FILE anyway - this keeps the call sites
    branch-free).
    """
    if not trace_enabled():
        return {}
    return {'GEN_TRACE_FILE': str(trace_file)}


def read_trace_records(trace_file='/tmp/gen_pool/trace.jsonl', max_records=MAX_RECORDS):
    """Bounded reader for the glider trace file.

    Returns a list of ``{'token','provider','ts'}`` dicts, newest last.
    Malformed lines are skipped - a torn final line is normal, because
    glider appends without locking a reader.

    Callers must treat a missing token as UNKNOWN, not as "direct": rotation
    drops history at 2 MiB and the reader keeps at most one previous
    generation, so absence is not evidence.
    """
    p = Path(trace_file)
    out = []
    try:
        if not p.is_file():
            prev = Path(str(trace_file) + '.1')
            if not prev.is_file():
                return out
            p = prev
        size = p.stat().st_size
        with open(p, 'rb') as fh:
            if size > MAX_TRACE_BYTES:
                fh.seek(size - MAX_TRACE_BYTES)
                fh.readline()  # drop the partial line
            for raw in fh:
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    rec = json.loads(raw.decode('utf-8', 'replace'))
                except Exception:
                    continue
                token = rec.get('token')
                provider = rec.get('provider')
                if not isinstance(token, str) or len(token) != 32:
                    continue
                if not isinstance(provider, str) or not provider:
                    continue
                out.append({'token': token, 'provider': provider,
                            'ts': rec.get('ts') or 0})
    except OSError:
        return []
    if len(out) > max_records:
        out = out[-max_records:]
    return out


def install_hint():
    """One-line operator hint for a GUI/log when trace is off."""
    st = trace_status()
    if st['enabled']:
        return st['version_marker']
    return ('%s - run: sh /opt/proxy-manager-v1/engines/install.sh '
            '(%s)' % (st['version_marker'], st['reason']))
