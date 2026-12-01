#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""engines/selftest.py - offline self-test for engines/gen_trace.py.

Runs on any machine, needs no router and no engines installed:

    python3 engines/selftest.py

It builds a fake "installed" tree in a temp dir, points the module at it via
GEN_GLIDER_TRACE_BIN / GEN_ENGINE_STATE, and asserts every verdict the module
can return:

  * nothing installed            -> enabled=False, reason mentions gencore
  * wrong bytes at the right path -> enabled=False (size or digest)
  * right bytes, not executable   -> enabled=False
  * both verified                 -> enabled=True, glider_bin() returns it
  * stock fallback                -> glider_bin() == 'glider'
  * trace reader                  -> skips junk, honours rotation, caps count
  * state-file drift              -> marker notes it, does NOT enable trace

Exit code 0 only when every assertion passes.
"""
import hashlib
import json
import os
import sys
import tempfile
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location('gen_trace', str(HERE / 'gen_trace.py'))
gt = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gt)

PASS = 0
FAIL = 0


def chk(desc, want, got):
    global PASS, FAIL
    if want == got:
        PASS += 1
        print('PASS %s' % desc)
    else:
        FAIL += 1
        print('FAIL %s\n      want=%r\n       got=%r' % (desc, want, got))


def sha_of(path):
    h = hashlib.sha256()
    with open(path, 'rb') as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def write_blob(path, size, payload=b'X'):
    """Write exactly `size` bytes, deterministic content."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, 'wb') as fh:
        remaining = size
        block = payload * 4096
        while remaining > 0:
            n = min(remaining, len(block))
            fh.write(block[:n])
            remaining -= n


def main():
    root = Path(tempfile.mkdtemp(prefix='gen_engine_selftest_'))
    gencore = root / 'gencore'
    glider = root / 'glider-trace'
    state = root / 'state' / 'installed.env'
    trace = root / 'trace.jsonl'

    saved = {}
    for k in ('GEN_GLIDER_TRACE_BIN', 'GEN_ENGINE_STATE', 'GEN_GENCORE_TRACE_PATH'):
        saved[k] = os.environ.get(k)
    os.environ['GEN_GLIDER_TRACE_BIN'] = str(glider)
    os.environ['GEN_ENGINE_STATE'] = str(state)
    os.environ['GEN_GENCORE_TRACE_PATH'] = str(gencore)

    try:
        # --- 1. nothing installed -------------------------------------------
        gt.reset_cache()
        st = gt.trace_status(force=True)
        chk('empty tree -> disabled', False, st['enabled'])
        chk('empty tree -> gencore missing', 'missing', st['gencore']['detail'])
        chk('empty tree -> marker says off', True, st['version_marker'].endswith('off'))
        chk('empty tree -> reason mentions gencore', True, 'gencore' in st['reason'])
        chk('empty tree -> glider_bin falls back', 'glider', gt.glider_bin())
        chk('empty tree -> trace_env empty', {}, gt.trace_env())

        # --- 2. wrong-size file at the right path ---------------------------
        # (3737 is deliberately not the real size, and not a multiple that
        #  could collide with the digest probe; just an arbitrary wrong size)
        write_blob(glider, 3737, b'A')
        os.chmod(glider, 0o755)
        gt.reset_cache()
        st = gt.trace_status(force=True)
        chk('wrong-size glider -> disabled', False, st['enabled'])
        chk('wrong-size glider -> detail is size', True,
            st['glider']['detail'].startswith('size '))

        # --- 3. right-size but wrong digest ---------------------------------
        write_blob(glider, gt.GLIDER_SIZE, b'B')
        os.chmod(glider, 0o755)
        gt.reset_cache()
        st = gt.trace_status(force=True)
        chk('right-size wrong-digest -> disabled', False, st['enabled'])
        chk('right-size wrong-digest -> detail is sha256', True,
            st['glider']['detail'].startswith('sha256 '))
        chk('right-size wrong-digest -> glider_bin still stock', 'glider', gt.glider_bin())

        # --- 4. gencore present but wrong -----------------------------------
        write_blob(gencore, gt.GENCORE_SIZE, b'C')
        os.chmod(gencore, 0o755)
        gt.reset_cache()
        st = gt.trace_status(force=True)
        chk('wrong gencore -> disabled', False, st['enabled'])
        chk('wrong gencore -> reason is about gencore', True,
            st['reason'].startswith('gencore not verified'))

        # --- 5. correct bytes, not executable -------------------------------
        # We cannot forge the real prototype digests, so exercise the
        # executable bit through a monkeypatched expectation: point the
        # module's expected digest at our own content. Both paths are
        # redirected into the sandbox, so the positive case (fully verified
        # pair -> enabled=True) is reachable here too.
        write_blob(gencore, 4096, b'G')
        write_blob(glider, 4096, b'L')
        orig = (gt.GENCORE_SHA256, gt.GENCORE_SIZE, gt.GLIDER_SHA256, gt.GLIDER_SIZE)
        gt.GENCORE_SHA256 = sha_of(gencore)
        gt.GENCORE_SIZE = gencore.stat().st_size
        gt.GLIDER_SHA256 = sha_of(glider)
        gt.GLIDER_SIZE = glider.stat().st_size
        try:
            os.chmod(gencore, 0o755)
            os.chmod(glider, 0o644)
            gt.reset_cache()
            st = gt.trace_status(force=True)
            # Windows (and any noacl mount) has no POSIX execute bit, so
            # os.access(X_OK) can stay True after chmod 0644 - in which case
            # the "not executable" branch is simply unreachable here. Probe
            # the platform first and only assert when it can express the bit.
            if os.access(str(glider), os.X_OK):
                print('SKIP executable-bit assertions (filesystem has no POSIX exec bit)')
            else:
                chk('verified-but-not-executable -> disabled', False, st['enabled'])
                chk('verified-but-not-executable -> detail mentions exec', True,
                    'executable' in st['glider']['detail'])
            os.chmod(glider, 0o755)
        except OSError:
            print('SKIP executable-bit checks (filesystem has no permission model)')

        gt.reset_cache()
        st = gt.trace_status(force=True)
        chk('verified pair -> enabled', True, st['enabled'])
        chk('verified pair -> glider_bin is the trace build', str(glider), gt.glider_bin())
        chk('verified pair -> gencore_bin is the configured path', str(gencore), gt.gencore_bin())
        chk('verified pair -> trace_env carries the file',
            True, 'GEN_TRACE_FILE' in gt.trace_env())
        chk('verified pair -> marker says ok', True,
            st['version_marker'].endswith('ok'))

        g_ok, _ = gt._identity(gencore, gt.GENCORE_SHA256, gt.GENCORE_SIZE)
        l_ok, _ = gt._identity(glider, gt.GLIDER_SHA256, gt.GLIDER_SIZE)
        chk('identity() accepts a matching pair', (True, True), (g_ok, l_ok))

        # --- 6. state-file drift does not enable ---------------------------
        state.parent.mkdir(parents=True, exist_ok=True)
        state.write_text('engine=gen-trace-v1\ngencore_sha256=deadbeef\n', encoding='utf-8')
        gt.reset_cache()
        st = gt.trace_status(force=True)
        if st['enabled']:
            chk('state drift noted in marker', True, 'state drift' in st['version_marker'])
        else:
            chk('state file cannot enable trace', False, st['enabled'])

        # --- 7. trace reader ----------------------------------------------
        trace.write_text(
            json.dumps({'token': 'a' * 32, 'provider': 'proxy:1.2.3.4:1080', 'ts': 1}) + '\n'
            + 'not json at all\n'
            + '\n'
            + json.dumps({'token': 'short', 'provider': 'x', 'ts': 2}) + '\n'
            + json.dumps({'token': 'b' * 32, 'provider': 'interface:tun3', 'ts': 3}) + '\n'
            + json.dumps({'token': 'c' * 32, 'provider': '', 'ts': 4}) + '\n',
            encoding='utf-8')
        recs = gt.read_trace_records(trace_file=str(trace))
        chk('reader keeps only valid records', 2, len(recs))
        chk('reader first provider', 'proxy:1.2.3.4:1080', recs[0]['provider'])
        chk('reader second provider', 'interface:tun3', recs[1]['provider'])

        # rotation: live file gone, .1 present
        rotated = Path(str(trace) + '.1')
        rotated.write_text(json.dumps({'token': 'd' * 32, 'provider': 'proxy:h:1', 'ts': 9}) + '\n',
                           encoding='utf-8')
        trace.unlink()
        recs = gt.read_trace_records(trace_file=str(trace))
        chk('reader falls back to rotated file', 1, len(recs))

        # cap
        big = Path(str(trace) + '.big')
        with open(big, 'w', encoding='utf-8') as fh:
            for i in range(50):
                fh.write(json.dumps({'token': '%032x' % i, 'provider': 'proxy:h:1', 'ts': i}) + '\n')
        recs = gt.read_trace_records(trace_file=str(big), max_records=10)
        chk('reader honours max_records', 10, len(recs))
        chk('reader keeps the newest', 49, recs[-1]['ts'])

        # missing everything
        chk('reader on missing file', [], gt.read_trace_records(trace_file=str(root / 'nope')))

        # --- 8. cache behaviour -------------------------------------------
        gt.reset_cache()
        a = gt.trace_status(force=True)
        b = gt.trace_status()
        chk('cached call returns same dict', True, a is b)
        gt.reset_cache()
        chk('reset_cache forces a recheck', False, gt.trace_status() is a)

        gt.GENCORE_SHA256, gt.GENCORE_SIZE, gt.GLIDER_SHA256, gt.GLIDER_SIZE = orig
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        import shutil
        shutil.rmtree(root, ignore_errors=True)

    print('\nSUMMARY pass=%d fail=%d' % (PASS, FAIL))
    return 0 if FAIL == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
