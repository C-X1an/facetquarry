"""Capture real bounded command receipts. Raw output remains ignored/private.
Usage: python3 scripts/evidence.py --category unit --requirements AC-001 -- make test
Receipts prove execution provenance within a trusted host, not independent attestation.
"""
from __future__ import annotations
import argparse
from contextlib import ExitStack
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import signal
import subprocess
import sys
import time
import uuid
from common import ROOT, environment, source_hash

MAX_RETAINED_STDIN = 4 * 1024 * 1024

def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()

def git(*args: str) -> str | None:
    r = subprocess.run(['git', *args], cwd=ROOT, text=True, capture_output=True)
    return r.stdout.strip() if r.returncode == 0 else None


def observed_go_executable(command_env):
    executable = shutil.which('go', path=command_env.get('PATH'))
    if executable is None:
        return None
    try:
        selected = Path(executable).absolute()
        path = selected.resolve(strict=True)
        limit = 64 * 1024 * 1024
        if not path.is_file() or not 0 < path.stat().st_size <= limit:
            return None
        with path.open('rb') as stream:
            raw = stream.read(limit + 1)
        if 0 < len(raw) <= limit:
            return {'path': str(path), 'selected_path': str(selected), 'sha256': hashlib.sha256(raw).hexdigest()}
    except (OSError, RuntimeError):
        return None
    return None

def terminate(proc: subprocess.Popen, force: bool = False) -> None:
    if os.name == 'posix':
        try: os.killpg(proc.pid, signal.SIGKILL if force else signal.SIGTERM)
        except ProcessLookupError: pass
    elif os.name == 'nt':
        subprocess.run(['taskkill', '/PID', str(proc.pid), '/T', '/F'], capture_output=True, check=False)
    else:
        proc.kill() if force else proc.terminate()

def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument('--category', required=True)
    p.add_argument('--requirements', default='')
    p.add_argument('--timeout', type=int, default=600)
    p.add_argument('--progress-file', type=Path)
    p.add_argument('--progress-seconds', type=int, default=30)
    p.add_argument('--stdin-file', type=Path, help='Retain a bounded public-safe command input verbatim')
    p.add_argument('command', nargs=argparse.REMAINDER)
    a = p.parse_args(); command = a.command
    if not 1 <= a.progress_seconds <= 60: p.error('progress interval must be1..60seconds')
    if command and command[0] == '--': command = command[1:]
    if not command: p.error('command required')
    # Never run commands containing credential literals; this wrapper is not a redactor.
    run_id = dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '-' + uuid.uuid4().hex[:10]
    folder = ROOT / '.local' / 'evidence' / run_id
    folder.mkdir(parents=True, mode=0o700)
    stdout = folder / 'stdout.txt'; stderr = folder / 'stderr.txt'
    start = dt.datetime.now(dt.timezone.utc).isoformat(); before = source_hash()
    commit_before = git('rev-parse', 'HEAD')
    git_status_before = git('status', '--porcelain')
    command_env = environment()
    go_before = observed_go_executable(command_env) if command[0] == 'go' else None
    invocation = [go_before['path'], *command[1:]] if go_before is not None else command
    versions = {}
    go_probe = go_before['path'] if go_before is not None else 'go'
    for name, args in {'go': [go_probe, 'version'], 'python': [sys.executable, '--version'], 'git': ['git', '--version']}.items():
        try:
            r = subprocess.run(args, cwd=ROOT, env=command_env, text=True, capture_output=True, timeout=10)
            versions[name] = r.stdout.strip() if r.returncode == 0 else 'UNAVAILABLE'
        except (OSError, subprocess.TimeoutExpired): versions[name] = 'UNAVAILABLE'
    monotonic = time.monotonic(); reason = None; last_progress = monotonic; updates = 0; progress_error = None
    stdin_record = None
    with stdout.open('wb') as out, stderr.open('wb') as err, ExitStack() as handles:
        try:
            child_stdin = None
            if a.stdin_file is not None:
                with a.stdin_file.open('rb') as source:
                    raw_input = source.read(MAX_RETAINED_STDIN + 1)
                if len(raw_input) > MAX_RETAINED_STDIN:
                    raise ValueError('requested stdin exceeds retention admission')
                captured = folder / 'stdin.txt'
                with captured.open('xb') as retained:
                    retained.write(raw_input)
                child_stdin = handles.enter_context(captured.open('rb', buffering=0))
                if child_stdin.read(len(raw_input) + 1) != raw_input:
                    raise ValueError('retained stdin differs before command launch')
                child_stdin.seek(0)
                stdin_record = {'sha256': hashlib.sha256(raw_input).hexdigest(), 'bytes': len(raw_input)}
            proc = subprocess.Popen(invocation, cwd=ROOT, env=command_env, stdin=child_stdin, stdout=out, stderr=err,
                                    start_new_session=(os.name == 'posix'))
            while proc.poll() is None:
                if a.progress_file and time.monotonic() - last_progress >= a.progress_seconds:
                    last_progress = time.monotonic()
                    try:
                        if a.progress_file.is_file():
                            with a.progress_file.open('rb') as progress_stream: raw = progress_stream.read(8193)
                            if len(raw) > 8192: raise ValueError('progress file exceeds bound')
                            progress = json.loads(raw)
                            keys = ('source','profile','concurrency','execution_id','group','cell','phase',
                                    'completed_cells','failed_cells','expected_cells','phase_started_at','phase_seconds')
                            print(json.dumps({'benchmark_progress': {key: progress[key] for key in keys if key in progress}}),flush=True)
                            updates += 1
                    except (OSError, ValueError, TypeError) as error:
                        progress_error = type(error).__name__ + ': ' + str(error)
                if time.monotonic() - monotonic > a.timeout:
                    reason = 'timeout'; terminate(proc); break
                if stdout.stat().st_size + stderr.stat().st_size > 16 * 1024 * 1024:
                    reason = 'output_limit'; terminate(proc); break
                time.sleep(0.1)
            try: code = proc.wait(timeout=5)
            except subprocess.TimeoutExpired: terminate(proc, force=True); code = proc.wait()
            if child_stdin is not None:
                child_stdin.seek(0)
                if child_stdin.read(len(raw_input) + 1) != raw_input:
                    err.write(b'Retained stdin differs after command execution.\n')
                    reason = reason or 'stdin_changed'
        except OSError as exc:
            code = 127; reason = type(exc).__name__; err.write(str(exc).encode())
        except ValueError as exc:
            code = 2; reason = type(exc).__name__; err.write(str(exc).encode())
    after = source_hash()
    record = {'schema_version': 1, 'evidence_type': 'command', 'run_id': run_id, 'category': a.category,
              'requirements': [x for x in a.requirements.split(',') if x],
              'commit_before': commit_before, 'git_status_before': git_status_before,
              'commit': git('rev-parse', 'HEAD'), 'git_status': git('status', '--porcelain'),
              'source_before': before, 'source_after': after,
              'command': command, 'cwd': str(ROOT), 'environment': {'system': platform.system(), 'machine': platform.machine(), 'versions': versions},
              'started_at': start, 'ended_at': dt.datetime.now(dt.timezone.utc).isoformat(),
              'duration_seconds': time.monotonic()-monotonic, 'exit_code': code,
              'stdout': str(stdout.relative_to(ROOT)), 'stderr': str(stderr.relative_to(ROOT)),
              'stdout_sha256': sha(stdout), 'stderr_sha256': sha(stderr),
              'status': 'PASS' if code == 0 and reason is None and before == after else 'FAIL',
              'termination_reason': reason, 'scope': 'command only; not whole-product release approval'}
    if command[0] == 'go':
        record['environment']['go_executable'] = go_before
        record['go_executable_after'] = observed_go_executable(command_env)
        record['invoked_executable'] = invocation[0]
    if stdin_record is not None:
        record['retained_stdin'] = stdin_record
    if a.progress_file:
        record['progress_observation'] = {'updates': updates, 'last_error': progress_error,
                                          'scope': 'Best-effort diagnostics; no qualification authority.'}
    (folder/'receipt.json').write_text(json.dumps(record, indent=2)+'\n')
    manifest = ROOT/'.local/evidence/run_manifest.jsonl'
    # Single heavy writer policy also prevents concurrent append interleaving.
    with manifest.open('a') as f: f.write(json.dumps(record, separators=(',', ':'))+'\n')
    print(json.dumps(record, indent=2))
    return 0 if record['status'] == 'PASS' else (code if code > 0 else 1)
if __name__ == '__main__': raise SystemExit(main())
