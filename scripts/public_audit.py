"""Explicit publication allowlist and targeted secret/private-data checks.
A conservative heuristic, not a substitute for human review or a dedicated scanner.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import gzip
import io
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
from common import ROOT,source_hash
EXCLUDED={'.git','.cache','.local','__pycache__','bin'}

PATTERNS=[re.compile(rb'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----'),
          re.compile(rb'gh[pousr]_[A-Za-z0-9]{30,}'),re.compile(rb'AKIA[0-9A-Z]{16}'),
          re.compile(rb'sk-[A-Za-z0-9_-]{35,}')]
DENIED_PARTS={'private','research','control','.codex','raw','resume'}
ALLOWED_BINARY={'.gz'}
MAX_OBJECTS = 10_000
MAX_FILE = 2_000_000
ALLOWLIST = 'verification/public_allowlist.json'
LICENSES = ('LICENSE', 'THIRD_PARTY_NOTICES.md')
SCANNER_CONFIG = '[extend]\nuseDefault = true\n'


def private_path(path):
    return any(part.lower() in DENIED_PARTS for part in PurePosixPath(path).parts) or 'resume' in path.lower()


def path_name(name):
    path = PurePosixPath(name)
    return bool(name) and not path.is_absolute() and path.as_posix() == name and '..' not in path.parts and '\\' not in name

def problems(path:str,data:bytes)->list[str]:
    bad=[]
    if private_path(path):bad.append('private path')
    if len(data)>MAX_FILE:bad.append('unreviewed oversized file')
    if Path(path).suffix in ALLOWED_BINARY:
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as f: unpacked=f.read(8_000_001)
            if len(unpacked)>8_000_000:bad.append('compressed evidence exceeds review cap')
            elif any(p.search(unpacked) for p in PATTERNS):bad.append('credential pattern in compressed evidence')
        except (OSError, EOFError):bad.append('invalid compressed evidence')
    else:
        try:data.decode('utf-8')
        except UnicodeDecodeError:bad.append('unapproved binary')
        if any(p.search(data) for p in PATTERNS):bad.append('credential or private-data pattern')
    return bad

def git(*args, input_bytes=None):
    result = subprocess.run(['git', '--no-replace-objects', *args], cwd=ROOT,
                            input=input_bytes, capture_output=True, check=True, timeout=20)
    result.check_returncode()
    return result.stdout


def tree_rows(raw):
    rows = raw.split(b'\0')
    if rows[-1]:
        raise ValueError('incomplete Git tree inventory')
    for row in rows[:-1]:
        fields, name = row.split(b'\t', 1)
        mode, kind, oid = fields.decode('ascii').split()
        yield name.decode('utf-8'), mode, kind, oid


def tree(revision):
    return tree_rows(git('ls-tree', '-r', '-z', '--full-tree', revision))


def object_headers(oids):
    headers = git('cat-file', '--batch-check', input_bytes=('\n'.join(oids) + '\n').encode()).decode('ascii').splitlines()
    if len(headers) != len(oids):
        raise ValueError('incomplete Git object inventory')
    for expected, header in zip(oids, headers, strict=True):
        oid, kind, size = header.split()
        if expected != oid or not size.isdecimal():
            raise ValueError('Git object identity or size differs')
        yield oid, kind, int(size)


def objects(headers):
    # Read bounded groups, keeping fixed memory even when history is large.
    for start in range(0, len(headers), 16):
        group = headers[start:start + 16]
        payload = git('cat-file', '--batch', input_bytes=('\n'.join(row[0] for row in group) + '\n').encode())
        with io.BytesIO(payload) as stream:
            for oid, kind, size in group:
                if stream.readline() != f'{oid} {kind} {size}\n'.encode():
                    raise ValueError('Git object header differs')
                raw = stream.read(size)
                if len(raw) != size or stream.read(1) != b'\n':
                    raise ValueError('truncated Git object')
                yield oid, kind, raw
            if stream.read(1):
                raise ValueError('unexpected Git object payload')


def refs(git_command=git):
    lines = git_command('for-each-ref', '--format=%(refname) %(objectname)').decode('utf-8').splitlines()
    return dict(line.split(' ', 1) for line in lines)


def tip_oids(commit, ref_tips):
    tips = sorted(set(ref_tips.values()) | {commit})
    if not tips or len(tips) > 300 or any(not re.fullmatch('[0-9a-f]{40}', tip) for tip in tips):
        raise ValueError('Git ref scope exceeds admission or contains invalid IDs')
    return tips


def scanner_command(tips):
    return ['gitleaks', 'git', '--redact=100', '--no-banner', '--no-color', '--ignore-gitleaks-allow',
            '--log-opts=' + ' '.join(['--full-history', *tips]), '.']


def require_clean():
    if git('rev-parse', '--is-shallow-repository').strip() != b'false' or git('status', '--porcelain', '-uall'):
        raise ValueError('release export requires a complete clean Git checkout')
    for name in ('.gitleaks.toml', '.gitleaksignore'):
        path = ROOT / name
        if path.exists() or path.is_symlink():
            raise ValueError('unexpected repository scanner configuration or ignore file')


def scope():
    commit = git('rev-parse', 'HEAD').decode('ascii').strip()
    ref_tips = refs()
    return commit, ref_tips, tip_oids(commit, ref_tips)


def scan():
    require_clean()
    commit, ref_tips, tips = scope()
    env = os.environ.copy()
    env.pop('GITLEAKS_CONFIG', None)
    env['GITLEAKS_CONFIG_TOML'] = SCANNER_CONFIG
    env['GIT_NO_REPLACE_OBJECTS'] = '1'
    version = subprocess.run(['gitleaks', 'version'], cwd=ROOT, env=env, capture_output=True,
                             check=True, timeout=10).stdout.decode('ascii').strip()
    argv = scanner_command(tips)
    result = subprocess.run(argv, cwd=ROOT, env=env, capture_output=True, timeout=90)
    sys.stderr.buffer.write(result.stderr)
    require_clean()
    if (commit, ref_tips, tips) != scope():
        raise ValueError('Git publication scope changed during scanner run')
    print(json.dumps({'schema_version': 1, 'evidence_type': 'secret_scan', 'source': source_hash(),
                      'commit': commit, 'refs': ref_tips, 'version': version, 'argv': argv,
                      'git_no_replace_objects': env['GIT_NO_REPLACE_OBJECTS'] == '1',
                      'configuration_sha256': hashlib.sha256(SCANNER_CONFIG.encode()).hexdigest(),
                      'stdout_sha256': hashlib.sha256(result.stdout).hexdigest(), 'exit_code': result.returncode,
                      'status': 'PASS' if result.returncode == 0 else 'FAIL'}, indent=2))
    return result.returncode


def history_audit(tips, findings, release):
    oids = git('rev-list', '--objects', '--no-object-names', *tips).decode('ascii').splitlines()
    if not oids or len(oids) > MAX_OBJECTS:
        raise ValueError('history scan cap exceeded or history is empty')
    headers = list(object_headers(oids))
    commits = [oid for oid, kind, _ in headers if kind == 'commit']
    aliases = {}
    if release:
        # rev-list names only one alias for a reused object. Inspect the names
        # and modes from every unique committed tree independently of content.
        trees = set(git('log', '--format=%T', *tips).decode('ascii').splitlines())
        entries_checked = 0
        for revision in sorted(trees):
            for name, mode, kind, oid in tree(revision):
                entries_checked += 1
                if entries_checked > 1_000_000:
                    raise ValueError('historical path inventory exceeds admission')
                if not path_name(name) or private_path(name) or kind != 'blob' or mode not in ('100644', '100755'):
                    findings.append({'path': name, 'issue': 'invalid historical export path or mode'})
                aliases.setdefault(oid, set()).add(name)
    else:
        for row in git('rev-list', '--objects', *tips).decode('utf-8').splitlines():
            oid, _, name = row.partition(' ')
            if name:
                aliases[oid] = {name}
    bounded = []
    for oid, kind, size in headers:
        if kind == 'tree':
            continue
        if size > MAX_FILE:
            findings.append({'object': oid, 'issue': 'oversized historical object'})
            raise ValueError('oversized historical object cannot be audited')
        bounded.append((oid, kind, size))
    checked = 0
    for oid, kind, raw in objects(bounded):
        # Reused contents can have different suffix policies across aliases.
        names = aliases.get(oid, {oid})
        for name in names:
            for issue in problems(name, raw):
                findings.append({'path': name, 'object': oid, 'issue': 'historical ' + issue})
        checked += kind == 'blob'
    return checked, len(commits), sum(map(len, aliases.values()))


def entries():
    def failed(error):
        raise error

    for parent, dirs, names in os.walk(ROOT, onerror=failed, followlinks=False):
        for name in dirs[:]:
            if name in EXCLUDED:
                dirs.remove(name)
                continue
            path = Path(parent) / name
            if path.is_symlink() or getattr(path, 'is_junction', lambda: False)():
                dirs.remove(name)
                yield path, True
        for name in names:
            if name not in EXCLUDED:
                path = Path(parent) / name
                yield path, path.is_symlink()


def main(argv=())->int:
    cli = argparse.ArgumentParser(description=__doc__)
    mode = cli.add_mutually_exclusive_group()
    mode.add_argument('--release', action='store_true', help='Require a clean, complete committed export')
    mode.add_argument('--scan', action='store_true', help='Scan all captured publication refs with Gitleaks')
    args = cli.parse_args(argv)
    if args.scan:
        try:
            return scan()
        except (OSError, ValueError, subprocess.SubprocessError):
            print(json.dumps({'status': 'FAIL', 'issue': 'source or Gitleaks scan could not complete'}))
            return 1
    release = args.release
    findings = []
    report = {'schema_version':1, 'evidence_type':'export_audit', 'audit_mode':'release' if release else 'working',
              'allowlist_audited':False, 'history_audited':False, 'history_status':'NOT RUN', 'findings':findings,
              'scope':'Explicit export paths and targeted Git content checks.'}
    try:
        report['source'] = source_hash()
        manifest = (ROOT / ALLOWLIST).read_bytes()
        names = json.loads(manifest)['files']
        if not isinstance(names, list) or not all(isinstance(name, str) and path_name(name) for name in names):
            raise ValueError('invalid allowlist paths')
        allowed = set(names)
        if len(allowed) != len(names):
            raise ValueError('duplicate allowlist path')
        commit, ref_tips, tips = scope()
        report.update(commit=commit, refs=ref_tips, allowlist_sha256=hashlib.sha256(manifest).hexdigest())
        committed = {}
        if release:
            require_clean()
            for name, mode, kind, oid in tree(commit):
                if not path_name(name) or kind != 'blob' or mode not in ('100644', '100755'):
                    findings.append({'path': name, 'issue': 'invalid committed export path or mode'})
                committed[name] = oid
            report['tree'] = git('rev-parse', f'{commit}^{{tree}}').decode('ascii').strip()
        actual = {}
        for path, linked in entries():
            name = path.relative_to(ROOT).as_posix()
            if linked or not path.is_file():
                findings.append({'path': name, 'issue': 'linked or nonregular export path'})
                continue
            if path.stat().st_size > MAX_FILE:
                findings.append({'path': name, 'issue': 'oversized export file'})
                continue
            raw = path.read_bytes()
            actual[name] = hashlib.sha256(raw).hexdigest()
            if release and committed.get(name) != hashlib.sha1(f'blob {len(raw)}\0'.encode() + raw).hexdigest():
                findings.append({'path': name, 'issue': 'worktree bytes differ from committed export'})
            for issue in problems(name, raw):
                findings.append({'path': name, 'issue': issue})
        for name in sorted(allowed ^ actual.keys()):
            findings.append({'path': name, 'issue': 'unallowlisted or missing export path'})
        if release:
            for name in sorted(committed.keys() - allowed):
                findings.append({'path': name, 'issue': 'committed path is missing from export allowlist'})
            report['licenses'] = {name: actual[name] for name in LICENSES}
            report['files'] = actual
        report.update(allowlist_audited=True, current_tree_files=len(actual))
        blobs, commits, aliases = history_audit(tips, findings, release)
        if (commit, ref_tips, tips) != scope():
            raise ValueError('Git publication scope changed during audit')
        if release and git('status', '--porcelain', '-uall'):
            raise ValueError('Git checkout changed during audit')
        report.update(history_audited=True, history_status='PASS', history_blobs_checked=blobs,
                      history_commits_checked=commits, history_path_associations=aliases)
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        # Retain coverage state without emitting potentially sensitive Git diagnostics.
        findings.append({'path': 'audit', 'issue': 'source, manifest or history audit could not complete'})
        report['history_status'] = 'INCOMPLETE'
    report['status'] = 'FAIL' if findings else 'PASS'
    print(json.dumps(report, indent=2))
    return int(bool(findings))


if __name__=='__main__':
    raise SystemExit(main(sys.argv[1:]))
