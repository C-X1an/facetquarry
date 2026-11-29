"""Target four critical defects in disposable source copies, never the real branch."""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
from datetime import datetime, timezone
import re
import shutil
import tempfile
import time
from common import ROOT, run, source_files, source_hash

MUTATIONS = [
    ('tenant', 'internal/engine/types.go', 'if g.Tenant == tenant {', 'if true {', 'TestTenantScope'),
    ('filter', 'internal/engine/types.go', 'if len(f) == 0 {', 'if len(f) >= 0 {', 'TestExactAndTies'),
    ('exact-label', 'internal/engine/search.go', 'r.Exact = false', 'r.Exact = true', 'TestBudget'),
    ('budget', 'internal/engine/search.go', 'if w.used >= w.budget {', 'if w.used > w.budget {', 'TestBudget'),
]
ASSERTIONS = {'tenant': b'beta boundary', 'filter': b'filter mismatch:',
              'exact-label': b'false exact:', 'budget': b'overspent:'}


def expected_failure(name, test, stdout):
    if b'[build failed]' in stdout:
        return False
    failure = re.search(rb'^--- FAIL: ' + re.escape(test.encode()) + rb' \([^\r\n]*\)\r?\n', stdout, re.M)
    if failure is None:
        return False
    assertion = rb'^[ \t]+engine_test\.go:\d+: ' + re.escape(ASSERTIONS[name])
    for line in stdout[failure.end():].splitlines():
        if not line.startswith((b' ', b'\t')):
            break
        if re.match(assertion, line):
            return True
    return False


def capture(out, name, phase, command, copy, target):
    source_before = hashlib.sha256(target.read_bytes()).hexdigest()
    started = datetime.now(timezone.utc)
    result = run(command, cwd=copy, check=False, text=False)
    ended = datetime.now(timezone.utc)
    source_after = hashlib.sha256(target.read_bytes()).hexdigest()
    streams = {'stdout': result.stdout, 'stderr': result.stderr}
    for label, raw in streams.items():
        (out / f'{name}-{phase}.{label}').write_bytes(raw)
    return result, {'started_at': started.isoformat(), 'ended_at': ended.isoformat(), 'exit_code': result.returncode,
                    'file_sha256_before': source_before, 'file_sha256_after': source_after,
                    'streams': {label: hashlib.sha256(raw).hexdigest() for label, raw in streams.items()}}


def main() -> int:
    out=ROOT/'.local/mutation'/str(time.time_ns());out.mkdir(parents=True,exist_ok=True);results=[]
    initial=source_hash()
    with tempfile.TemporaryDirectory(dir=ROOT/'.cache/tmp') as d:
        copy=Path(d)
        for path in source_files():
            target=copy/path.relative_to(ROOT);target.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(path,target)
        for name,path,old,new,test in MUTATIONS:
            target=copy/path;original=target.read_bytes()
            if original.count(old.encode())!=1:raise RuntimeError(f'{name}: mutation anchor changed; repair explicitly')
            defect=original.replace(old.encode(),new.encode())
            command=['go','test','-count=1','./internal/engine','-run','^'+test+'$']
            baseline,before=capture(out,name,'before',command,copy,target)
            if baseline.returncode!=0:raise AssertionError(f'{name}: baseline failed; see retained command streams')
            try:
                target.write_bytes(defect)
                mutated,during=capture(out,name,'defect',command,copy,target)
            finally:
                target.write_bytes(original)
            restored,after=capture(out,name,'restored',command,copy,target)
            restored_bytes=target.read_bytes()
            killed=mutated.returncode==1 and expected_failure(name, test, mutated.stdout)
            ok=killed and restored.returncode==0 and restored_bytes==original
            results.append({'mutation':name,'test':test,'command':command,'before_exit':baseline.returncode,
                            'defect_exit':mutated.returncode,'restored_exit':restored.returncode,
                            'expected_assertion_failed':killed,'status':'PASS' if ok else 'FAIL',
                            'original_sha256':hashlib.sha256(original).hexdigest(),
                            'mutated_sha256':hashlib.sha256(defect).hexdigest(),
                            'restored_sha256':hashlib.sha256(restored_bytes).hexdigest(),
                            'phases':{'before':before,'defect':during,'restored':after}})
    if source_hash()!=initial:raise AssertionError('real source changed during mutation campaign')
    report={'schema_version':1,'evidence_type':'mutation_summary','source':initial,'controls':results,'scope':'four selected critical defects, not a whole-program mutation score',
            'status':'PASS' if all(x['status']=='PASS' for x in results) else 'FAIL'}
    (out/'summary.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report,indent=2))
    return 0 if report['status']=='PASS' else 1
if __name__=='__main__':raise SystemExit(main())
