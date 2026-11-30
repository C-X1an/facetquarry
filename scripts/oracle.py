"""Independent exhaustive semantic oracle over actual Go CLI subprocess results."""
from __future__ import annotations
import argparse
import base64
import datetime as dt
import hashlib
import json
import math
import os
from pathlib import Path
import random
import struct
import subprocess
import sys
import tempfile
import uuid
from common import ROOT, run, source_hash

# The generated corpus and successful CLI responses are small. These limits
# bound retained diagnostics, not common.run's in-memory capture or archived
# histories. Actual integration executes inside the admitted results quota.
MAX_CLI_STREAM_BYTES=4096
MAX_CASE_BYTES=64_000
MAX_COMPARISON_BYTES=64_000_000
GENERATOR_SEED=20261023
MAX_BINARY_BYTES = 64 * 1024 * 1024
BINARY_NAME = 'facetquarry.exe' if os.name == 'nt' else 'facetquarry'

def retained_stream(value):
    raw=value.encode('utf-8') if isinstance(value,str) else (b'' if value is None else bytes(value))
    prefix=raw[:MAX_CLI_STREAM_BYTES]
    return {'base64':base64.b64encode(prefix).decode('ascii'),'observed_bytes':len(raw),
            'retained_bytes':len(prefix),'sha256':hashlib.sha256(raw).hexdigest(),
            'retained_sha256':hashlib.sha256(prefix).hexdigest(),'truncated':len(prefix)!=len(raw)}

def cli(command,row):
    """Keep command bytes before semantic parsing, including failed commands."""
    item={'command':list(command),'exit_code':None,'status':'FAIL'}
    row['commands'].append(item)
    try:
        result=run(command,text=False)
    except (subprocess.CalledProcessError,subprocess.TimeoutExpired) as error:
        item.update(exception=type(error).__name__,exit_code=getattr(error,'returncode',None),
                    stdout=retained_stream(error.stdout),stderr=retained_stream(error.stderr))
        raise
    else:
        item.update(exit_code=result.returncode,stdout=retained_stream(result.stdout),
                    stderr=retained_stream(result.stderr))
        if item['stdout']['truncated'] or item['stderr']['truncated']:
            raise ValueError('CLI stream retention admission exceeded; bounded prefixes retained')
        item['status']='PASS'
        return result

def report(message,stream):
    """Console diagnostics never replace a retained result or original error."""
    try:print(message,file=stream)
    except BaseException:pass

def f32(x:float)->float:return struct.unpack('<f',struct.pack('<f',x))[0]

def prepare_records(records:list[dict])->list[dict]:
    """Round corpus coordinates once; preserve the independent Python calculation."""
    return [{**rec, 'vector': [f32(x) for x in rec['vector']]} for rec in records]


def expected_prepared(records:list[dict],query:dict,tenant:str)->list[dict]:
    q=[f32(x) for x in query['vector']]
    values=[]
    for rec in records:
        if rec['tenant']!=tenant or not all(rec['metadata'].get(k)==v for k,v in query['filter'].items()):continue
        d=sum((a-b)*(a-b) for a,b in zip(q,rec['vector']))
        values.append({'id':rec['id'],'distance':d})
    return sorted(values,key=lambda x:(x['distance'],x['id']))[:query['k']]


def expected(records:list[dict],query:dict,tenant:str)->list[dict]:
    return expected_prepared(prepare_records(records),query,tenant)


def case_inputs(seed):
    rng = random.Random(GENERATOR_SEED + seed)
    dimension, count = rng.randint(1, 8), rng.randint(3, 30)
    records = []
    for tenant in ('alpha', 'beta'):
        for index in range(count):
            vector = [rng.randint(-8, 8) / 3 for _ in range(dimension)]
            if seed % 7 == 0:
                vector = [0.0] * dimension
            records.append({'tenant': tenant, 'id': f'r{index:03d}', 'vector': vector,
                            'metadata': {'kind': str(index % 3), 'bucket': str(index % 2)}})
    corpus = {'schema_version': 1, 'dimension': dimension, 'm': 4, 'ef_construction': 24,
              'seed': seed + 1, 'build_budget': 2_000_000, 'records': records}
    filters = {} if seed % 4 == 0 else {'kind': str(seed % 5)}
    if seed % 4 == 3:
        filters['bucket'] = '1'
    query = {'vector': [rng.randint(-6, 6) / 3 for _ in range(dimension)], 'k': rng.randint(1, 10),
             'ef': 16, 'budget': 1000, 'mode': 'exact', 'filter': filters}
    return corpus, query, count


def input_bytes(value):
    return json.dumps(value).encode('ascii')


def binary_sha256(path):
    if not path.is_file() or path.is_symlink():
        raise ValueError('oracle executable is not a regular file')
    digest = hashlib.sha256()
    size = 0
    with path.open('rb') as stream:
        while chunk := stream.read(65536):
            size += len(chunk)
            if size > MAX_BINARY_BYTES:
                raise ValueError('oracle executable exceeds admission')
            digest.update(chunk)
    if size == 0:
        raise ValueError('oracle executable is empty')
    return digest.hexdigest()


def write_input(path, value):
    path.write_bytes(input_bytes(value))
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def main()->int:
    p=argparse.ArgumentParser();p.add_argument('--seeds',type=int,default=1000);a=p.parse_args()
    if not 1<=a.seeds<=1000:p.error('seed count must be1..1000')
    binary=str(ROOT/'bin'/BINARY_NAME); results=[]
    out=ROOT/'.local/oracle';out.mkdir(parents=True,exist_ok=True)
    previous=[out/name for name in ('cases.jsonl','summary.json') if (out/name).exists()]
    if previous:
        history=out/('previous-'+dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'-'+uuid.uuid4().hex)
        history.mkdir()
        for file in previous:
            if file.is_symlink() or not file.is_file():raise ValueError('oracle convenience output is not a regular file')
            target=history/file.name
            if not target.resolve().is_relative_to(out.resolve()):raise ValueError('oracle history escapes owned output')
            file.rename(target)
    finished=False;written=0;failure=None
    digest = hashlib.sha256()
    package = {'commands': []}
    try:
        with (out/'cases.jsonl').open('xb') as retained, tempfile.TemporaryDirectory(dir=ROOT/'.cache/tmp') as d:
            tmp=Path(d)
            package['sha256_before'] = binary_sha256(Path(binary))
            cli([binary, 'version'], package)
            for seed in range(a.seeds):
                corpus, query, count = case_inputs(seed)
                truth=expected(corpus['records'],query,'alpha')
                row={'seed':seed,'generator_seed':GENERATOR_SEED+seed,'dimension':corpus['dimension'],'records_per_tenant':count,
                     'hits':len(truth),'status':'FAIL','corpus':corpus,'query':query,
                     'actual':None,'independent_expected':truth,'commands':[]}
                results.append(row)
                try:
                    row['input_sha256'] = {'corpus.json': write_input(tmp/'corpus.json', corpus),
                                           'query.json': write_input(tmp/'query.json', query)}
                    snapshot=tmp/'index.fq';snapshot.unlink(missing_ok=True)
                    cli([binary,'build','--input',str(tmp/'corpus.json'),'--output',str(snapshot)],row)
                    r=cli([binary,'search','--index',str(snapshot),'--tenant','alpha','--query',str(tmp/'query.json')],row);actual=json.loads(r.stdout)
                    row['actual']=actual
                    if [x['id'] for x in actual['hits']]!=[x['id'] for x in truth]:raise AssertionError(f'ID mismatch seed={seed}')
                    for observed,want in zip(actual['hits'],truth):
                        if not math.isclose(observed['distance'],want['distance'],rel_tol=1e-12,abs_tol=1e-9):raise AssertionError(f'distance mismatch seed={seed}')
                    if not actual['exact'] or actual['status']!='complete':raise AssertionError(f'exact status seed={seed}')
                    row.update(status='PASS',generation=actual['generation'])
                except BaseException as error:
                    row['error']={'type':type(error).__name__,'message':str(error)[:4096]}
                    raise
                finally:
                    try:
                        encoded=(json.dumps(row,separators=(',',':'),ensure_ascii=True)+'\n').encode('ascii')
                        size=len(encoded)
                        if size>MAX_CASE_BYTES or written+size>MAX_COMPARISON_BYTES:raise ValueError('raw oracle comparison admission exceeded')
                        retained.write(encoded);retained.flush();os.fsync(retained.fileno());written+=size
                        digest.update(encoded)
                    except BaseException as retention_error:
                        if 'error' not in row:raise
                        report('Oracle row retention failed: '+str(retention_error)[:1000],sys.stderr)
            package['sha256_after'] = binary_sha256(Path(binary))
            if package['sha256_before'] != package['sha256_after']:
                raise ValueError('oracle executable changed during comparisons')
        finished=True
    except BaseException as error:
        failure={'type':type(error).__name__,'message':str(error)[:4096]}
        raise
    finally:
        try:
            summary={'schema_version':1,'evidence_type':'oracle_summary','source':source_hash(),
                     'seed_count':len(results),'status':'PASS' if failure is None and finished and len(results)==a.seeds and all(x['status']=='PASS' for x in results) else 'FAIL',
                     'failure':failure,'raw_comparison_bytes':written,'raw_comparisons':'cases.jsonl',
                     'raw_comparisons_sha256':digest.hexdigest(),
                     'package':package,
                     'scope':'finite exact semantic comparisons with retained generated inputs/actual/independent truth; not ANN recall or production scale'}
            (out/'summary.json').write_text(json.dumps(summary,indent=2)+'\n')
            report(json.dumps(summary),sys.stdout)
        except BaseException as finalizer_error:
            if failure is None:raise
            # Do not replace the original command/comparison failure. Absent or
            # incomplete summary never authorizes a passing oracle gate.
            report('Oracle summary retention failed: '+type(finalizer_error).__name__+': '+str(finalizer_error)[:1000],sys.stderr)
    return 0
if __name__=='__main__':raise SystemExit(main())
