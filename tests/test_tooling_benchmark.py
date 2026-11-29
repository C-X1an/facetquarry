"""Harness failure controls plus real native build/search failure integration.

Temporary grids deliberately inject invalid data; no successful benchmark or
release qualification is inferred from these negative-control fixtures.
"""
import contextlib
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
import benchmark
import benchmark_support
import common


@contextlib.contextmanager
def retained_native_fixture():
    """Keep actual attempt streams when a negative-control assertion fails."""
    with tempfile.TemporaryDirectory(dir=ROOT/'.cache/tmp') as directory:
        root=Path(directory)
        try:
            yield root
        except BaseException:
            target=ROOT/'.local/test-failures'/str(time.time_ns())
            target.mkdir(parents=True)
            for name in ('.local','benchmarks'):
                if (root/name).exists():shutil.copytree(root/name,target/name)
            sys.__stderr__.write('Native fixture failure retained: '+str(target)+'\n')
            raise


class RetainedAttempts(unittest.TestCase):
    def test_real_timeout_retains_partial_raw_streams(self):
        with tempfile.TemporaryDirectory(dir=ROOT/'.cache/tmp') as directory:
            folder=Path(directory)
            command=[sys.executable,'-c',"import sys,time;sys.stdout.buffer.write(b'partial\\r\\n');sys.stdout.flush();sys.stderr.write('before timeout');sys.stderr.flush();time.sleep(5)"]
            record,stdout,stderr=benchmark_support.command_attempt(folder,'measurement',command,common.run,1)
            self.assertEqual(record['status'],'FAIL')
            self.assertEqual(record['termination_reason'],'timeout')
            self.assertIn('partial',stdout);self.assertIn('before timeout',stderr)
            raw=gzip.decompress((folder/record['streams']['stdout']['path']).read_bytes())
            self.assertEqual(raw,b'partial\r\n')
            self.assertEqual(record['streams']['stdout']['raw_sha256'],hashlib.sha256(raw).hexdigest())
            self.assertIsNone(record['exit_code'])

    def test_real_start_error_retained(self):
        with tempfile.TemporaryDirectory(dir=ROOT/'.cache/tmp') as directory:
            record,stdout,stderr=benchmark_support.command_attempt(Path(directory),'build',[str(Path(directory)/'absent-program')],common.run,1)
            self.assertEqual(record['status'],'FAIL');self.assertEqual(record['termination_reason'],'start_error')
            self.assertIn('FileNotFoundError',record['error']);self.assertEqual((stdout,stderr),('',''))

    def test_required_host_metadata_present(self):
        host=benchmark_support.host_metadata()
        for key in ('system','kernel','os_version','machine','cpu_model','logical_cpu_count','physical_ram_bytes','power_mode','competing_workload'):
            self.assertIn(key,host)
        self.assertGreater(host['logical_cpu_count'],0)
        self.assertGreater(host['physical_ram_bytes'],0)


class NativeOutputValidation(unittest.TestCase):
    def output(self):
        sample={'query':0,'repetition':0,'nanoseconds':0,'response':{'schema_version':1,'generation':'a'*64,'plan':'exact','status':'complete','exact':True,'eligible':1,'hits':[{'id':'r0','distance':0.0}],'distance_evaluations':1}}
        meta={'summary':True,'source':'identity','samples':1,'workers':1,'gomaxprocs':2,'zero_duration_count':0,
              'measured_interval_ns':100,'clock':{'name':'test counter','frequency_hz':10_000_000,'monotonic':True,'fallback':False,'calibration':{}}}
        return sample,meta

    def measure(self,lines,mode='exact',budget=2):
        return benchmark.measurement('\n'.join(lines),[[{'id':'r0','distance':0.0}]],{'r0'},{'mode':mode,'n':3},
                                     {'queries':1,'repetitions':1,'concurrency':1,'k':1},'identity',
                                     [{'k':1,'budget':budget,'mode':mode}],'a'*64)

    def test_response_contract_rejects_invalid_results_before_credit(self):
        mutations = [dict(hits=[{'id':'r0','distance':-1}]),
                     dict(hits=[{'id':'r0','distance':float('nan')}]),
                     dict(hits=[{'id':'r0','distance':True}]),
                     dict(hits=[{'id':'r0','distance':0},{'id':'r1','distance':1}]),
                     dict(status='unknown'),dict(exact=False),dict(plan='graph'),
                     dict(generation='b'*64),dict(distance_evaluations=3),dict(schema_version=True)]
        for mutation in mutations:
            sample,meta=self.output();meta['zero_duration_count']=1
            sample['response'].update(mutation)
            with self.subTest(mutation=mutation):
                result=self.measure([json.dumps(sample),json.dumps(meta)])
                self.assertTrue(result[-1]);self.assertEqual(result[2],[])

    def test_filtered_graph_work_cannot_exceed_tenant_size(self):
        sample,meta=self.output();meta['zero_duration_count']=1
        sample['response'].update(plan='graph',exact=False,distance_evaluations=2)
        result=self.measure([json.dumps(sample),json.dumps(meta)],mode='graph',budget=5)
        self.assertEqual(result[3],[2]);self.assertEqual(result[-1],[])
        sample['response']['distance_evaluations']=4
        result=self.measure([json.dumps(sample),json.dumps(meta)],mode='graph',budget=5)
        self.assertEqual(result[3],[])
        self.assertTrue(any('distance work' in error for error in result[-1]))

    def test_exact_distance_must_match_independent_oracle(self):
        sample,meta=self.output();meta['zero_duration_count']=1
        sample['response']['hits'][0]['distance']=5e-10
        self.assertEqual(self.measure([json.dumps(sample),json.dumps(meta)])[-1],[])
        sample['response']['hits'][0]['distance']=1.0
        result=self.measure([json.dumps(sample),json.dumps(meta)])
        self.assertEqual(result[2],[])
        self.assertTrue(any('exact oracle' in error for error in result[-1]))

    def test_ordering_partial_empty_and_auto_contract(self):
        sample,_=self.output();base=sample['response'];generation='a'*64
        query={'k':2,'budget':2,'mode':'graph'};eligible={'r0','r1','r2'}
        response={**base,'plan':'graph','exact':False,'eligible':3,'distance_evaluations':2,
                  'hits':[{'id':'r0','distance':1.0},{'id':'r1','distance':1.0}]}
        self.assertEqual(benchmark.validate_response(response,query,generation,eligible,3)[0],['r0','r1'])
        for hits in ([{'id':'r1','distance':1.0},{'id':'r0','distance':1.0}],
                     [{'id':'r0','distance':2.0},{'id':'r1','distance':1.0}]):
            with self.assertRaisesRegex(ValueError,'ordering'):
                benchmark.validate_response({**response,'hits':hits},query,generation,eligible,3)
        for mode in ('exact','graph','postfilter','auto'):
            empty={**base,'eligible':0,'hits':[],'distance_evaluations':0}
            self.assertEqual(benchmark.validate_response(empty,{**query,'mode':mode},generation,set(),3),([],0))
        partial={**response,'plan':'exact','status':'budget_exhausted'}
        self.assertEqual(benchmark.validate_response(partial,{**query,'mode':'exact'},generation,eligible,3)[1],2)
        # A selected approximate method may terminate normally with fewer than k hits.
        short={**response,'hits':[],'distance_evaluations':1}
        self.assertEqual(benchmark.validate_response(short,query,generation,eligible,3),([],1))
        for count,plan,exact in ((256,'exact',True),(257,'graph',False)):
            allowed={f'r{i}' for i in range(count)}
            answer={**base,'eligible':count,'plan':plan,'exact':exact,'distance_evaluations':count}
            self.assertEqual(benchmark.validate_response(answer,{'k':1,'budget':300,'mode':'auto'},generation,allowed,count)[1],count)

    def test_zero_duration_is_retained_and_count_must_match(self):
        sample,meta=self.output();meta['zero_duration_count']=1
        samples,timings,_,_,_,errors=self.measure([json.dumps(sample),json.dumps(meta)])
        self.assertEqual(errors,[]);self.assertEqual(timings,[0]);self.assertEqual(samples[0]['nanoseconds'],0)
        meta['zero_duration_count']=0
        self.assertIn('native zero-duration count mismatch',self.measure([json.dumps(sample),json.dumps(meta)])[-1])

    def test_invalid_json_shape_and_truncation_fail_without_losing_valid_samples(self):
        sample,meta=self.output();meta['zero_duration_count']=1
        for invalid in ('not JSON','[]','{"query":0,"repetition":0,"nanoseconds":1,"response":42}'):
            with self.subTest(invalid=invalid):
                result=self.measure([json.dumps(sample),invalid,json.dumps(meta)])
                self.assertEqual(len(result[0]),1);self.assertTrue(result[-1])
        self.assertIn('native sample coverage incomplete',self.measure([json.dumps(meta)])[-1])


class ActualNativeFailureCoverage(unittest.TestCase):
    def check_failure(self,stage):
        # Only the generated data is faulted. Both executables, subprocesses,
        # command attempts, summaries and final coverage are real.
        config={'n':[2],'dimension':1,'distributions':['ties'],'correlations':['independent'],
                'seeds':[11],'selectivities':[1.0],'two_facet':False,'ef':[4],
                'queries':1,'warmup':0,'repetitions':1,'k':1,'m':2,'ef_construction':4,
                'build_budget':100,'concurrency':1}
        identity=common.source_hash()
        provenance=benchmark.binary_provenance(identity)
        original_workload=benchmark.workload
        with retained_native_fixture() as root:
            (root/'benchmarks').mkdir();(root/'bin').mkdir()
            (root/'benchmarks/grid.json').write_text(json.dumps({'smoke':config}))
            for name in ('facetquarry','fqbench'):
                shutil.copy2(common.executable(name),common.executable(name,root))
            def faulted_workload(*args):
                records,vectors=original_workload(*args)
                if stage=='build':records[0]['vector'][0]=float('nan')
                else:vectors[0].append(1.0) # Dimension mismatch rejected by actual Search.
                return records,vectors
            with patch.object(benchmark,'ROOT',root),patch.object(benchmark,'source_hash',return_value=identity), \
                    patch.object(benchmark,'binary_provenance',return_value=provenance), \
                    patch.object(benchmark,'workload',side_effect=faulted_workload), \
                    patch.object(sys,'argv',['benchmark.py','--profile','smoke']),contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(benchmark.main(),1)
            folders=list((root/'.local/benchmarks').iterdir());self.assertEqual(len(folders),1)
            folder=folders[0];coverage=json.loads((folder/'coverage.json').read_text())
            self.assertEqual(coverage['status'],'FAIL');self.assertEqual(coverage['completed_cells'],4)
            self.assertEqual(coverage['missing_cells'],[]);self.assertEqual(len(coverage['failed_cells']),4)
            self.assertEqual(coverage['run_errors'],[])
            for path in folder.glob('*.summary.json'):
                summary=json.loads(path.read_text());self.assertEqual(summary['stage'],stage,json.dumps(summary))
                self.assertEqual(summary['status'],'FAIL');self.assertTrue(summary['errors'])
                attempt=summary['attempts'][-1];self.assertEqual(attempt['stage'],stage)
                self.assertNotEqual(attempt['exit_code'],0)
                self.assertGreater(attempt['streams']['stderr']['raw_bytes'],0)
                if stage=='measurement':
                    self.assertEqual(summary['sample_count'],1)
                    meta=summary['native_metadata']
                    self.assertGreater(meta['measured_interval_ns'],0)
                    self.assertIn('calibration',meta['clock'])
                    self.assertEqual(meta['successful_queries'],0)
                    if os.name=='nt':self.assertEqual(meta['clock']['name'],'Windows QueryPerformanceCounter')

    def test_actual_native_build_failure_is_terminal_and_retained(self):self.check_failure('build')
    def test_actual_native_search_failure_is_terminal_and_retained(self):self.check_failure('measurement')


class HarnessFaultCoverage(unittest.TestCase):
    def test_admission_refusal_never_generates_or_builds(self):
        # A full-harness control, not a claim of an actual disk exhaustion run.
        config={'n':[10000],'dimension':64,'distributions':['uniform'],'correlations':['independent'],
                'seeds':[11],'selectivities':[1.0],'two_facet':False,'ef':[4],
                'queries':200,'warmup':20,'repetitions':5,'k':10,'m':12,'ef_construction':96,
                'build_budget':200000000,'concurrency':1}
        identity='refusal-control';provenance={'source':identity,'binaries':{}}
        with tempfile.TemporaryDirectory(dir=ROOT/'.cache/tmp') as directory:
            root=Path(directory);(root/'benchmarks').mkdir()
            (root/'benchmarks/grid.json').write_text(json.dumps({'smoke':config}))
            commands=[]
            def refuse(command,**kwargs):
                commands.append(command)
                if command!=['python3','scripts/disk_guard.py','--reserve','500000000']:
                    raise AssertionError('native builder or measurement ran after refusal')
                return subprocess.CompletedProcess(command,1,b'{"admission":"REFUSE"}',b'resource limit')
            with patch.object(benchmark,'ROOT',root),patch.object(benchmark,'source_hash',return_value=identity), \
                    patch.object(benchmark,'binary_provenance',return_value=provenance),patch.object(benchmark,'verify_binary_hashes'), \
                    patch.object(benchmark,'run',side_effect=refuse), \
                    patch.object(benchmark,'workload',side_effect=AssertionError('workload generated after refusal')) as generator, \
                    patch.object(benchmark,'prepare_records',side_effect=AssertionError('oracle prepared after refusal')) as prepare, \
                    patch.object(sys,'argv',['benchmark.py','--profile','smoke']),contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(benchmark.main(),1)
            generator.assert_not_called();prepare.assert_not_called();self.assertEqual(len(commands),1)
            folder=next((root/'.local/benchmarks').iterdir());coverage=json.loads((folder/'coverage.json').read_text())
            self.assertEqual(coverage['completed_cells'],4);self.assertEqual(len(coverage['failed_cells']),4)
            self.assertEqual(coverage['missing_cells'],[]);self.assertEqual(coverage['run_errors'],[])
            self.assertEqual(list(folder.glob('active-*')),[])
            for path in folder.glob('*.summary.json'):
                summary=json.loads(path.read_text());self.assertEqual(summary['stage'],'admission')
                self.assertEqual(summary['status'],'FAIL');self.assertIsNone(summary['corpus_sha256'])
                self.assertIsNone(summary['queries_sha256']);self.assertEqual(len(summary['attempts']),1)
                self.assertEqual(summary['attempts'][0]['exit_code'],1)

    def test_explicit_frozen_group_refusal_retains_full_denominator(self):
        frozen = (ROOT / 'benchmarks/grid.json').read_bytes()
        config = {**json.loads(frozen)['full'], 'concurrency': 4}
        groups, all_cells, _ = benchmark.grid_groups(config)
        expected = groups[45][1]
        identity = 'refusal-control'
        provenance = {'source': identity, 'binaries': {}}
        with tempfile.TemporaryDirectory(dir=ROOT / '.cache/tmp') as directory:
            root = Path(directory)
            (root / 'benchmarks').mkdir()
            (root / 'benchmarks/grid.json').write_bytes(frozen)
            command = ['benchmark.py', '--profile', 'full', '--concurrency', '4', '--frozen-group', '46']
            refusal = subprocess.CompletedProcess([], 1, b'{"admission":"REFUSE"}', b'resource limit')
            with patch.object(benchmark, 'ROOT', root), patch.object(benchmark, 'source_hash', return_value=identity), \
                    patch.object(benchmark, 'binary_provenance', return_value=provenance), \
                    patch.object(benchmark, 'verify_binary_hashes'), patch.object(benchmark, 'run', return_value=refusal) as runner, \
                    patch.object(benchmark, 'workload', side_effect=AssertionError('generated after refusal')), \
                    patch.object(sys, 'argv', command), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(benchmark.main(), 1)
                self.assertEqual(runner.call_count, 1)
                with self.assertRaises(FileExistsError):
                    benchmark.main()
            folder, = (root / '.local/benchmarks').iterdir()
            self.assertTrue(folder.name.endswith('-group-046'))
            self.assertEqual(json.loads((folder / 'expected_cells.json').read_bytes()), list(all_cells))
            raw_selection = (folder / 'group-selection.json').read_bytes()
            selection = json.loads(raw_selection)
            self.assertEqual(selection['ordinal'], 46)
            self.assertEqual(selection['dataset'], groups[45][0])
            self.assertEqual(selection['concurrency'], 4)
            self.assertEqual(selection['cells'], [{'id': key, 'cell': value} for key, value in expected])
            self.assertEqual(selection['expected_samples'], 60_000)
            coverage = json.loads((folder / 'coverage.json').read_bytes())
            self.assertEqual(coverage['status'], 'FAIL')
            self.assertEqual(coverage['group_selection_sha256'], hashlib.sha256(raw_selection).hexdigest())
            self.assertEqual(coverage['completed_cells'], 60)
            self.assertEqual(coverage['failed_cells'], [value for _, value in sorted(expected)])
            self.assertEqual(set(coverage['missing_cells']), all_cells.keys() - {key for key, _ in expected})
            self.assertEqual(coverage['group_samples'], 0)
            self.assertEqual(coverage['reference_recall_target'], 'NOT QUALIFYING')
            self.assertFalse(coverage['grid_complete'])
            self.assertTrue(coverage['limited'])

    def test_frozen_group_refuses_incompatible_cli_before_binary_probe(self):
        cases = [('--frozen-group', '1'), ('--profile', 'diagnostic', '--frozen-group', '1'),
                 ('--profile', 'full', '--frozen-group', '0'), ('--profile', 'full', '--frozen-group', '91'),
                 ('--profile', 'full', '--frozen-group', '1', '--limit-cells', '1')]
        for arguments in cases:
            with self.subTest(arguments=arguments), patch.object(sys, 'argv', ['benchmark.py', *arguments]), \
                    patch.object(benchmark, 'binary_provenance', side_effect=AssertionError('probed binaries')), \
                    contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                benchmark.main()
            self.assertEqual(error.exception.code, 2)

    def test_injected_timeout_start_error_and_invalid_json_are_terminal(self):
        # Fault injection tests the Python harness controls. The separate class
        # above covers real engine failures, and RetainedAttempts runs a real
        # timed-out subprocess rather than representing these fixtures as one.
        config={'n':[2],'dimension':1,'distributions':['ties'],'correlations':['independent'],
                'seeds':[11],'selectivities':[1.0],'two_facet':False,'ef':[4],
                'queries':1,'warmup':0,'repetitions':1,'k':1,'m':2,'ef_construction':4,
                'build_budget':100,'concurrency':1}
        identity='fault-control';provenance={'source':identity,'binaries':{}}
        for fault in ('timeout','start_error','invalid_json'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory(dir=ROOT/'.cache/tmp') as directory:
                root=Path(directory);(root/'benchmarks').mkdir()
                (root/'benchmarks/grid.json').write_text(json.dumps({'smoke':config}))
                def controlled_run(command,**kwargs):
                    if 'build' in command:
                        Path(command[command.index('--output')+1]).write_bytes(b'control')
                        return subprocess.CompletedProcess(command,0,b'{"generation":"control"}',b'')
                    if '--repetitions' not in command:return subprocess.CompletedProcess(command,0,b'admitted',b'')
                    if fault=='timeout':raise subprocess.TimeoutExpired(command,1,output=b'partial native stream\r\n',stderr=b'partial error')
                    if fault=='start_error':raise FileNotFoundError('injected absent native program')
                    return subprocess.CompletedProcess(command,0,b'{invalid native JSON}\r\n',b'')
                with patch.object(benchmark,'ROOT',root),patch.object(benchmark,'source_hash',return_value=identity), \
                        patch.object(benchmark,'binary_provenance',return_value=provenance), \
                        patch.object(benchmark,'verify_binary_hashes'),patch.object(benchmark,'run',side_effect=controlled_run), \
                        patch.object(sys,'argv',['benchmark.py','--profile','smoke']),contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(benchmark.main(),1)
                folder=next((root/'.local/benchmarks').iterdir());coverage=json.loads((folder/'coverage.json').read_text())
                self.assertEqual(coverage['completed_cells'],4);self.assertEqual(len(coverage['failed_cells']),4)
                self.assertEqual(coverage['missing_cells'],[]);self.assertEqual(coverage['run_errors'],[])
                for path in folder.glob('*.summary.json'):
                    summary=json.loads(path.read_text());self.assertEqual(summary['status'],'FAIL')
                    attempt=summary['attempts'][-1]
                    self.assertEqual(attempt['termination_reason'],None if fault=='invalid_json' else fault)
                    raw=gzip.decompress((folder/attempt['streams']['stdout']['path']).read_bytes())
                    if fault=='timeout':self.assertEqual(raw,b'partial native stream\r\n')
                    if fault=='invalid_json':self.assertEqual(raw,b'{invalid native JSON}\r\n')


if __name__=='__main__':unittest.main()
