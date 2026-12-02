"""Evidence/tooling regressions; subprocess refusal test uses the actual binaries.
Run the complete suite after make build and the fqbench build, so the executable
provenance regression exercises both native Go programs without compiling here.
"""
import contextlib
import gzip
import hashlib
import io
import itertools
import json
import os
from pathlib import Path, PurePosixPath
import random
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'scripts'))
import benchmark
import common
import disk_guard
import mutation
import oracle
import public_audit
import release_gate

IDENTITY = 'a'*64
PROVENANCE = {'schema_version': 1, 'source': IDENTITY, 'binaries': {
    name: {'source': IDENTITY, 'sha256': 'b'*64, 'go': 'go1.27.3'}
    for name in ('facetquarry', 'fqbench')}}


class ReleaseEvidence(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)

    def ref(self, record, kind='command', name='evidence.json'):
        file = self.root/name
        file.write_text(json.dumps(record))
        return {'path': name, 'sha256': hashlib.sha256(file.read_bytes()).hexdigest(), 'kind': kind}

    def command(self):
        return {'status':'PASS', 'exit_code':0, 'source_before':IDENTITY,
                'source_after':IDENTITY, 'termination_reason':None, 'command':['make','test'],
                'stdout_sha256':'c'*64, 'stderr_sha256':'d'*64}

    def stream_record(self, kind, argv, stdout, stderr=b'', **fields):
        receipt = dict(self.command(), command=argv, git_status='', commit='1'*40,
                       environment={'system':'Linux','versions':{'go':'go version go1.27.3 linux/amd64'}},
                       started_at='2026-11-29T10:00:00Z', ended_at='2026-11-29T10:01:00Z',
                       stdout_sha256=hashlib.sha256(stdout).hexdigest(), stderr_sha256=hashlib.sha256(stderr).hexdigest())
        return dict(schema_version=1, evidence_type=kind, source=IDENTITY, status='PASS',
                    receipt=self.ref(receipt, name=kind+'-receipt.json'),
                    stdout=self.stream_ref(kind+'-stdout.txt', stdout),
                    stderr=self.stream_ref(kind+'-stderr.txt', stderr), **fields)

    def stream_ref(self, name, data):
        (self.root / name).write_bytes(data)
        return {'path': name, 'sha256': hashlib.sha256(data).hexdigest()}

    def checkout(self, nested_command=None):
        suite = ['make', 'build', 'fmt', 'lint', 'check', 'test', 'integration', 'demo', 'clean']
        build_log = b'go vet ./...\ngo test -count=1 ./...\npython3 scripts/integration_environment.py\npython3 scripts/demo.py\n{"cases": 6, "status": "PASS"}\nRemoved owned binaries and temporary build files.\n'
        nested = self.stream_record('checkout-fixture', nested_command or suite, build_log, b'Ran 50 tests in 1.00s\nOK\n')
        terminal = json.loads((self.root / nested['receipt']['path']).read_bytes())
        terminal.update(category='fresh-checkout-commands', requirements=['AC-019'],
                        started_at='2026-11-29T10:00:10Z', ended_at='2026-11-29T10:00:50Z')
        wrapper = json.dumps(terminal, indent=2).encode() + b'\n'
        nested['receipt'] = self.stream_ref('checkout-wrapper-stdout.txt', wrapper)
        nested['wrapper_stderr'] = self.stream_ref('checkout-wrapper-stderr.txt', b'')
        summary = {'schema_version': 1, 'evidence_type': 'fresh_checkout', 'source': IDENTITY,
                   'commit': '1'*40, 'status': 'PASS', 'command': suite, 'exit_code': 0,
                   'termination_reason': None, 'retention_errors': [], 'go': 'go version go1.27.3 linux/amd64',
                   'clean_checkout': True, 'supported_toolchain': True, 'source_unchanged': True,
                   'terminal_files': {'stdout.txt': ['file', len(wrapper), nested['receipt']['sha256']],
                                      'stderr.txt': ['file', 0, nested['wrapper_stderr']['sha256']]}}
        return self.stream_record('fresh_checkout', ['make', 'clean-verify'],
                                  b'python3 scripts/clean_verify.py\n' + json.dumps(summary, indent=2).encode() + b'\n',
                                  commit='1'*40, exit_code=0, clean_checkout=True, supported_toolchain=True,
                                  checkout=nested)

    def test_fresh_checkout_requires_exact_nested_command_and_streams(self):
        record = self.checkout()
        ref = self.ref(record, 'fresh_checkout')
        self.assertEqual(release_gate.validate_reference(ref, IDENTITY, self.root), [])
        record['checkout']['receipt'] = self.stream_ref('different-wrapper.txt', b'{}\n')
        self.assertTrue(any('checkout wrapper' in error for error in release_gate.validate_reference(
            self.ref(record, 'fresh_checkout'), IDENTITY, self.root)))
        del record['checkout']
        self.assertTrue(release_gate.validate_reference(self.ref(record, 'fresh_checkout'), IDENTITY, self.root))
        wrong = self.ref(self.checkout(['make', 'test']), 'fresh_checkout')
        self.assertTrue(any('nested command' in error for error in release_gate.validate_reference(wrong, IDENTITY, self.root)))

    def test_mutation_evidence_requires_observed_targeted_failures(self):
        controls, streams = [], {}
        for name, path, anchor, replacement, test in mutation.MUTATIONS:
            original = (ROOT / path).read_bytes()
            copy = self.root / path
            copy.parent.mkdir(exist_ok=True, parents=True)
            copy.write_bytes(original)
            before = hashlib.sha256(original).hexdigest()
            wrong = hashlib.sha256(original.replace(anchor.encode(), replacement.encode())).hexdigest()
            row = {'mutation':name, 'test':test, 'command':['go','test','-count=1','./internal/engine','-run',f'^{test}$'],
                   'before_exit':0, 'defect_exit':1, 'restored_exit':0, 'expected_assertion_failed':True, 'status':'PASS',
                   'original_sha256':before, 'mutated_sha256':wrong, 'restored_sha256':before, 'phases':{}}
            streams[name] = {}
            for offset, phase in enumerate(('before', 'defect', 'restored'), 1):
                stdout = (f'--- FAIL: {test} (0.00s)\n    engine_test.go:10: '.encode() + mutation.ASSERTIONS[name]
                          + b'\nFAIL\tfacetquarry/internal/engine\t0.001s\n'
                          if phase == 'defect' else b'ok\tfacetquarry/internal/engine\t0.001s\n')
                streams[name][phase] = {}
                phase_hash = wrong if phase == 'defect' else before
                row['phases'][phase] = {'started_at':f'2026-11-29T10:00:{offset}0Z',
                                       'ended_at':f'2026-11-29T10:00:{offset}1Z', 'exit_code':row[phase + '_exit'],
                                       'file_sha256_before':phase_hash, 'file_sha256_after':phase_hash, 'streams':{}}
                for label, payload in (('stdout', stdout), ('stderr', b'')):
                    ref = self.stream_ref(f'{name}-{phase}-{label}.txt', payload)
                    streams[name][phase][label] = ref
                    row['phases'][phase]['streams'][label] = ref['sha256']
            controls.append(row)
        printed = dict(schema_version=1, evidence_type='mutation_summary', source=IDENTITY, status='PASS', controls=controls)
        record = self.stream_record('mutation_summary', ['python3', 'scripts/mutation.py'], json.dumps(printed).encode(),
                                    controls=controls, control_streams=streams)
        self.assertEqual(release_gate.validate_reference(self.ref(record, 'mutation_summary'), IDENTITY, self.root), [])
        streams['tenant']['defect']['stdout'] = self.stream_ref('compile-failure.txt', b'FAIL\t[build failed]\n')
        self.assertTrue(any('mutation stream differs' in error for error in release_gate.validate_reference(
            self.ref(record, 'mutation_summary'), IDENTITY, self.root)))
        controls[0]['phases']['defect']['streams']['stdout'] = streams['tenant']['defect']['stdout']['sha256']
        record = self.stream_record('mutation_summary', ['python3', 'scripts/mutation.py'], json.dumps(printed).encode(),
                                    controls=controls, control_streams=streams)
        self.assertTrue(any('expected mutation test outcome' in error for error in release_gate.validate_reference(
            self.ref(record, 'mutation_summary'), IDENTITY, self.root)))

    def test_mutation_assertion_must_belong_to_the_named_test(self):
        stdout = (b'--- FAIL: TestBudget (0.00s)\n    engine_test.go:26: unexpected error\n'
                  b'--- FAIL: TestOther (0.00s)\n    engine_test.go:28: overspent: 1 > 0\nFAIL\n')
        self.assertFalse(mutation.expected_failure('budget', 'TestBudget', stdout))

    def complete(self):
        cmd = self.ref(self.command())
        data = {'source':IDENTITY, 'criteria':[
            {'id':f'AC-{i:03d}', 'status':'PASS', 'receipts':[cmd]} for i in range(1,25)],
            'gate_evidence':{}}
        detail = {
            'toolchain': {'go':'go1.27.3','platform':'linux/amd64','runtime_verified':True},
            'review': {'initially_read_only':True,'independent':True,'reviewer':'separate reviewer',
                       'findings_artifact':'review.json','unresolved_critical_high':[],'fixes_verified':True},
            'benchmark_coverage': {'profile':'full','grid_complete':True,'missing_cells':[],
                'unexpected_cells':[],'failed_cells':[],'limited':False,'expected_cells':5400,
                'completed_cells':5400,'reference_host_verified':True,'reference_recall_target':'PASS',
                'provenance':PROVENANCE},
            'manual': {'reviewer':'owner','notes':'actual walkthrough notes','owner_walkthrough':'PASS','keyboard_usability':'PASS'},
            'export_audit': {'findings':[],'history_audited':True,'allowlist_audited':True},
            'fresh_checkout': {'exit_code':0,'clean_checkout':True,'supported_toolchain':True,'commit':'1'*40},
            'resource': {'total_attributable_bytes':100,'inventory':[{'scope':'owned quota fixture','accounted_bytes':100,'symlinks_not_followed':[]}],
                'external_allocations_complete':True,'admission':'ALLOW','hard_quota_enforced':True,
                'reserve_bytes':2_000_000_000,'admitted_peak_bytes':2_000_000_100},
        }
        denial=json.dumps({'source':IDENTITY,'scope':'owned quota fixture','enforced_bytes':100,
            'attempted_bytes':101,'os_error':'ENOSPC','enforcement':'host_filesystem_quota'}).encode()
        probe=self.stream_record('resource_enforcement',['python3','quota_fixture.py'],denial,scope='owned quota fixture')
        detail['resource']['enforcement_record']=self.ref(probe,'resource_enforcement','enforcement.json')
        for key,kind in release_gate.GATE_KINDS.items():
            data[key] = True
            record = self.checkout() if kind == 'fresh_checkout' else {
                'schema_version':1,'evidence_type':kind,'source':IDENTITY,'status':'PASS',**detail[kind]}
            data['gate_evidence'][key] = [self.ref(record,kind,kind+'.json')]
        return data

    def test_typed_fixture_requires_actual_reference_envelope(self):
        data=self.complete()
        # These fixtures lack the corresponding execution or transport proof.
        for key,kind in release_gate.GATE_KINDS.items():
            if kind not in ('benchmark_coverage', 'resource', 'export_audit', 'toolchain', 'review'):
                for ref in data['gate_evidence'][key]:
                    self.assertEqual(release_gate.validate_reference(ref,IDENTITY,self.root,kind),[])
        errors=release_gate.assess(data,IDENTITY,self.root)
        self.assertTrue(any('verified reference envelope missing' in e for e in errors))
        self.assertTrue(any('reader profiles1/4/16' in e for e in errors))
        global_errors=[e for e in errors if not e.startswith('AC-')]
        self.assertTrue(all(e.startswith(('full_benchmark_complete:', 'resource_inventory_complete:',
                                         'public_export_audited:', 'supported_toolchain:', 'independent_review_complete:'))
                            for e in global_errors))

    def test_independent_review_checks_captures_and_reruns_in_order(self):
        # Schema fixtures only. The Git observations are injected; no real reviewer
        # run, review completion, or test campaign is claimed by this unit.
        model = 'gpt-6.1-sol'
        review_argv = ['codex', '-a', 'never', 'exec', '--ignore-user-config', '--ephemeral', '--sandbox', 'read-only',
                       '--disable', 'shell_tool', '--disable', 'multi_agent', '--model', model, '--json', '-']
        scope = sorted(release_gate.REVIEW_SCOPE)
        old_commit, new_commit = '1' * 40, '2' * 40
        old_source = 'b' * 64
        argv = ['make', 'test']
        repair = 'unit patch\n'

        def packet(name, source, commit, command, out, start, end, prompt=None):
            record = self.stream_record(name, command, out)
            path = self.root / record['receipt']['path']
            receipt = json.loads(path.read_bytes())
            receipt.update(source_before=source, source_after=source, commit_before=commit, commit=commit,
                           git_status_before='', requirements=['AC-021'],
                           started_at=f'2026-11-29T10:{start:02d}:00Z', ended_at=f'2026-11-29T10:{end:02d}:00Z')
            if prompt is not None:
                data = json.dumps(prompt).encode()
                record['stdin'] = self.stream_ref(name+'-stdin.txt', data)
                receipt['retained_stdin'] = {'sha256': record['stdin']['sha256'], 'bytes': len(data)}
            record['receipt'] = self.ref(receipt, name=name+'-receipt.json')
            return record, receipt

        def capture(phase, source, commit, name, response, materials, start, end, **extra):
            common = dict(phase=phase, source=source, commit=commit, scope=scope)
            body = dict(common, limitations=['Trusted-host evidence fixture.'], excluded=[], **response)
            events = [{'type':'thread.started','thread_id': name}, {'type':'turn.started'},
                      {'type':'item.completed','item':{'type':'agent_message','text':json.dumps(body)}},
                      {'type':'turn.completed'}]
            out = b'\n'.join(json.dumps(event).encode() for event in events) + b'\n'
            request = dict(common, materials=materials, **extra)
            ref, receipt = packet(name, source, commit, review_argv, out, start, end, request)
            return ref, receipt, body

        def materials(name, observed, captured):
            return {'claims':[{'path':'ACCEPTANCE_SPEC.md','text':'claims'}],
                    'source':[{'path':'cmd/facetquarry/main.go','text':'source'}],
                    'tests':[{'path':'tests/test_tooling_regressions.py','text':'tests'}],
                    'machine_receipts':[{'record':observed,'receipt':captured,'stdout':name,'stderr':''}]}

        baseline_record, baseline_receipt = packet('before', old_source, old_commit, argv, b'before\n', 0, 1)
        rerun, rerun_receipt = packet('after', IDENTITY, new_commit, argv, b'after\n', 5, 6)
        findings = {'findings':[{'id':'F-001','severity':'high','detail':'Record typed observations.',
                                 'material':True,'reruns':[argv]}]}
        initial, first, first_body = capture('initial', old_source, old_commit, 'first', findings,
                                            materials('before\n', baseline_record, baseline_receipt), 1, 3)
        resolution = {'dispositions':{'F-001':{'status':'verified_fixed','detail':'Confirmed affected run.',
                                                'rerun_stdout_sha256':[rerun_receipt['stdout_sha256']]}}}
        closure_fields = dict(initial_stdout_sha256=first['stdout_sha256'], initial_response=first_body,
                              repair_patch=repair)
        final, _, _ = capture('closure', IDENTITY, new_commit, 'final', resolution,
                              materials('after\n', rerun, rerun_receipt), 6, 7, **closure_fields)
        summary = dict(schema_version=1, evidence_type='review', source=IDENTITY, status='PASS', commit=new_commit,
                       initially_read_only=True, independent=True, reviewer=model, fixes_verified=True,
                       unresolved_critical_high=[], baseline_source=old_source, initial=initial,
                       closure=final, reruns={'F-001':[rerun]})

        def git_observation(root, verb, *args):
            if verb == 'merge-base':
                return b''
            if verb == 'diff':
                return repair.encode()
            if args[0] == '-s':
                return b'2026-11-29T10:04:00Z\n'
            return {'ACCEPTANCE_SPEC.md':b'claims', 'cmd/facetquarry/main.go':b'source',
                    'tests/test_tooling_regressions.py':b'tests'}[args[0].split(':', 1)[1]]

        with patch.object(release_gate, 'review_git', side_effect=git_observation):
            self.assertEqual(release_gate.validate_reference(self.ref(summary, 'review'), IDENTITY, self.root), [])
            bad = dict(summary, reruns={})
            self.assertIn('required rerun coverage', release_gate.validate_reference(self.ref(bad, 'review'), IDENTITY, self.root)[0])
            wrong_input = dict(final, stdin=initial['stdin'])
            bad = dict(summary, closure=wrong_input)
            self.assertIn('captured stdin', release_gate.validate_reference(self.ref(bad, 'review'), IDENTITY, self.root)[0])
            bad = dict(summary, baseline_source=IDENTITY)
            self.assertIn('committed command receipt', release_gate.validate_reference(self.ref(bad, 'review'), IDENTITY, self.root)[0])
            wrong, wrong_receipt = packet('wrong', IDENTITY, new_commit, ['make', 'fmt'], b'fmt\n', 5, 6)
            bad_final, _, _ = capture('closure', IDENTITY, new_commit, 'wrong-command', resolution,
                                      materials('fmt\n', wrong, wrong_receipt), 6, 7, **closure_fields)
            bad = dict(summary, closure=bad_final, reruns={'F-001':[wrong]})
            self.assertIn('affected test rerun differs', release_gate.validate_reference(self.ref(bad, 'review'), IDENTITY, self.root)[0])
            early, early_receipt = packet('early', IDENTITY, new_commit, argv, b'early\n', 2, 3)
            bad_final, _, _ = capture('closure', IDENTITY, new_commit, 'early-rerun', resolution,
                                      materials('early\n', early, early_receipt), 6, 7, **closure_fields)
            bad = dict(summary, closure=bad_final, reruns={'F-001':[early]})
            self.assertIn('affected test rerun differs', release_gate.validate_reference(self.ref(bad, 'review'), IDENTITY, self.root)[0])

    def test_generic_command_does_not_prove_any_locked_criterion(self):
        errors=release_gate.assess(self.complete(),IDENTITY,self.root)
        self.assertEqual({e.split(':',1)[0] for e in errors if e.startswith('AC-')}, {f'AC-{i:03d}' for i in range(1,25)})

    def test_oracle_case_binds_fixed_tenant_inputs_and_retained_stdout(self):
        corpus, query, count = oracle.case_inputs(0)
        truth = oracle.expected(corpus['records'], query, 'alpha')
        generation = 'a' * 64
        built = {'generation': generation, 'schema_version': 1, 'dimension': corpus['dimension'],
                 'records': 2 * count, 'tenants': 2, 'seed': corpus['seed']}
        result = {'generation': generation, 'schema_version': 1, 'status': 'complete',
                  'exact': True, 'plan': 'exact', 'hits': truth}
        binary = '/fq/source/bin/facetquarry'
        scratch = '/fq/source/.cache/tmp/tmp-unit'
        def command(args, output):
            return {'command': args, 'status': 'PASS', 'exit_code': 0,
                    'stdout': oracle.retained_stream(json.dumps(output)), 'stderr': oracle.retained_stream(b'')}
        case = {'seed': 0, 'generator_seed': oracle.GENERATOR_SEED, 'dimension': corpus['dimension'],
                'records_per_tenant': count, 'hits': len(truth), 'status': 'PASS', 'corpus': corpus, 'query': query,
                'input_sha256': {name: hashlib.sha256(oracle.input_bytes(value)).hexdigest()
                                 for name, value in {'corpus.json': corpus, 'query.json': query}.items()},
                'generation': generation, 'actual': result, 'independent_expected': truth,
                'commands': [
                    command([binary, 'build', '--input', scratch+'/corpus.json', '--output', scratch+'/index.fq'], built),
                    command([binary, 'search', '--index', scratch+'/index.fq', '--tenant', 'alpha',
                             '--query', scratch+'/query.json'], result),
                ]}
        checkout = PurePosixPath('/fq/source')
        release_gate.oracle_case(case, 0, checkout)
        changed = dict(case, actual=dict(result, hits=[]))
        with self.assertRaisesRegex(ValueError, 'stdout or snapshot generation'):
            release_gate.oracle_case(changed, 0, checkout)
        changed = dict(case, query=dict(query, budget=True))
        with self.assertRaisesRegex(ValueError, 'generated inputs'):
            release_gate.oracle_case(changed, 0, checkout)
        changed = dict(case, input_sha256=dict(case['input_sha256'], **{'query.json': 'b' * 64}))
        with self.assertRaisesRegex(ValueError, 'input file bytes'):
            release_gate.oracle_case(changed, 0, checkout)
        case['commands'][1]['command'][5] = 'beta'
        with self.assertRaisesRegex(ValueError, 'fixed tenant'):
            release_gate.oracle_case(case, 0, checkout)

    def test_toolchain_version_claim_requires_current_compiler_and_package_evidence(self):
        data = self.complete()
        errors = release_gate.assess(data, IDENTITY, self.root)
        self.assertTrue(any(error.startswith('supported_toolchain:') and 'command evidence' in error
                            for error in errors))

    def test_toolchain_observes_local_linux_compiler_and_full_package_starts(self):
        settings = {'GOVERSION': 'go1.27.3', 'GOOS': 'linux', 'GOARCH': 'amd64',
                    'GOHOSTOS': 'linux', 'GOHOSTARCH': 'amd64', 'GOTOOLCHAIN': 'local', 'GOFLAGS': '',
                    'GOWORK': 'off', 'GOMOD': '/fq/source/go.mod',
                    'GOROOT': '/fq/sdk/go', 'GOTOOLDIR': '/fq/sdk/go/pkg/tool/linux_amd64'}
        events = [{'Action': action, 'Package': package} for package in sorted(release_gate.GO_TEST_PACKAGES)
                  for action in ('start', 'pass')]
        args = ['go', 'test', '-json', '-count=1', './...']
        for case, message in ((None, None), ('auto', 'build overrides'), ('cross', 'unsupported'),
                              ('compiler', 'compiler output'), ('packages', 'execution starts'),
                              ('dirty start', 'checkout'), ('reused', 'observation is invalid or reused'),
                              ('swapped driver', 'Go executable changed'),
                              ('different executable', 'did not invoke the observed executable')):
            with self.subTest(case=case):
                active = dict(settings)
                if case == 'auto':
                    active['GOTOOLCHAIN'] = 'auto'
                if case == 'cross':
                    active['GOHOSTOS'] = 'windows'
                package_events = events[1:] if case == 'packages' else events
                invocations = {
                    'driver': (['go', 'version'], b'go version go1.27.3 linux/amd64\n'),
                    'settings': (['go', 'env', '-json', *release_gate.GO_SETTINGS], json.dumps(active).encode()),
                    'compiler': (['go', 'tool', 'compile', '-V=full'],
                                 b'compile version go1.27.4\n' if case == 'compiler' else b'compile version go1.27.3\n'),
                    'packages': (args, b''.join(json.dumps(row).encode() + b'\n' for row in package_events)),
                }
                record = dict(schema_version=1, evidence_type='toolchain', source=IDENTITY, status='PASS',
                              commit='1' * 40, go='go1.27.3', platform='linux/amd64', runtime_verified=True)
                for name, (argv, out) in invocations.items():
                    packet = self.stream_record(name, argv, out)
                    path = packet['receipt']['path']
                    receipt = json.loads((self.root / path).read_bytes())
                    receipt.update(cwd='/fq/source', commit_before=receipt['commit'],
                                   git_status_before=' M go.mod' if case == 'dirty start' and name == 'compiler' else '',
                                   run_id='driver' if case == 'reused' else name)
                    receipt['environment']['machine'] = 'x86_64'
                    selected = {'path': '/fq/sdk/go/bin/go', 'selected_path': '/fq/bin/go', 'sha256': '2' * 64}
                    receipt['environment']['go_executable'] = selected
                    receipt['go_executable_after'] = (dict(selected, sha256='3' * 64)
                        if case == 'swapped driver' and name == 'compiler' else selected)
                    receipt['invoked_executable'] = ('/fq/another/go'
                        if case == 'different executable' and name == 'compiler' else selected['path'])
                    packet['receipt'] = self.ref(receipt, name=path)
                    record[name] = packet
                findings = release_gate.validate_reference(self.ref(record, 'toolchain'), IDENTITY, self.root)
                if message is None:
                    self.assertEqual(findings, [])
                else:
                    self.assertTrue(any(message in finding for finding in findings), findings)

    def test_go_criterion_requires_its_recorded_case_and_bound_stream(self):
        data=self.complete()
        events=[{'Action':'pass','Package':pkg} for pkg in (release_gate.ENGINE,release_gate.STRICT, release_gate.CLI,'facetquarry/cmd/fqbench')]
        events.append({'Action':'pass','Package':release_gate.ENGINE,'Test':'TestMalformedCorpus'})
        raw=b''.join(json.dumps(row).encode()+b'\n' for row in events)
        run=self.stream_record('go_tests',['go','test','-json','-count=1','./...'],raw)
        data['criteria'][0]['receipts']=[self.ref(run,'go_tests','tests.json')]
        self.assertFalse(any(e.startswith('AC-001:') for e in release_gate.assess(data,IDENTITY,self.root)))
        self.assertTrue(any(e.startswith('AC-003:') for e in release_gate.assess(data,IDENTITY,self.root)))
        (self.root/run['stdout']['path']).write_bytes(raw+b'\n')
        self.assertTrue(any('AC-001:' in e and 'digest' in e for e in release_gate.assess(data,IDENTITY,self.root)))

    def test_resource_sum_differs_and_enforcement_cannot_be_named_only(self):
        for modifier in ({'total_attributable_bytes':99}, {'enforcement_record':'some claim'},
                         {'admitted_peak_bytes':12_000_000_000}):
            data=self.complete()
            stored=json.loads((self.root/'resource.json').read_text())
            ref=self.ref(dict(stored,**modifier),'resource','resource.json')
            self.assertTrue(release_gate.validate_reference(ref,IDENTITY,self.root,'resource'))
        data=self.complete()
        data['criteria'][19]['receipts']=data['gate_evidence']['resource_inventory_complete']
        errors=release_gate.assess(data,IDENTITY,self.root)
        self.assertTrue(any(e.startswith('AC-020:') and 'quota probe evidence missing' in e for e in errors))
        (self.root/'enforcement.json').unlink()
        self.assertTrue(any(e.startswith('AC-020:') for e in release_gate.assess(data,IDENTITY,self.root)))

    def quota_fixture(self):
        data = self.complete()
        resource = json.loads((self.root / 'resource.json').read_bytes())
        volume = '/owned/capacity'
        image = volume + '.img'
        cap, attempted = 2_300_000_000, 2_400_000_000
        roots = json.dumps([image]).encode()
        inventory = [{'root': path, 'accounted_bytes': size, 'symlinks_not_followed': []}
                     for path, size in ((volume, 100), (image, cap))]
        resource.update(inventory=[dict(row, scope=row['root']) for row in inventory],
                        admitted_peak_bytes=6_600_000_000, total_attributable_bytes=cap + 100)
        observed = {'inventory': inventory, 'total_attributable_bytes': cap + 100, 'admission': 'ALLOW',
                    'limit_bytes': 15_000_000_000, 'admission_ceiling_bytes': 12_000_000_000,
                    'reserved_growth_bytes': 2_000_000_000,
                    'external_allocation_sha256': hashlib.sha256(roots).hexdigest()}
        disk = self.stream_record('disk', ['python3', 'scripts/disk_guard.py', '--root', volume,
                                  '--reserve', '2000000000', '--external', '/owned/roots.json'],
                                  json.dumps(observed).encode())
        snapshots = {}
        commands = {
            'mount': (['findmnt', '--json', '--mountpoint', volume, '-o', 'TARGET,FSTYPE,SOURCE'],
                      json.dumps({'filesystems': [{'target': volume, 'fstype': 'ext4', 'source': '/dev/loop5'}]}).encode()),
            'loop': (['losetup', '--json', '--list', '--associated', image, '--output', 'NAME,BACK-FILE'],
                     json.dumps({'loopdevices': [{'name': '/dev/loop5', 'back-file': image}]}).encode()),
            'size': (['stat', '--format=%d:%i:%s', '--', image], f'20:99:{cap}\n'.encode()),
        }
        for side in ('before', 'after'):
            snapshots[side] = {name: self.stream_record(side + '-' + name, argv, stdout)
                               for name, (argv, stdout) in commands.items()}
        denial = b'fallocate: fallocate failed: No space left on device\n'
        probe = self.stream_record('probe', ['fallocate', '-l', str(attempted), volume + '/quota-probe'], b'', denial)
        def update_receipts(packets, **changes):
            for packet in packets:
                path = packet['receipt']['path']
                receipt = json.loads((self.root / path).read_bytes())
                receipt.update(cwd=volume + '/source', **changes)
                packet['receipt'] = self.ref(receipt, name=path)
        update_receipts([disk, *snapshots['before'].values()])
        update_receipts([probe], status='FAIL', exit_code=1,
                        started_at='2026-11-29T10:02:00Z', ended_at='2026-11-29T10:02:01Z')
        update_receipts(snapshots['after'].values(), started_at='2026-11-29T10:02:02Z', ended_at='2026-11-29T10:02:03Z')
        proof = dict(schema_version=1, evidence_type='resource_enforcement', source=IDENTITY, status='PASS',
                     enforcement='host_filesystem_quota', scope=volume, enforced_bytes=cap, attempted_bytes=attempted,
                     probe=probe, disk=disk, external_roots=self.stream_ref('external.json', roots), **snapshots)
        return resource, proof

    def test_quota_proof_links_attempt_mount_backing_and_live_inventory(self):
        for change, message in ((None, None), ('wrong probe path', 'probe invocation'),
                                ('wrong probe exit', 'probe command'),
                                ('wrong loop', 'loopback backing'),
                                ('changed backing', 'backing changed'),
                                ('unbound inventory', 'inventory differs'),
                                ('unbound manifest', 'differ from the disk guard input'),
                                ('unreserved quota', 'unreserved filesystem growth')):
            with self.subTest(change=change):
                resource, proof = self.quota_fixture()
                if change in ('wrong probe path', 'wrong probe exit'):
                    cmd = json.loads((self.root / proof['probe']['receipt']['path']).read_bytes())
                    if change == 'wrong probe path':
                        cmd['command'][-1] = '/different/quota-probe'
                    else:
                        cmd['exit_code'] = 2
                    proof['probe']['receipt'] = self.ref(cmd, name='probe-receipt.json')
                elif change in ('wrong loop', 'changed backing'):
                    packet, new_stdout = (
                        (proof['before']['loop'], b'{"loopdevices":[{"name":"/dev/loop99","back-file":"/owned/capacity.img"}]}')
                        if change == 'wrong loop' else (proof['after']['size'], b'20:100:2300000000\n'))
                    packet['stdout'] = self.stream_ref(packet['stdout']['path'], new_stdout)
                    path = packet['receipt']['path']
                    cmd = json.loads((self.root / path).read_bytes())
                    packet['receipt'] = self.ref(dict(cmd, stdout_sha256=packet['stdout']['sha256']), name=path)
                elif change == 'unbound inventory':
                    resource['inventory'][0]['accounted_bytes'] -= 1
                    resource['total_attributable_bytes'] -= 1
                elif change == 'unbound manifest':
                    proof['external_roots'] = self.stream_ref('external.json', b'["/owned/capacity.img"]\n')
                elif change == 'unreserved quota':
                    resource['admitted_peak_bytes'] -= 1
                resource['enforcement_record'] = self.ref(proof, 'resource_enforcement', 'enforcement.json')
                ref = self.ref(resource, 'resource', 'resource.json')
                errors = release_gate.validate_reference(ref, IDENTITY, self.root)
                if message is None:
                    self.assertEqual(errors, [])
                else:
                    self.assertTrue(any(message in e for e in errors), errors)

    def test_public_audit_fails_for_unavailable_history(self):
        (self.root/'verification').mkdir()
        (self.root/'verification/public_allowlist.json').write_text(json.dumps({'files':['verification/public_allowlist.json']}))
        output=io.StringIO()
        failed_git=subprocess.CompletedProcess(['git','rev-list'],128,'','unavailable history')
        with patch.object(public_audit,'ROOT',self.root), patch.object(public_audit.subprocess,'run',return_value=failed_git), contextlib.redirect_stdout(output):
            self.assertEqual(public_audit.main(),1)
        self.assertFalse(json.loads(output.getvalue())['history_audited'])

    def test_export_gate_rejects_an_unbound_public_audit_claim(self):
        data = self.complete()
        data['criteria'][17]['receipts'] = data['gate_evidence']['public_export_audited']
        errors = release_gate.assess(data, IDENTITY, self.root)
        self.assertTrue(any(error.startswith('AC-018:') and 'command evidence' in error for error in errors))

    def test_export_gate_checks_each_new_commit_and_each_publication_ref(self):
        base, edit, restore, unrelated = (str(n) * 40 for n in range(1, 5))

        def git(*args):
            if args[0] == 'rev-parse':
                return restore.encode() + b'\n'
            if args[0] == 'for-each-ref':
                return f'refs/heads/candidate {restore}\nrefs/heads/another {unrelated}\n'.encode()
            if args[:2] == ('cat-file', '-t'):
                return b'commit\n'
            if args[0] == 'rev-list':
                self.assertIn(unrelated, args)
                return f'{edit} {base}\n{restore} {edit}\n'.encode()
            if args[0] == 'diff-tree':
                self.assertIn(edit, args)
                return b'scripts/public_audit.py\0'
            self.fail(f'unexpected Git query: {args}')

        with self.assertRaisesRegex(ValueError, 'non-evidence changes'):
            release_gate.export_history(git, base, [base])

    def test_digest_correct_failed_and_stale_summaries_reject(self):
        for changed in ({'status':'FAIL'}, {'source':'f'*64}):
            with self.subTest(changed=changed):
                data=self.complete()
                record={'schema_version':1,'evidence_type':'oracle_summary','source':IDENTITY,'status':'PASS','seed_count':1000,**changed}
                data['criteria'][0]['receipts']=[self.ref(record,'oracle_summary','summary.json')]
                self.assertTrue(any(e.startswith('AC-001:') for e in release_gate.assess(data,IDENTITY,self.root)))

    def test_renamed_or_mislabeled_command_cannot_bypass_status(self):
        data=self.complete()
        ref=self.ref({**self.command(),'status':'FAIL','exit_code':1},'oracle_summary','renamed.json')
        data['criteria'][0]['receipts']=[ref]
        self.assertTrue(any(e.startswith('AC-001:') for e in release_gate.assess(data,IDENTITY,self.root)))
        del ref['kind']
        self.assertTrue(any(e.startswith('AC-001:') for e in release_gate.assess(data,IDENTITY,self.root)))

    def test_boolean_gates_do_not_substitute_for_evidence(self):
        data=self.complete();data.pop('gate_evidence')
        self.assertEqual(sum('typed gate evidence missing' in x for x in release_gate.assess(data,IDENTITY,self.root)),7)

    def test_review_resource_manual_schema_source_and_status_enforced(self):
        for kind in ('review','resource','manual'):
            for change in ({'status':'FAIL'}, {'source':'f'*64}, {'evidence_type':'unknown'}):
                with self.subTest(kind=kind,change=change):
                    data=self.complete()
                    key=next(key for key,value in release_gate.GATE_KINDS.items() if value==kind)
                    ref=data['gate_evidence'][key][0]
                    record=json.loads((self.root/ref['path']).read_text());record.update(change)
                    data['gate_evidence'][key]=[self.ref(record,kind,kind+'.json')]
                    self.assertTrue(any(e.startswith(key+':') for e in release_gate.assess(data,IDENTITY,self.root)))
        data=self.complete();record={'schema_version':1,'evidence_type':'resource','source':IDENTITY,'status':'PASS'}
        data['gate_evidence']['resource_inventory_complete']=[self.ref(record,'resource','resource.json')]
        self.assertTrue(any(e.startswith('resource_inventory_complete:') for e in release_gate.assess(data,IDENTITY,self.root)))

    def test_invalid_or_external_reference_rejects(self):
        self.assertTrue(release_gate.validate_reference({'path':'../outside.json','sha256':'c'*64},IDENTITY,self.root))
        self.assertTrue(release_gate.validate_reference(True,IDENTITY,self.root))
        self.assertTrue(release_gate.validate_record([], 'command', IDENTITY))


class BenchmarkResume(unittest.TestCase):
    def test_group_reference_preserves_independent_truth_and_eligible_filters(self):
        filters = {'all': {}, 'small': {'p001': 'yes'}, 'two': {'p20': 'yes', 'parity': '0'},
                   'empty': {'parity': 'absent'}}
        raw, vectors = benchmark.workload(42, 5, 'ties', 'negative', 131, 5)
        foreign = dict(raw[0], tenant='beta', vector=vectors[0])
        prepared = oracle.prepare_records([foreign, *reversed(raw)])
        expected = {label: [oracle.expected_prepared(prepared, {'vector': v, 'filter': filt, 'k': 10}, 'alpha')
                            for v in vectors] for label, filt in filters.items()}
        truth, eligible = benchmark.group_reference(prepared, vectors, filters, 10)
        self.assertEqual(truth, expected)
        self.assertEqual(eligible['all'], {row['id'] for row in raw})
        self.assertEqual(eligible['small'], {row['id'] for row in raw if row['metadata']['p001'] == 'yes'})
        self.assertEqual(eligible['empty'], set())

    def test_limit_keeps_later_persisted_failure(self):
        config={'n':[2],'dimension':1,'distributions':['ties'],'correlations':['independent'],
            'seeds':[11,23],'selectivities':[1.0],'two_facet':False,'ef':[10],
            'queries':1,'warmup':0,'repetitions':1,'k':1,'m':2,'ef_construction':4,
            'build_budget':100,'concurrency':1}
        cfg_hash=hashlib.sha256(json.dumps(config,sort_keys=True).encode()).hexdigest()[:12]
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);(root/'benchmarks').mkdir();(root/'benchmarks/grid.json').write_text(json.dumps({'smoke':config}))
            folder=root/'.local/benchmarks'/f'smoke-{IDENTITY[:12]}-{cfg_hash}';folder.mkdir(parents=True)
            (folder/'provenance.json').write_text(json.dumps(PROVENANCE))
            first_missing=True
            for seed in config['seeds']:
                for mode in ('exact','graph','postfilter','auto'):
                    cell={'n':2,'dimension':1,'distribution':'ties','correlation':'independent','seed':seed,
                        'filter_label':'all','filter':{},'mode':mode,'ef':10,'concurrency':1}
                    cid=hashlib.sha256(json.dumps(cell,sort_keys=True).encode()).hexdigest()[:20]
                    if first_missing:first_missing=False;continue
                    sample=folder/f'{cid}.samples.jsonl.gz'
                    with gzip.open(sample,'wt') as output:output.write('{}\n')
                    record={'cell':cell,'source':IDENTITY,'provenance':PROVENANCE,'stage':'measurement',
                        'response_contract_version':1,
                        'status':'FAIL' if seed==23 and mode=='auto' else 'PASS',
                        'samples_sha256':hashlib.sha256(sample.read_bytes()).hexdigest()}
                    (folder/f'{cid}.summary.json').write_text(json.dumps(record))
            def fake_run(args,**kwargs):
                return subprocess.CompletedProcess(args,2 if 'build' in args else 0,'','deliberate build failure')
            with patch.object(benchmark,'ROOT',root),patch.object(benchmark,'source_hash',return_value=IDENTITY), \
                    patch.object(benchmark,'binary_provenance',return_value=PROVENANCE), \
                    patch.object(benchmark,'verify_binary_hashes'),patch.object(benchmark,'run',side_effect=fake_run), \
                    patch.object(sys,'argv',['benchmark.py','--profile','smoke','--limit-cells','1']),contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(benchmark.main(),1)
            coverage=json.loads((folder/'coverage.json').read_text())
            self.assertEqual(coverage['completed_cells'],8)
            self.assertEqual(len(coverage['failed_cells']),2)
            self.assertEqual(coverage['missing_cells'],[])
            self.assertEqual(coverage['status'],'FAIL')

    def test_resume_rejects_changed_summary_source_or_binary(self):
        cell={'mode':'exact'}
        with tempfile.TemporaryDirectory() as directory:
            folder=Path(directory)
            record={'source':IDENTITY,'provenance':PROVENANCE,'cell':cell,'stage':'build','status':'FAIL'}
            path=folder/'one.summary.json'
            for update in ({'source':'f'*64},{'provenance':{}}):
                path.write_text(json.dumps({**record,**update}))
                with self.assertRaisesRegex(RuntimeError,'provenance'):
                    benchmark.collect_summaries(folder,{'one':cell},IDENTITY,PROVENANCE)

    def test_direct_benchmark_refuses_real_old_binaries_before_measuring(self):
        # A fresh copied technical tree differs from the source embedded in the
        # actual built executables. Neither build nor native timing may run.
        binaries=[common.executable(name) for name in ('facetquarry','fqbench')]
        for binary in binaries:
            self.assertTrue(binary.is_file(),f'build both executables before integration: {binary}')
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);(root/'scripts').mkdir();(root/'bin').mkdir();(root/'benchmarks').mkdir()
            for name in ('benchmark.py','benchmark_support.py','common.py','oracle.py'):
                shutil.copy2(ROOT/'scripts'/name,root/'scripts'/name)
            shutil.copy2(ROOT/'benchmarks/grid.json',root/'benchmarks/grid.json')
            (root/'different.py').write_text('# new technical source after binary build\n')
            for binary in binaries:shutil.copy2(binary,root/'bin'/binary.name)
            result=subprocess.run([sys.executable,str(root/'scripts/benchmark.py'),'--profile','smoke'],cwd=root,text=True,capture_output=True,timeout=30)
            self.assertNotEqual(result.returncode,0)
            self.assertIn('executable source differs',result.stderr)
            self.assertFalse((root/'.local/benchmarks').exists())

    def test_each_binary_source_checked(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);(root/'bin').mkdir()
            for name in ('facetquarry','fqbench'):common.executable(name,root).write_bytes(name.encode())
            for stale_name in ('facetquarry','fqbench'):
                def fake_run(args,**kwargs):
                    name=Path(args[0]).stem
                    return subprocess.CompletedProcess(args,0,json.dumps({'source':'f'*64 if name==stale_name else IDENTITY,'go':'go1.27.3'}),'')
                with self.subTest(stale=stale_name),patch.object(benchmark,'ROOT',root),patch.object(benchmark,'run',side_effect=fake_run):
                    with self.assertRaisesRegex(RuntimeError,stale_name+': executable source differs'):
                        benchmark.binary_provenance(IDENTITY)


class ResourceInventory(unittest.TestCase):
    def test_operator_workspace_and_external_environment(self):
        with tempfile.TemporaryDirectory() as directory:
            base=Path(directory);workspace=base/'workspace';workspace.mkdir()
            (workspace/'public').mkdir();(workspace/'public/source').write_bytes(b'a'*10)
            (workspace/'private').mkdir();(workspace/'private/toolchain').write_bytes(b'b'*300)
            external=base/'external.bin';external.write_bytes(b'c'*400)
            manifest=base/'allocations.json';manifest.write_text(json.dumps([str(external)]))
            output=io.StringIO()
            with patch.dict(os.environ,{'FQ_WORKSPACE_ROOT':str(workspace),'FQ_EXTERNAL_ALLOCATIONS':str(manifest)}), \
                    patch.object(sys,'argv',['disk_guard.py','--reserve','1']),contextlib.redirect_stdout(output):
                self.assertEqual(disk_guard.main(),0)
            report=json.loads(output.getvalue())
            self.assertGreaterEqual(report['total_attributable_bytes'],710)
            self.assertEqual(len(report['inventory']),2)
            self.assertFalse(report['hard_quota_enforced'])
            manifest.write_text(json.dumps([str(base/'missing')]))
            with patch.dict(os.environ,{'FQ_WORKSPACE_ROOT':str(workspace),'FQ_EXTERNAL_ALLOCATIONS':str(manifest)}), \
                    patch.object(sys,'argv',['disk_guard.py']),contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(disk_guard.main(),1)

    def test_nested_external_roots_not_double_counted(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);child=root/'child';child.mkdir();(child/'file').write_bytes(b'x'*10)
            external=root/'allocations.json';external.write_text(json.dumps([str(child),str(root)]))
            self.assertEqual(len(disk_guard.inventory_roots(root,external)),1)

    def test_disk_guard_binds_the_bytes_of_the_external_allocation_manifest(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            workspace = root / 'workspace'
            workspace.mkdir()
            allocation = root / 'cache'
            allocation.write_bytes(b'cached')
            manifest = root / 'allocations.json'
            raw = (json.dumps([str(allocation)], indent=2) + '\n').encode()
            manifest.write_bytes(raw)
            result = subprocess.run([sys.executable, str(ROOT / 'scripts/disk_guard.py'), '--root', str(workspace),
                                    '--external', str(manifest), '--reserve', '0'],
                                    check=True, capture_output=True, timeout=10)
            facts = json.loads(result.stdout)
            self.assertEqual(facts['external_allocation_sha256'], hashlib.sha256(raw).hexdigest())
            metadata = allocation.lstat()
            allocated = max(metadata.st_size, getattr(metadata, 'st_blocks', 0) * 512)
            self.assertEqual(facts['total_attributable_bytes'], allocated)

    def test_prepared_oracle_preserves_float32_order_and_distances(self):
        rng=random.Random(71)
        records=[{'tenant':'alpha','id':f'r{i:03d}','vector':[rng.uniform(-2,2) for _ in range(5)],'metadata':{'tag':str(i%2)}} for i in range(30)]
        prepared=oracle.prepare_records(records)
        for filt in ({},{'tag':'0'},{'tag':'absent'}):
            query={'vector':[1/3]*5,'filter':filt,'k':7}
            q=[oracle.f32(x) for x in query['vector']]
            direct=[]
            for r in records:
                if all(r['metadata'].get(k)==v for k,v in filt.items()):
                    direct.append({'id':r['id'],'distance':sum((a-oracle.f32(b))**2 for a,b in zip(q,r['vector']))})
            direct=sorted(direct,key=lambda x:(x['distance'],x['id']))[:7]
            self.assertEqual(oracle.expected_prepared(prepared,query,'alpha'),direct)


if __name__=='__main__':unittest.main()
