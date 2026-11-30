"""Fail closed on typed, source-bound acceptance evidence, regardless of filename.

References have path/sha256/kind. Legacy command receipts are recognized by their
contents, never by basename. gate_evidence maps required global gates to refs;
booleans alone cannot establish review, resource or manual qualification.
"""
from __future__ import annotations
import base64
import hashlib
import io
import json
import math
from pathlib import Path, PurePosixPath
import re
import subprocess
import tarfile
from common import ROOT,source_hash
from evidence_bundle import unique_object
from mutation import MUTATIONS, expected_failure
import oracle
import public_audit
import reference_qualification

GATE_KINDS = {
    'supported_toolchain': 'toolchain',
    'independent_review_complete': 'review',
    'full_benchmark_complete': 'benchmark_coverage',
    'owner_walkthrough_complete': 'manual',
    'public_export_audited': 'export_audit',
    'fresh_checkout_complete': 'fresh_checkout',
    'resource_inventory_complete': 'resource',
}
SUMMARY_KINDS = {'oracle_summary', 'mutation_summary', 'benchmark_coverage',
                 'fresh_checkout', 'review', 'resource', 'manual', 'toolchain', 'export_audit',
                 'go_tests', 'race_tests', 'cli_tests', 'offline_demo', 'browser_review',
                 'fuzz_campaign', 'integrity_controls'}

ENGINE = 'facetquarry/internal/engine'
STRICT = 'facetquarry/internal/strictjson'
CLI = 'facetquarry/cmd/facetquarry'
GO_TEST_PACKAGES = {ENGINE, STRICT, CLI, 'facetquarry/cmd/fqbench'}
REFERENCE_DRIVER = 'go version go1.27.3 linux/amd64'
REVIEW_MODELS = {'gpt-6.1-sol', 'gpt-6-sol'}
REVIEW_SCOPE = {'claims', 'source', 'tests', 'machine_receipts'}
REVIEW_SEVERITIES = {'critical', 'high', 'medium', 'low'}
GO_SETTINGS = ('GOVERSION', 'GOOS', 'GOARCH', 'GOHOSTOS', 'GOHOSTARCH', 'GOTOOLCHAIN',
               'GOFLAGS', 'GOWORK', 'GOMOD', 'GOROOT', 'GOTOOLDIR')
GO_CASES = {
    'AC-001': {(ENGINE, 'TestMalformedCorpus')},
    'AC-003': {(ENGINE, 'TestGraphDeterminismAndBounds')},
    'AC-004': {(ENGINE, 'TestPlannerBoundary'), (ENGINE, 'TestExactAndTies')},
    'AC-005': {(ENGINE, 'TestAcceptanceScopePoisonedForeignPayloads'), (ENGINE, 'TestAcceptanceScopeForeignReadSentinel')},
    'AC-006': {(ENGINE, 'TestBudget'), (ENGINE, 'TestPostfilterShortfall')},
    'AC-007': {(ENGINE, 'TestBudget')},
    'AC-008': {(ENGINE, 'TestInputOwnershipAndConcurrentReaders'), (ENGINE, 'TestAcceptanceLoadedOwnershipAnd16Readers')},
    'AC-009': {(ENGINE, 'TestSnapshotValidation'), (ENGINE, 'TestSnapshotHeaderAndSemanticBoundaries')},
    'AC-010': {(ENGINE, 'TestMidWorkCancellation'), (ENGINE, 'TestCancellationAndBuildBudget'), (ENGINE, 'TestSaveNeverClobbers')},
    'AC-011': {(ENGINE, 'TestStrictQuery'), (STRICT, 'TestAmbiguityAndLimits')},
}
OBLIGATIONS = {key: {'race_tests' if key in ('AC-005', 'AC-008') else 'go_tests'} for key in GO_CASES}
OBLIGATIONS.update({
    'AC-002': {'oracle_summary'}, 'AC-005': {'race_tests', 'mutation_summary', 'cli_tests'},
    'AC-007': {'go_tests', 'mutation_summary'}, 'AC-012': {'cli_tests'},
    'AC-013': {'offline_demo', 'browser_review'}, 'AC-014': {'mutation_summary'}, 'AC-015': {'fuzz_campaign'},
    'AC-016': {'benchmark_coverage'}, 'AC-017': {'benchmark_coverage'}, 'AC-018': {'export_audit'},
    'AC-019': {'fresh_checkout'}, 'AC-020': {'resource'}, 'AC-021': {'review'}, 'AC-022': {'manual'},
    'AC-023': {'offline_demo'}, 'AC-024': {'integrity_controls'},
})


def nonempty(value) -> bool:
    return isinstance(value, str) and bool(value.strip())


def require(condition, message):
    if not condition:
        raise ValueError(message)


def artifact(ref, root):
    return reference_qualification.decoded_ref(ref, root)


def recorded_command(record, root, identity, expected_exit=0):
    cmd = json.loads(artifact(record['receipt'], root))
    status = 'PASS' if expected_exit == 0 else 'FAIL'
    require(type(cmd.get('exit_code')) is int and cmd['exit_code'] == expected_exit and cmd.get('status') == status
            and not validate_record(dict(cmd, exit_code=0, status='PASS'), 'command', identity)
            and cmd.get('git_status') == ''
            and re.fullmatch('[0-9a-f]{40}', cmd.get('commit', '')) is not None,
            'committed command receipt missing or unexpected exit')
    if 'commit' in record:
        require(cmd['commit'] == record['commit'], 'command belongs to another commit')
    streams = [artifact(record[name], root) for name in ('stdout', 'stderr')]
    require(all(hashlib.sha256(raw).hexdigest() == cmd[name + '_sha256']
                for raw, name in zip(streams, ('stdout', 'stderr'), strict=True)), 'command stream differs from its receipt')
    return cmd, *streams


def toolchain_observation(record, identity, root):
    """Verify runtime observations within the trusted host and SDK boundary."""
    labels = ('driver', 'settings', 'compiler', 'packages')
    require(all(isinstance(record.get(label), dict) for label in labels),
            'pinned toolchain command evidence missing')
    commands = {label: recorded_command(record[label], root, identity) for label in labels}
    driver, driver_stdout, _ = commands['driver']
    require(driver['command'] == ['go', 'version'] and driver_stdout.strip() == REFERENCE_DRIVER.encode(),
            'pinned Go driver output differs')
    location = PurePosixPath(driver['cwd'])
    require(location.is_absolute() and location.anchor == '/' and location.name
            and '..' not in location.parts and str(location) == driver['cwd'], 'Go checkout path differs')
    observed = set()
    for cmd, _, stderr in commands.values():
        environment = cmd['environment']
        require(cmd['commit'] == record['commit'] == driver['commit'] and cmd['cwd'] == driver['cwd']
                and cmd.get('commit_before') == cmd['commit'] and cmd.get('git_status_before') == ''
                and environment == driver['environment'] and environment['system'] == 'Linux'
                and environment['machine'].lower() in ('amd64', 'x86_64')
                and environment['versions']['go'] == REFERENCE_DRIVER and not stderr.strip(),
                'Go toolchain commands differ in checkout, pinned host or runtime environment')
        require(isinstance(environment.get('go_executable'), dict)
                and environment['go_executable'] == cmd.get('go_executable_after'),
                'observed Go executable changed during the recorded command')
        require(cmd.get('invoked_executable') == environment['go_executable']['path'],
                'Go command did not invoke the observed executable')
        require(reference_qualification.timestamp(cmd['started_at']) < reference_qualification.timestamp(cmd['ended_at'])
                and nonempty(cmd.get('run_id')) and cmd['run_id'] not in observed, 'Go command observation is invalid or reused')
        observed.add(cmd['run_id'])

    settings, settings_stdout, _ = commands['settings']
    require(settings['command'] == ['go', 'env', '-json', *GO_SETTINGS], 'effective Go environment command differs')
    active = json.loads(settings_stdout)
    require(set(active) == set(GO_SETTINGS) and all(active[key] == value for key, value in {
        'GOVERSION': 'go1.27.3', 'GOOS': 'linux', 'GOARCH': 'amd64', 'GOHOSTOS': 'linux',
        'GOHOSTARCH': 'amd64', 'GOTOOLCHAIN': 'local', 'GOFLAGS': '', 'GOMOD': str(location / 'go.mod')}.items())
            and active['GOWORK'] in ('', 'off'), 'effective Go environment is unsupported or uses build overrides')
    goroot = PurePosixPath(active['GOROOT'])
    require(goroot.is_absolute() and goroot.anchor == '/' and goroot.name and '..' not in goroot.parts
            and str(goroot) == active['GOROOT'] and active['GOTOOLDIR'] == str(goroot / 'pkg/tool/linux_amd64'),
            'active Go compiler path differs from the installed SDK')
    selected = driver['environment']['go_executable']
    executable = PurePosixPath(selected['path'])
    require(executable.is_absolute() and executable.anchor == '/' and executable.name == 'go'
            and '..' not in executable.parts and str(executable) == selected['path']
            and str(goroot / 'bin/go') in (selected['path'], selected['selected_path'])
            and re.fullmatch('[0-9a-f]{64}', selected['sha256']),
            'observed Go executable differs from the installed SDK')

    compiler, compiler_stdout, _ = commands['compiler']
    require(compiler['command'] == ['go', 'tool', 'compile', '-V=full']
            and compiler_stdout.strip() == b'compile version go1.27.3', 'pinned Go compiler output differs')
    packages, stdout, stderr = commands['packages']
    require(packages['command'][0] == 'go', 'pinned Go package executable differs')
    go_test_observations(packages['command'][1:], stdout, stderr, require_start=True)


def fresh_checkout_observation(record, identity, root):
    command, stdout, _ = recorded_command(record, root, identity)
    go = 'go version go1.27.3 linux/amd64'
    suite = ['make', 'build', 'fmt', 'lint', 'check', 'test', 'integration', 'demo', 'clean']
    require(command['command'] == ['make', 'clean-verify'], 'fresh-checkout driver invocation differs')
    start = stdout.rfind(b'\n{\n')
    require(start >= 0 and b'python3 scripts/clean_verify.py' in stdout[:start], 'fresh-checkout driver summary missing')
    summary = json.loads(stdout[start + 1:])
    require(not validate_record(summary, 'fresh_checkout', identity) and summary.get('commit') == record['commit']
            and summary.get('source_unchanged') is True and summary.get('go') == go and summary.get('command') == suite
            and summary.get('retention_errors') == [] and summary.get('termination_reason') is None,
            'fresh-checkout driver did not prove clean retained reproduction')
    checkout = record.get('checkout')
    require(isinstance(checkout, dict), 'fresh-checkout wrapper evidence missing')
    terminal = summary['terminal_files']
    for name, key in (('stdout.txt', 'receipt'), ('stderr.txt', 'wrapper_stderr')):
        raw = artifact(checkout[key], root)
        require(terminal.get(name) == ['file', len(raw), hashlib.sha256(raw).hexdigest()],
                'checkout wrapper stream differs from retained driver summary')
    nested, nested_stdout, nested_stderr = recorded_command(checkout, root, identity)
    for receipt in (command, nested):
        environment = receipt.get('environment', {})
        require(environment.get('system') == 'Linux' and environment.get('versions', {}).get('go') == go,
                'fresh-checkout pinned Linux Go environment missing')
    timestamp = reference_qualification.timestamp
    require(nested.get('category') == 'fresh-checkout-commands' and nested.get('requirements') == ['AC-019']
            and nested['command'] == suite and nested['commit'] == command['commit']
            and timestamp(command['started_at']) <= timestamp(nested['started_at'])
            <= timestamp(nested['ended_at']) <= timestamp(command['ended_at']),
            'fresh-checkout nested command or execution window differs')
    markers = (b'go vet ./...', b'go test -count=1 ./...', b'python3 scripts/integration_environment.py',
               b'python3 scripts/demo.py', b'"cases": 6', b'"status": "PASS"',
               b'Removed owned binaries and temporary build files.')
    require(all(marker in nested_stdout for marker in markers)
            and re.search(rb'^Ran [1-9][0-9]* tests in [\d.]+s$', nested_stderr, re.M)
            and re.search(rb'^OK(?: \(skipped=[0-9]+\))?$', nested_stderr, re.M),
            'fresh-checkout build, integration, demo or cleanup evidence missing')


def mutation_observation(record, identity, root):
    command, stdout, _ = recorded_command(record, root, identity)
    require(command['command'] in (['python3', 'scripts/mutation.py'], ['python3', '-B', 'scripts/mutation.py'])
            and command.get('environment', {}).get('versions', {}).get('go', '').startswith('go version go1.27.3 '),
            'supported mutation command missing')
    summary = json.loads(stdout)
    require(not validate_record(summary, 'mutation_summary', identity) and summary['controls'] == record['controls'],
            'mutation controls differ from recorded command')
    controls = {row['mutation']: row for row in record['controls']}
    streams = record['control_streams']
    require(set(streams) == controls.keys(), 'mutation stream controls differ')
    phases = ('before', 'defect', 'restored')
    for name, path, anchor, changed, test in MUTATIONS:
        row = controls[name]
        source = reference_qualification.read_metadata(reference_qualification.safe_file(root, path))
        original = hashlib.sha256(source).hexdigest()
        expected_command = ['go', 'test', '-count=1', './internal/engine', '-run', f'^{test}$']
        require(row['test'] == test and row['command'] == expected_command and row['defect_exit'] == 1
                and source.count(anchor.encode()) == 1 and row['original_sha256'] == row['restored_sha256'] == original
                and row['mutated_sha256'] == hashlib.sha256(source.replace(anchor.encode(), changed.encode())).hexdigest(),
                'mutation target or restored source differs: ' + name)
        require(set(streams[name]) == set(phases) == row['phases'].keys(), 'mutation stream phases differ: ' + name)
        timestamp = reference_qualification.timestamp
        previous = timestamp(command['started_at'])
        final = timestamp(command['ended_at'])
        for phase in phases:
            facts = row['phases'][phase]
            expected_source = row['mutated_sha256'] if phase == 'defect' else original
            begin, end = timestamp(facts['started_at']), timestamp(facts['ended_at'])
            require(previous <= begin <= end <= final and facts['exit_code'] == row[phase + '_exit']
                    and facts['file_sha256_before'] == facts['file_sha256_after'] == expected_source,
                    'mutation phase source, exit or execution window differs: ' + name + '/' + phase)
            previous = end
            refs = streams[name][phase]
            require(set(refs) == {'stdout', 'stderr'} == facts['streams'].keys(), 'mutation stream labels differ: ' + name)
            run_stdout, run_stderr = (artifact(refs[label], root) for label in ('stdout', 'stderr'))
            require(all(hashlib.sha256(content).hexdigest() == facts['streams'][label]
                        for label, content in (('stdout', run_stdout), ('stderr', run_stderr))),
                    'mutation stream differs from recorded command: ' + name)
            if phase == 'defect':
                passed = expected_failure(name, test, run_stdout)
            else:
                passed = re.search(rb'^ok\s+facetquarry/internal/engine\s+[\d.]+s\r?$', run_stdout, re.M)
            require(passed, 'expected mutation test outcome missing: ' + name + '/' + phase)


def go_test_observations(args, stdout, stderr, *, race=False, require_start=False):
    expected = ['test', '-json', '-count=1', './...']
    if race:
        expected.insert(1, '-race')
    require(args == expected, 'full recorded Go test invocation differs')
    require(not stderr.strip(), 'Go test stderr is not empty')
    rows = [json.loads(row) for row in stdout.splitlines() if row.strip()]
    packages = {row.get('Package') for row in rows if row.get('Action') == 'pass' and not row.get('Test')}
    require(packages == GO_TEST_PACKAGES
            and not any(row.get('Action') in ('fail', 'build-fail') for row in rows), 'full Go package evidence differs')
    if require_start:
        require({row.get('Package') for row in rows if row.get('Action') == 'start' and not row.get('Test')}
                == GO_TEST_PACKAGES, 'actual Go package execution starts missing')
    return {(row.get('Package'), row.get('Test')) for row in rows
            if row.get('Action') == 'pass' and row.get('Test')}


def test_observations(record, kind, identity, root):
    cmd, stdout, stderr = recorded_command(record, root, identity)
    executable, *args = cmd['command']
    tool = Path(executable).name.removesuffix('.exe')
    if kind in ('go_tests', 'race_tests', 'fuzz_campaign'):
        env = cmd.get('environment', {})
        require(env.get('system') == 'Linux' and env.get('versions', {}).get('go') == REFERENCE_DRIVER
                and tool == 'go', 'pinned Linux Go command required')
    if kind in ('go_tests', 'race_tests'):
        return go_test_observations(args, stdout, stderr, race=kind == 'race_tests')
    if kind == 'cli_tests':
        require(tool in ('python', 'python3') and args in (
            ['-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_cli.py', '-v'],
            ['-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_cli.py', '-v']), 'CLI integration invocation differs')
        require(re.search(rb'^test_lifecycle_and_host_scope \([^)]+\) \.\.\. ok\r?$', stderr, re.M) is not None,
                'actual CLI lifecycle and scope test did not pass')
        return set()
    if kind == 'fuzz_campaign':
        target = record['target']
        require(target in ('FuzzQuery', 'FuzzSnapshot') and args == ['test', './internal/engine', '-run', '^$',
                '-fuzz', '^' + target + '$', '-fuzztime', '30s', '-parallel', '2'], 'fuzz invocation differs')
        elapsed = re.findall(rb'^ok\s+facetquarry/internal/engine\s+([\d.]+)s\r?$', stdout, re.M)
        executions = re.findall(rb'fuzz: elapsed: (\d+)s, execs: (\d+)', stdout)
        require(len(elapsed) == 1 and float(elapsed[0]) >= 30 and bool(executions)
                and int(executions[-1][0]) >= 30 and int(executions[-1][1]) > 0, 'recorded fuzz coverage is short')
        index = json.loads(artifact(record['corpus'], root))
        require(index.get('source') == identity and index.get('target') == target and index.get('run_id') == cmd.get('run_id')
                and index.get('status') == 'COMPLETE' and isinstance(index.get('members'), list)
                and re.fullmatch('[0-9a-f]{64}', index.get('archive_sha256', '')) is not None, 'retained fuzz corpus index differs')
        payload = artifact(index['archive'], root)
        require(hashlib.sha256(payload).hexdigest() == index['archive_sha256'], 'retained fuzz archive differs')
        with tarfile.open(fileobj=io.BytesIO(payload), mode='r:') as archive:
            expected = {row['path']: row for row in index['members']}
            files = archive.getmembers()
            require(len(files) == len(expected) == len(index['members']) and {row.name for row in files} == expected.keys(),
                    'retained corpus membership differs')
            for member in files:
                fact = expected[member.name]
                require(member.isfile() and member.size == fact['bytes'] and member.size > 0, 'retained corpus member differs')
                with archive.extractfile(member) as stream:
                    require(hashlib.file_digest(stream, 'sha256').hexdigest() == fact['sha256'], 'retained corpus digest differs')
        return {target}
    if kind == 'offline_demo':
        require(tool in ('python', 'python3') and args in (['scripts/demo.py'], ['-B', 'scripts/demo.py']), 'actual inspector invocation differs')
        demo = json.loads(stdout)
        trace = json.loads(artifact(record['trace'], root))
        page = artifact(record['html'], root)
        deps = json.loads(artifact(record['dependency_observation'], root))
        require(demo['cases'] == len(trace['cases']) == 6 and trace['source'] == identity and identity.encode() in page and page.count(b'<section id="case-') == 6,
                'offline inspector evidence differs')
        require(b"default-src 'none'" in page and not re.search(rb'<script\b|\b(?:src|href)\s*=\s*"(?:https?:|//)', page, re.I),
                'inspector requires external script or assets')
        require(deps['source'] == identity and deps['network_interfaces'] == ['lo'] and deps['undeclared_dependencies'] == [],
                'offline dependency observation differs')
    if kind == 'integrity_controls':
        require(tool in ('python', 'python3') and args in (['scripts/integrity_negative.py'], ['-B', 'scripts/integrity_negative.py']),
                'locked-file test invocation differs')
        controls = json.loads(stdout)
        rows = controls['controls']
        require(controls['source'] == identity and controls['status'] == 'PASS' and len(rows) == 2
                and {row['file'] for row in rows} == {'ACCEPTANCE_SPEC.md', 'verification/phase_definitions.json'}
                and all(row['status'] == 'PASS' and row['expected_assertion_failed'] is True and row['byte_exact_restore'] is True
                        and len(row['exits']) == 3 and row['exits'][0] == row['exits'][2] == 0 and row['exits'][1] != 0
                        and row['original_sha256'] == row['restored_sha256'] != row['defect_sha256'] for row in rows),
                'locked-file negative controls did not prove detection and exact restoration')
    return set()


def resource_observation(record, identity, root, bundle_cache):
    proof = json.loads(artifact(record['enforcement_record'], root))
    require(proof['schema_version'] == 1 and proof['evidence_type'] == 'resource_enforcement'
            and proof['source'] == identity and proof['status'] == 'PASS', 'enforcement record source or status differs')
    method = proof.get('enforcement')
    require(('probe' in proof and method == 'host_filesystem_quota')
            or ('reference' in proof and method == 'approved_remote_filesystem'), 'quota probe evidence missing')
    volume = PurePosixPath(proof['scope'])
    require(volume.is_absolute() and volume.anchor == '/' and volume.name and '..' not in volume.parts
            and str(volume) == proof['scope'], 'invalid enforced filesystem path')
    image = str(volume.with_name(volume.name + '.img'))
    cap, attempted = proof['enforced_bytes'], proof['attempted_bytes']
    require(type(cap) is int and type(attempted) is int and 0 < cap <= 15_000_000_000 and attempted > cap,
            'quota geometry differs')
    disk_packet = proof['disk']
    disk, stdout, _ = recorded_command(disk_packet, root, identity)
    tool, *args = disk['command']
    if args[:1] == ['-B']:
        args = args[1:]
    floor = ['--filesystem-free-floor', '500000000'] if method == 'approved_remote_filesystem' else []
    require(tool in ('python', 'python3') and args[:-1] == [
        'scripts/disk_guard.py', '--root', str(volume), '--reserve', '2000000000', *floor, '--external']
            and PurePosixPath(args[-1]).is_absolute() and disk['cwd'] == str(volume / 'source')
            and disk['environment']['system'] == 'Linux', 'live disk inventory invocation differs')
    observed = json.loads(stdout)
    external_raw = artifact(proof['external_roots'], root)
    require(hashlib.sha256(external_raw).hexdigest() == observed['external_allocation_sha256'],
            'retained external roots differ from the disk guard input')
    external = json.loads(external_raw)
    require(isinstance(external, list) and all(isinstance(value, str) for value in external)
            and len(set(external)) == len(external) and str(volume) not in external and image in external,
            'external roots must include the quota backing image')
    roots = [PurePosixPath(value) for value in [str(volume), *external]]
    require(all(path.is_absolute() and path.anchor == '/' and path.name and '..' not in path.parts
                for path in roots)
            and set(map(str, roots)) == {str(volume), *external}
            and all(not any(parent in roots for parent in path.parents) for path in roots),
            'quota inventory roots overlap or are not canonical')
    expected = [{'root': row['scope'], 'accounted_bytes': row['accounted_bytes'], 'symlinks_not_followed': []}
                for row in record['inventory']]
    require(observed['inventory'] == expected and {row['root'] for row in expected} == {str(volume), *external}
            and observed['total_attributable_bytes'] == record['total_attributable_bytes']
            and observed['admission'] == 'ALLOW' and observed['reserved_growth_bytes'] == record['reserve_bytes']
            and observed['limit_bytes'] == 15_000_000_000 and observed['admission_ceiling_bytes'] == 12_000_000_000,
            'live disk inventory differs from release inventory')
    accounted = {row['root']: row['accounted_bytes'] for row in expected}
    require(accounted[str(volume)] <= cap <= accounted[image], 'mounted usage or backing allocation differs from quota')
    # Charge the full backing alongside the live contents and reserve the unused
    # mount capacity. This deliberately overcounts the fixed image.
    require(record['admitted_peak_bytes'] >= record['total_attributable_bytes'] + record['reserve_bytes']
            + cap - accounted[str(volume)], 'unreserved filesystem growth')
    if method == 'approved_remote_filesystem':
        require(record.get('approved_remote_runner') is True, 'approved named runner observation missing')
        envelope = json.loads(artifact(proof['reference'], root))
        run_id = disk['run_id']
        require(re.fullmatch(r'[0-9]{8}T[0-9]{6}Z-[0-9a-f]{10}', run_id), 'disk inventory run identity missing')
        folder = f'.local/evidence/{run_id}'
        require(disk['stdout'] == folder + '/stdout.txt' and disk['stderr'] == folder + '/stderr.txt',
                'disk inventory streams differ from the recorded paths')
        members = {f'{folder}/{file}': hashlib.sha256(artifact(disk_packet[label], root)).hexdigest()
                   for label, file in (('receipt', 'receipt.json'), ('stdout', 'stdout.txt'), ('stderr', 'stderr.txt'))}
        verified = reference_qualification.validate_envelope(envelope, root, identity, bundle_cache,
                                                             required_members=members)
        quota = verified['quota']
        context = verified['run_context']
        require(context['commit'] == disk['commit']
                and observed['reference_reservation']['run_context'] == quota.get('profile_context', context)
                and observed['filesystem_free_floor_bytes'] == 500_000_000
                and observed['reference_reservation']['global_peak_bytes'] <= record['admitted_peak_bytes']
                and quota['volume_path'] == str(volume) and quota['image_path'] == image
                and quota['volume_file_bytes'] == cap and quota['oversized_allocation_bytes'] == attempted,
                'approved named runner volume, allocation or commit differs')
    else:
        require(record.get('hard_quota_enforced') is True, 'host quota status missing')
        host_quota_observation(proof, root, identity, disk, volume, image, cap, attempted)


def host_quota_observation(proof, root, identity, disk, volume, image, cap, attempted):
    """Read retained commands against one fixed Linux ext4 loop image."""
    try:
        probe, out, err = recorded_command(proof['probe'], root, identity, expected_exit=1)
    except ValueError as error:
        raise ValueError('quota probe command: ' + str(error)) from error
    require(probe['command'] == ['fallocate', '-l', str(attempted), str(volume / 'quota-probe')],
            'quota probe invocation does not target the enforced mount')
    require(not out and err.strip() == b'fallocate: fallocate failed: No space left on device',
            'quota probe did not retain the expected OS refusal')
    timestamp = reference_qualification.timestamp
    def require_matching_command(command, position):
        begin, end = timestamp(command['started_at']), timestamp(command['ended_at'])
        require(command['commit'] == disk['commit'] and command['cwd'] == disk['cwd']
                and command['environment'] == disk['environment']
                and begin < end
                and (position != 'before' or end <= timestamp(probe['started_at']))
                and (position != 'after' or begin >= timestamp(probe['ended_at'])),
                'quota observation checkout, environment or time window differs')
    require_matching_command(probe, 'probe')
    require_matching_command(disk, 'before')

    def observe(position):
        snapshot = proof[position]
        mount, mount_output, _ = recorded_command(snapshot['mount'], root, identity)
        require_matching_command(mount, position)
        require(mount['command'] == ['findmnt', '--json', '--mountpoint', str(volume), '-o', 'TARGET,FSTYPE,SOURCE'],
                'quota mount invocation differs')
        mounts = json.loads(mount_output)['filesystems']
        require(len(mounts) == 1 and mounts[0]['target'] == str(volume) and mounts[0]['fstype'] == 'ext4'
                and re.fullmatch(r'/dev/loop[0-9]+', mounts[0]['source']), 'mounted quota filesystem differs')

        loop, loop_output, _ = recorded_command(snapshot['loop'], root, identity)
        require_matching_command(loop, position)
        argv = ['losetup', '--json', '--list', '--associated', image, '--output', 'NAME,BACK-FILE']
        require(loop['command'] in (argv, ['sudo', '-n', *argv])
                and json.loads(loop_output)['loopdevices'] == [{'name': mounts[0]['source'], 'back-file': image}],
                'quota loopback backing differs')

        size, size_output, _ = recorded_command(snapshot['size'], root, identity)
        require_matching_command(size, position)
        require(size['command'] == ['stat', '--format=%d:%i:%s', '--', image]
                and re.fullmatch(rb'[0-9]+:[1-9][0-9]*:' + str(cap).encode(), size_output.strip()),
                'quota backing identity or size differs')
        return mounts[0], size_output.strip()

    require(observe('before') == observe('after'), 'mounted quota or backing changed during the probe')


def browser_observation(record, identity, root):
    trace = json.loads(artifact(record['capture'], root))
    require(trace.get('source') == identity and trace.get('status') == 'PASS' and nonempty(trace.get('browser'))
            and trace.get('layout') == {'desktop': 'PASS', 'narrow': 'PASS'} and trace.get('keyboard') == 'PASS',
            'actual browser layout and keyboard observation missing')
    page = artifact(record['html'], root)
    require(identity.encode() in page and hashlib.sha256(page).hexdigest() == trace.get('html_sha256'),
            'browser capture belongs to different inspector bytes')


def export_audit_observation(record, identity, root):
    require(all(isinstance(record.get(key), dict) for key in ('tree_audit', 'secret_scan', 'reviewed_allowlist')),
            'export command evidence and reviewed allowlist missing')
    audit, stdout, _ = recorded_command(record['tree_audit'], root, identity)
    scanner, scan_stdout, scan_stderr = recorded_command(record['secret_scan'], root, identity)
    commit = record['commit']
    require(audit['commit'] == scanner['commit'] == commit, 'export audit and scanner checkout differ')

    def direct(command, option):
        tool, *args = command['command']
        return tool in ('python', 'python3') and args in (
            ['scripts/public_audit.py', option], ['-B', 'scripts/public_audit.py', option])

    require(direct(audit, '--release') and direct(scanner, '--scan'), 'public audit or scanner invocation differs')
    observed, scanned = json.loads(stdout), json.loads(scan_stdout)
    require(not validate_record(observed, 'export_audit', identity)
            and observed['audit_mode'] == 'release' and observed['history_status'] == 'PASS'
            and observed['commit'] == commit and observed['tree'] == record['tree'],
            'committed public tree or history observation differs')
    raw = artifact(record['reviewed_allowlist'], root)
    names = json.loads(raw)['files']
    files = observed['files']
    require(isinstance(names, list) and names and isinstance(files, dict)
            and hashlib.sha256(raw).hexdigest() == observed['allowlist_sha256']
            and len(names) == len(files) == observed['current_tree_files'] == record['current_tree_files']
            and set(names) == files.keys()
            and all(public_audit.path_name(name) and not public_audit.private_path(name)
                    and re.fullmatch('[0-9a-f]{64}', digest) for name, digest in files.items()),
            'reviewed allowlist or recorded export inventory differs')
    require(observed['licenses'] == {name: files[name] for name in public_audit.LICENSES}
            and all(hashlib.sha256(reference_qualification.safe_file(root, name).read_bytes()).hexdigest() == files[name]
                    for name in public_audit.LICENSES), 'audited license bytes differ')
    tips = public_audit.tip_oids(commit, observed['refs'])
    require(scanned['schema_version'] == 1 and scanned['evidence_type'] == 'secret_scan'
            and scanned['source'] == identity and scanned['commit'] == commit
            and scanned['refs'] == observed['refs'] and scanned['argv'] == public_audit.scanner_command(tips)
            and scanned['status'] == 'PASS' and type(scanned['exit_code']) is int and scanned['exit_code'] == 0
            and scanned['git_no_replace_objects'] is True
            and re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', scanned['version'])
            and scanned['configuration_sha256'] == hashlib.sha256(public_audit.SCANNER_CONFIG.encode()).hexdigest(),
            'Gitleaks version, configuration, execution or Git ref scope differs')
    counts = re.findall(rb'\b([0-9]+) commits scanned\b', scan_stderr)
    count = observed['history_commits_checked']
    require(type(count) is int and count > 0 and counts == [str(count).encode()]
            and b'no leaks found' in scan_stderr and scan_stderr.strip().endswith(b'no leaks found')
            and observed['history_blobs_checked'] > 0 and observed['history_path_associations'] >= len(files),
            'scanner output does not demonstrate the audited history coverage')

    def git(*args):
        result = subprocess.run(['git', '--no-replace-objects', *args], cwd=root,
                                capture_output=True, check=False, timeout=15)
        require(result.returncode == 0, 'audited commit or current export relationship could not be verified')
        return result.stdout

    require(Path(git('rev-parse', '--show-toplevel').decode().strip()).resolve() == root.resolve()
            and git('rev-parse', f'{commit}^{{tree}}').decode('ascii').strip() == record['tree'],
            'audited commit or tree does not match repository Git objects')
    committed = list(public_audit.tree_rows(git('ls-tree', '-r', '-z', '--full-tree', commit)))
    require(len(committed) == len(files) and {row[0] for row in committed} == files.keys()
            and all(mode in ('100644', '100755') and kind == 'blob' for _, mode, kind, _ in committed)
            and git('show', f'{commit}:{public_audit.ALLOWLIST}') == raw,
            'export inventory or reviewed manifest differs from the committed tree')
    git('merge-base', '--is-ancestor', commit, 'HEAD')
    export_history(git, commit, tips)


def export_history(git, audited_commit, audited_tips):
    head = git('rev-parse', 'HEAD').decode('ascii').strip()
    current_refs = public_audit.refs(git)
    current_tips = public_audit.tip_oids(head, current_refs)
    require(all(git('cat-file', '-t', tip).strip() == b'commit'
                for tip in set(current_tips) - set(audited_tips)),
            'new publication ref is not a commit in the reviewed scope')
    rows = git('rev-list', '--topo-order', '--reverse', '--parents', *current_tips,
               '--not', *audited_tips).decode('ascii').splitlines()
    require(len(rows) <= public_audit.MAX_OBJECTS, 'new publication history exceeds audit admission')
    allowed_parents = {audited_commit}
    for row in rows:
        commit, *parents = row.split()
        require(len(parents) == 1 and parents[0] in allowed_parents,
                'publication refs introduce history outside the reviewed export ancestry')
        paths = git('diff-tree', '--no-commit-id', '--name-only', '--no-renames', '-r', '-z',
                    parents[0], commit, '--').decode('utf-8').split('\0')[:-1]
        require(all(path in ('verification/criterion_status.json', public_audit.ALLOWLIST)
                    or (path.startswith('verification/published/') and public_audit.path_name(path)
                        and not public_audit.private_path(path)) for path in paths),
                'publication history contains non-evidence changes since the audited commit')
        audit_export_object(git, commit, 'commit', 'commit-metadata.txt')
        if paths:
            for name, mode, kind, oid in public_audit.tree_rows(
                    git('ls-tree', '-r', '-z', '--full-tree', commit, '--', *paths)):
                require(kind == 'blob' and mode in ('100644', '100755'), 'invalid published evidence file mode')
                audit_export_object(git, oid, kind, name)
        allowed_parents.add(commit)
    require(current_refs == public_audit.refs(git) and head == git('rev-parse', 'HEAD').decode('ascii').strip(),
            'publication refs changed during evidence validation')


def audit_export_object(git, oid, kind, label):
    require(int(git('cat-file', '-s', oid)) <= public_audit.MAX_FILE
            and not public_audit.problems(label, git('cat-file', kind, oid)),
            'new publication evidence or commit metadata failed export review')


def oracle_stream(record):
    encoded = record['base64']
    limit = oracle.MAX_CLI_STREAM_BYTES
    require(isinstance(encoded, str) and len(encoded) <= 4 * ((limit + 2) // 3),
            'oracle command stream exceeds admission')
    raw = base64.b64decode(encoded, validate=True)
    require(record['truncated'] is False
            and type(record['observed_bytes']) is type(record['retained_bytes']) is int
            and len(raw) == record['observed_bytes'] == record['retained_bytes'] <= limit
            and hashlib.sha256(raw).hexdigest() == record['sha256'] == record['retained_sha256'],
            'oracle command stream differs from capture')
    return raw


def oracle_case(case, seed, checkout, *, require_input_witness=True):
    corpus, query, count = oracle.case_inputs(seed)
    expected = oracle.expected(corpus['records'], query, 'alpha')
    def canonical(value):
        return json.dumps(value, sort_keys=True, allow_nan=False)
    require(case['status'] == 'PASS' and 'error' not in case
            and all(type(case[key]) is int and case[key] == value for key, value in {
                'seed': seed, 'generator_seed': oracle.GENERATOR_SEED + seed, 'dimension': corpus['dimension'],
                'records_per_tenant': count, 'hits': len(expected)}.items())
            and canonical(case['corpus']) == canonical(corpus) and canonical(case['query']) == canonical(query)
            and canonical(case['independent_expected']) == canonical(expected), 'oracle generated inputs or expected hits differ')
    if require_input_witness:
        require(case['input_sha256'] == {name: hashlib.sha256(oracle.input_bytes(value)).hexdigest()
                                        for name, value in {'corpus.json': corpus, 'query.json': query}.items()},
                'oracle input file bytes differ from generated inputs')
    build, search = case['commands']
    binary = str(checkout / 'bin/facetquarry')
    scratch = PurePosixPath(build['command'][3]).parent
    require(scratch.parent == checkout / '.cache/tmp' and scratch.name != '..'
            and build['command'] == [binary, 'build', '--input', str(scratch / 'corpus.json'),
                                     '--output', str(scratch / 'index.fq')]
            and search['command'] == [binary, 'search', '--index', str(scratch / 'index.fq'),
                                      '--tenant', 'alpha', '--query', str(scratch / 'query.json')],
            'oracle CLI arguments differ from the fixed tenant and shared snapshot')
    for command in (build, search):
        require(type(command['exit_code']) is int and command['exit_code'] == 0 and command['status'] == 'PASS'
                and not oracle_stream(command['stderr']), 'oracle CLI command did not pass with empty stderr')
    construction, actual = (json.loads(oracle_stream(command['stdout']), object_pairs_hook=unique_object)
                            for command in (build, search))
    generation = construction['generation']
    require(re.fullmatch('[0-9a-f]{64}', generation)
            and all(type(construction[key]) is int and construction[key] == value for key, value in {
                'schema_version': 1, 'dimension': corpus['dimension'], 'records': 2 * count, 'tenants': 2,
                'seed': corpus['seed']}.items()) and actual['generation'] == case['generation'] == generation
            and canonical(actual) == canonical(case['actual']), 'oracle CLI stdout or snapshot generation differs')
    hits = actual['hits']
    require(type(actual['schema_version']) is int and actual['schema_version'] == 1
            and actual['status'] == 'complete' and actual['exact'] is True
            and actual['plan'] == 'exact' and isinstance(hits, list) and len(hits) == len(expected)
            and all(got['id'] == want['id'] and type(got['distance']) in (float, int)
                    and math.isclose(got['distance'], want['distance'], rel_tol=1e-12, abs_tol=1e-9)
                    for got, want in zip(hits, expected, strict=True)), 'raw oracle comparison failed')


def oracle_cases(body, checkout, *, require_input_witness=True):
    require(0 < len(body) <= oracle.MAX_COMPARISON_BYTES, 'raw oracle bytes outside admission')
    with io.BytesIO(body) as stream:
        for seed in range(1000):
            row = stream.readline(oracle.MAX_CASE_BYTES + 1)
            require(0 < len(row) <= oracle.MAX_CASE_BYTES and row.endswith(b'\n'),
                    'raw oracle record missing or outside admission')
            oracle_case(json.loads(row, object_pairs_hook=unique_object), seed, checkout,
                        require_input_witness=require_input_witness)
        require(not stream.read(1), 'raw oracle denominator differs')


def oracle_observation(record, identity, root):
    require(isinstance(record.get('receipt'), dict), 'source-bound oracle command evidence missing')
    cmd, stdout, stderr = recorded_command(record, root, identity)
    tool, *args = cmd['command']
    suite = ['scripts/oracle.py', '--seeds', '1000']
    checkout = PurePosixPath(cmd['cwd'])
    require(tool in ('python', 'python3') and args in (suite, ['-B', *suite]) and not stderr
            and checkout.is_absolute() and checkout.anchor == '/' and checkout.name
            and '..' not in checkout.parts and str(checkout) == cmd['cwd'], 'recorded exact oracle invocation differs')
    require(cmd['commit_before'] == cmd['commit'] and cmd['git_status_before'] == ''
            and cmd['environment']['system'] == 'Linux' and cmd['environment']['versions']['go'] == REFERENCE_DRIVER,
            'oracle command checkout or runtime differs')
    binary = str(checkout / 'bin/facetquarry')
    summary = json.loads(stdout, object_pairs_hook=unique_object)
    package = summary['package']
    version, = package['commands']
    require(package['sha256_before'] == package['sha256_after']
            and re.fullmatch('[0-9a-f]{64}', package['sha256_before'])
            and version['command'] == [binary, 'version'] and version['status'] == 'PASS'
            and type(version['exit_code']) is int and version['exit_code'] == 0
            and not oracle_stream(version['stderr']), 'oracle binary witness or version command differs')
    declared = json.loads(oracle_stream(version['stdout']), object_pairs_hook=unique_object)
    require(type(declared['schema_version']) is int and declared['schema_version'] == 1
            and declared['source'] == identity and declared['go'] == 'go1.27.3',
            'oracle binary source or pinned toolchain differs')
    body = artifact(record['raw_comparisons'], root)
    require(not validate_record(summary, 'oracle_summary', identity) and summary['failure'] is None
            and summary['seed_count'] == record['seed_count'] == 1000
            and summary['raw_comparisons'] == 'cases.jsonl'
            and summary['raw_comparison_bytes'] == len(body)
            and summary['raw_comparisons_sha256'] == hashlib.sha256(body).hexdigest(),
            'oracle summary differs from its evidenced raw comparisons')
    oracle_cases(body, checkout)


def review_git(root, *args):
    result = subprocess.run(['git', '--no-replace-objects', *args], cwd=root, capture_output=True, timeout=15)
    require(result.returncode == 0 and len(result.stdout) <= 4 * 1024 * 1024,
            'review Git evidence unavailable or outside admission')
    return result.stdout


def review_session(session, phase, identity, root, model):
    cmd, stdout, _ = recorded_command(session, root, identity)
    argv = ['codex', '-a', 'never', 'exec', '--ignore-user-config', '--ephemeral', '--sandbox', 'read-only',
            '--disable', 'shell_tool', '--disable', 'multi_agent', '--model', model, '--json', '-']
    require(cmd['command'] == argv and cmd['commit_before'] == cmd['commit'] and cmd['git_status_before'] == ''
            and 'AC-021' in cmd['requirements'], 'qualifying independent read-only command differs')
    prompt = artifact(session['stdin'], root)
    require(0 < len(prompt) <= 4 * 1024 * 1024 and cmd['retained_stdin'] == {
        'sha256': hashlib.sha256(prompt).hexdigest(), 'bytes': len(prompt)}, 'review input differs from captured stdin')
    request = json.loads(prompt, object_pairs_hook=unique_object)
    require(request['phase'] == phase and request['source'] == identity and request['commit'] == cmd['commit']
            and request['scope'] == sorted(REVIEW_SCOPE), 'review input source, phase or coverage differs')
    events = [json.loads(line, object_pairs_hook=unique_object) for line in stdout.splitlines() if line.strip()]
    kinds = [event['type'] for event in events]
    require(kinds == ['thread.started', 'turn.started', 'item.completed', 'turn.completed']
            and events[2]['item']['type'] == 'agent_message' and nonempty(events[0]['thread_id']),
            'review capture lacks one complete independent response')
    response = json.loads(events[2]['item']['text'], object_pairs_hook=unique_object)
    require(response['phase'] == phase and response['commit'] == cmd['commit'] and response['source'] == identity
            and response['scope'] == sorted(REVIEW_SCOPE) and response['excluded'] == []
            and isinstance(response['limitations'], list) and all(nonempty(item) for item in response['limitations']),
            'review response source, coverage or limitations missing')
    start, end = (reference_qualification.timestamp(cmd[key]) for key in ('started_at', 'ended_at'))
    require(start < end, 'review session timestamps are inconsistent')
    return cmd, request, response, events[0]['thread_id'], start, end


def review_materials(request, cmd, identity, root):
    materials = request['materials']
    require(set(materials) == REVIEW_SCOPE and all(isinstance(rows, list) and 0 < len(rows) <= 64
            for rows in materials.values()), 'review input material groups missing')
    for kind in ('claims', 'source', 'tests'):
        names = set()
        for row in materials[kind]:
            name = row['path']
            require(public_audit.path_name(name) and not public_audit.private_path(name) and name not in names,
                    'review file path invalid or reused')
            names.add(name)
            require(review_git(root, 'show', cmd['commit'] + ':' + name) == row['text'].encode('utf-8'),
                    'review input material differs from its reviewed commit')
        require((kind == 'claims' and 'ACCEPTANCE_SPEC.md' in names)
                or (kind == 'source' and any(name.endswith(('.go', '.py')) and not name.endswith('_test.go')
                                             and not name.startswith('tests/') for name in names))
                or (kind == 'tests' and any(name.startswith('tests/') or name.endswith('_test.go') for name in names)),
                'review material does not cover the declared group')
    for item in materials['machine_receipts']:
        observed, out, err = recorded_command(item['record'], root, identity)
        require(observed == item['receipt'] and observed['commit'] == cmd['commit']
                and out == item['stdout'].encode('utf-8') and err == item['stderr'].encode('utf-8')
                and reference_qualification.timestamp(observed['ended_at']) <= reference_qualification.timestamp(cmd['started_at']),
                'review machine material differs from its recorded command or chronology')


def review_observation(record, identity, root):
    require(isinstance(record.get('initial'), dict) and isinstance(record.get('closure'), dict),
            'digest-bound review session evidence missing')
    reviewer = record['reviewer']
    require(reviewer in REVIEW_MODELS, 'independent reviewer model is outside the authorized scope')
    baseline = record['baseline_source']
    require(re.fullmatch('[0-9a-f]{64}', baseline), 'invalid initial review source')
    first, request, found, first_session, _, first_end = review_session(record['initial'], 'initial', baseline, root, reviewer)
    final, followup, closed, final_session, final_start, _ = review_session(record['closure'], 'closure', identity, root, reviewer)
    require(first_session != final_session and first_end < final_start and final['commit'] == record['commit'],
            'review sessions must be separate and ordered at the release candidate')
    review_git(root, 'merge-base', '--is-ancestor', first['commit'], final['commit'])
    review_git(root, 'merge-base', '--is-ancestor', final['commit'], 'HEAD')
    for material, command, source in ((request, first, baseline), (followup, final, identity)):
        review_materials(material, command, source, root)
    require(followup['initial_stdout_sha256'] == first['stdout_sha256'] and followup['initial_response'] == found,
            'closure used different initial findings')
    diff = review_git(root, 'diff', '--binary', '--no-ext-diff', '--no-textconv', '--no-renames', first['commit'], final['commit'], '--')
    require(followup['repair_patch'].encode('utf-8') == diff, 'reviewed repair patch differs from the committed repair')
    findings = found['findings']
    require(isinstance(findings, list) and len(findings) <= 100 and all(
        re.fullmatch(r'F-[0-9]{3}', row['id']) and row['severity'] in REVIEW_SEVERITIES and nonempty(row['detail'])
        and type(row['material']) is bool and (row['material'] or row['severity'] not in ('critical', 'high'))
        and isinstance(row['reruns'], list) and len(row['reruns']) <= 16 and all(
            isinstance(argv, list) and argv and all(nonempty(arg) for arg in argv) for argv in row['reruns'])
        for row in findings), 'review findings missing severity, disposition scope or affected commands')
    ids = {row['id'] for row in findings}
    disposition = closed['dispositions']
    require(len(ids) == len(findings) and isinstance(disposition, dict) and disposition.keys() == ids
            and isinstance(record['reruns'], dict) and record['reruns'].keys() == {f['id'] for f in findings if f['material']},
            'review findings, dispositions or required rerun coverage differ')
    closure_inputs = [item['record'] for item in followup['materials']['machine_receipts']]
    if record['reruns']:
        committed = reference_qualification.timestamp(review_git(root, 'show', '-s', '--format=%cI', final['commit']).decode().strip())
        require(first_end <= committed <= final_start, 'repair commit chronology differs')
    for finding in findings:
        fid = finding['id']
        end = disposition[fid]
        require(nonempty(end['detail']), 'review disposition rationale missing')
        if finding['material']:
            refs = record['reruns'][fid]
            require(diff and end['status'] == 'verified_fixed' and isinstance(refs, list)
                    and 0 < len(refs) == len(finding['reruns']), 'material repair or affected rerun missing')
            observed = []
            for ref, argv in zip(refs, finding['reruns'], strict=True):
                require(ref in closure_inputs, 'affected rerun streams were missing from the closure input')
                rerun, _, _ = recorded_command(ref, root, identity)
                start, finish = (reference_qualification.timestamp(rerun[key]) for key in ('started_at', 'ended_at'))
                require(rerun['command'] == argv and rerun['commit_before'] == rerun['commit'] == final['commit']
                        and rerun['git_status_before'] == '' and committed <= start < finish <= final_start,
                        'affected test rerun differs from the repaired commit or chronology')
                observed.append(rerun['stdout_sha256'])
            require(end['rerun_stdout_sha256'] == observed, 'closure did not bind the observed test reruns')
        else:
            require(end['status'] == 'documented' and end['rerun_stdout_sha256'] == [], 'nonmaterial disposition differs')


def validate_record(record: dict, kind: str, identity: str) -> list[str]:
    errors = []
    if not isinstance(record, dict):
        return ['evidence must be a JSON object']
    if record.get('status') != 'PASS':
        errors.append('evidence status is not PASS')
    if kind == 'command':
        if record.get('source_before') != identity or record.get('source_after') != identity:
            errors.append('command used different source')
        if type(record.get('exit_code')) is not int or record['exit_code'] != 0 or record.get('termination_reason') is not None:
            errors.append('command did not complete successfully')
        if not isinstance(record.get('command'), list) or not record['command'] or not all(nonempty(x) for x in record['command']):
            errors.append('command invocation missing')
        for key in ('stdout_sha256', 'stderr_sha256'):
            value = record.get(key)
            if not isinstance(value, str) or len(value) != 64 or any(c not in '0123456789abcdef' for c in value):
                errors.append('command output digest missing: ' + key)
        return errors
    if kind not in SUMMARY_KINDS:
        return ['unknown evidence kind']
    if record.get('schema_version') != 1 or record.get('evidence_type') != kind:
        errors.append('unsupported evidence schema/type')
    if record.get('source') != identity:
        errors.append('evidence belongs to a different technical source')
    if kind == 'oracle_summary' and (type(record.get('seed_count')) is not int or record['seed_count'] < 1000):
        errors.append('oracle seed coverage incomplete')
    if kind == 'mutation_summary':
        controls = record.get('controls', [])
        if not isinstance(controls, list) or len(controls) != 4 or any(not isinstance(x, dict) for x in controls) or {x.get('mutation') for x in controls} != {'tenant', 'filter', 'exact-label', 'budget'}:
            errors.append('mutation controls incomplete')
        elif any(x.get('status') != 'PASS' or x.get('before_exit') != 0 or x.get('restored_exit') != 0 or not x.get('defect_exit') or x.get('expected_assertion_failed') is not True
                 or any(re.fullmatch('[0-9a-f]{64}', x.get(key, '')) is None for key in ('original_sha256', 'mutated_sha256'))
                 or x['original_sha256'] == x['mutated_sha256'] for x in controls):
            errors.append('mutation control failed')
    if kind == 'benchmark_coverage':
        if (record.get('profile') != 'full' or record.get('grid_complete') is not True
                or record.get('missing_cells') != [] or record.get('unexpected_cells') != []
                or record.get('failed_cells') != [] or record.get('limited') is not False
                or type(record.get('expected_cells')) is not int or record['expected_cells'] <= 0
                or record.get('completed_cells') != record['expected_cells']):
            errors.append('full benchmark grid incomplete or failed')
        if record.get('reference_host_verified') is not True or record.get('reference_recall_target') != 'PASS':
            errors.append('reference benchmark qualification missing')
        provenance = record.get('provenance', {})
        if provenance.get('source') != identity or set(provenance.get('binaries', {})) != {'facetquarry', 'fqbench'}:
            errors.append('benchmark executable provenance missing')
        elif any(v.get('source') != identity or not nonempty(v.get('sha256')) for v in provenance['binaries'].values()):
            errors.append('benchmark executable provenance stale')
    if kind == 'fresh_checkout':
        if record.get('exit_code') != 0 or record.get('clean_checkout') is not True or record.get('supported_toolchain') is not True or not nonempty(record.get('commit')):
            errors.append('fresh supported checkout qualification incomplete')
    if kind == 'review':
        if (record.get('initially_read_only') is not True or record.get('independent') is not True
                or not nonempty(record.get('reviewer'))
                or record.get('unresolved_critical_high') != [] or record.get('fixes_verified') is not True):
            errors.append('independent review schema or disposition incomplete')
    if kind == 'resource':
        total = record.get('total_attributable_bytes')
        inventory = record.get('inventory')
        if (type(total) is not int or not 0 <= total < 15_000_000_000
                or not isinstance(inventory, list) or not inventory
                or record.get('external_allocations_complete') is not True
                or record.get('admission') != 'ALLOW'):
            errors.append('complete resource inventory missing')
        if record.get('hard_quota_enforced') is not True and record.get('approved_remote_runner') is not True:
            errors.append('hard quota or approved remote runner evidence missing')
        if not isinstance(record.get('enforcement_record'), dict):
            errors.append('digest-bound resource enforcement record missing')
        if not isinstance(inventory, list) or any(not isinstance(x, dict) or not nonempty(x.get('scope'))
                or x.get('symlinks_not_followed') != [] or type(x.get('accounted_bytes')) is not int or x['accounted_bytes'] < 0 for x in inventory):
            errors.append('resource inventory unresolved')
        elif len({row['scope'] for row in inventory}) != len(inventory) or sum(row['accounted_bytes'] for row in inventory) != total:
            errors.append('resource inventory scopes or sum differ')
        reserve, peak = record.get('reserve_bytes'), record.get('admitted_peak_bytes')
        if type(reserve) is not int or reserve != 2_000_000_000 or type(total) is not int or type(peak) is not int or not total + reserve <= peak < 12_000_000_000:
            errors.append('resource admission peak or fixed reserve differs')
    if kind == 'manual':
        if not nonempty(record.get('reviewer')) or not nonempty(record.get('notes')) or record.get('owner_walkthrough') != 'PASS' or record.get('keyboard_usability') != 'PASS':
            errors.append('manual walkthrough or usability evidence incomplete')
    if kind == 'toolchain':
        if record.get('go') != 'go1.27.3' or record.get('platform') != 'linux/amd64' or record.get('runtime_verified') is not True:
            errors.append('supported reference runtime not verified')
    if kind == 'export_audit':
        if record.get('findings') != [] or record.get('history_audited') is not True or record.get('allowlist_audited') is not True:
            errors.append('public export/history audit incomplete')
    return errors


def validate_reference(ref: dict, identity: str, root: Path, expected_kind: str | None = None,
                       bundle_cache: dict | None = None, benchmark_proofs: list | None = None,
                       observations: dict | None = None) -> list[str]:
    try:
        if not isinstance(ref, dict) or not nonempty(ref.get('path')):
            return ['invalid evidence reference']
        raw = reference_qualification.read_metadata(reference_qualification.safe_file(root, ref['path']))
        if hashlib.sha256(raw).hexdigest() != ref.get('sha256'):
            return ['evidence digest mismatch']
        record = json.loads(raw)
        # Renaming receipt.json cannot turn a failing command into a summary.
        command_record = isinstance(record, dict) and any(k in record for k in ('source_before', 'source_after', 'termination_reason'))
        kind = 'command' if command_record else ref.get('kind')
        if command_record and ref.get('kind', 'command') != 'command':
            return ['command evidence mislabeled']
        if expected_kind and kind != expected_kind:
            return ['required gate needs ' + expected_kind + ' evidence']
        errors = validate_record(record, kind, identity)
        if errors:
            return errors
        observed = set()
        if kind == 'benchmark_coverage':
            proof = reference_qualification.validate_envelope(record, root, identity, bundle_cache)
            if benchmark_proofs is not None:
                benchmark_proofs.append(proof)
        elif kind in ('go_tests', 'race_tests', 'cli_tests', 'offline_demo', 'fuzz_campaign', 'integrity_controls'):
            observed = test_observations(record, kind, identity, root)
        elif kind == 'browser_review':
            browser_observation(record, identity, root)
        elif kind == 'export_audit':
            export_audit_observation(record, identity, root)
        elif kind == 'toolchain':
            toolchain_observation(record, identity, root)
        elif kind == 'oracle_summary':
            oracle_observation(record, identity, root)
        elif kind == 'review':
            review_observation(record, identity, root)
        elif kind == 'resource':
            resource_observation(record, identity, root, bundle_cache)
        elif kind == 'fresh_checkout':
            fresh_checkout_observation(record, identity, root)
        elif kind == 'mutation_summary':
            mutation_observation(record, identity, root)
        if observations is not None:
            observations.setdefault(kind, set()).update(observed)
        return []
    except (OSError, ValueError, TypeError, KeyError, IndexError, AttributeError, OverflowError, tarfile.TarError,
            subprocess.SubprocessError) as error:
        return ['unreadable or invalid evidence: ' + str(error)]


def assess(data: dict, identity: str, root: Path = ROOT) -> list[str]:
    failures = []
    bundle_cache = {}
    if not isinstance(data, dict):
        return ['criterion assessment must be an object']
    if data.get('source') != identity:
        failures.append('criterion assessment belongs to a different technical source')
    criteria = data.get('criteria', [])
    if not isinstance(criteria, list):
        return failures + ['criterion set must be a list']
    expected = {f'AC-{i:03d}' for i in range(1,25)}
    if {c.get('id') for c in criteria if isinstance(c, dict)} != expected or len(criteria) != 24:
        failures.append('criterion set incomplete or duplicated')
    for criterion in criteria:
        if not isinstance(criterion, dict):
            failures.append('invalid criterion');continue
        label = str(criterion.get('id', 'unknown'))
        if criterion.get('status') != 'PASS':
            failures.append(label + ': ' + str(criterion.get('status', 'NOT RUN')))
        refs = criterion.get('receipts', [])
        if not isinstance(refs, list) or not refs:
            failures.append(label + ': no typed evidence');continue
        observed = {}
        for ref in refs:
            failures.extend(label + ': ' + problem for problem in validate_reference(ref, identity, root, bundle_cache=bundle_cache, observations=observed))
        if criterion.get('status') == 'PASS':
            for kind in sorted(OBLIGATIONS.get(label, set()) - observed.keys()):
                failures.append(label + ': qualifying ' + kind + ' evidence missing')
            if label in GO_CASES:
                kind = 'race_tests' if label in ('AC-005', 'AC-008') else 'go_tests'
                if kind in observed and not GO_CASES[label] <= observed[kind]:
                    failures.append(label + ': required Go test cases missing')
            if label == 'AC-015' and 'fuzz_campaign' in observed and observed['fuzz_campaign'] != {'FuzzQuery', 'FuzzSnapshot'}:
                failures.append(label + ': both recorded fuzz targets are required')
    gates = data.get('gate_evidence', {})
    if not isinstance(gates, dict):
        gates = {}
    for key, kind in GATE_KINDS.items():
        if data.get(key) is not True:
            failures.append('required gate: ' + key)
        refs = gates.get(key, [])
        if not isinstance(refs, list) or not refs:
            failures.append(key + ': typed gate evidence missing');continue
        proofs = []
        for ref in refs:
            failures.extend(key + ': ' + problem for problem in validate_reference(ref, identity, root, kind,
                             bundle_cache=bundle_cache, benchmark_proofs=proofs))
        if key == 'full_benchmark_complete':
            try:
                reference_qualification.validate_profiles(proofs)
            except (ValueError, TypeError, KeyError) as error:
                failures.append(key + ': ' + str(error))
    return failures


def main():
    path = ROOT/'verification/criterion_status.json'
    if not path.exists():
        print('NOT RUN: criterion evidence not yet assembled');return 2
    try:
        failures = assess(json.loads(path.read_text()), source_hash())
    except (OSError, ValueError, TypeError) as error:
        failures = ['invalid assessment: ' + str(error)]
    print(json.dumps({'status': 'FAIL' if failures else 'PASS', 'failures': failures,
                      'note': 'Repository-local assessment is not third-party attestation; independently inspect linked evidence.'}, indent=2))
    return 1 if failures else 0
if __name__ == '__main__':raise SystemExit(main())
