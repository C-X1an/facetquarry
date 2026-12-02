"""Real executable integration: no mocked search, storage or process calls."""
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest

ROOT=Path(__file__).resolve().parents[1]
BIN=ROOT/'bin'/('facetquarry.exe' if os.name=='nt' else 'facetquarry')
class CLI(unittest.TestCase):
    def test_lifecycle_and_host_scope(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);index=p/'index.fq'
            def run(*args):return subprocess.run([str(BIN),*map(str,args)],text=True,capture_output=True,timeout=30)
            r=run('build','--input',ROOT/'examples/corpus.json','--output',index)
            self.assertEqual(r.returncode,0,r.stderr)
            r=run('search','--index',index,'--tenant','alpha','--query',ROOT/'examples/query.json')
            self.assertEqual(r.returncode,0,r.stderr);body=json.loads(r.stdout)
            self.assertEqual(body['hits'][0]['id'],'a1');self.assertTrue(body['exact'])
            graph = p/'graph.json'
            graph.write_text(json.dumps({**json.loads((ROOT/'examples/query.json').read_text()), 'mode':'graph'}))
            r=run('search','--index',index,'--tenant','alpha','--query',graph)
            self.assertEqual(r.returncode,0,r.stderr)
            result=json.loads(r.stdout)
            self.assertEqual(result['plan'],'graph');self.assertFalse(result['exact'])
            self.assertEqual(result['hits'][0]['id'],'a1')
            query=json.loads((ROOT/'examples/query.json').read_text());query['tenant']='beta';q=p/'q.json';q.write_text(json.dumps(query))
            r=run('search','--index',index,'--tenant','alpha','--query',q)
            self.assertEqual(r.returncode,2);self.assertEqual(json.loads(r.stderr)['error']['code'],'E_INPUT');self.assertEqual(r.stdout,'')
            old=index.read_bytes();r=run('build','--input',ROOT/'examples/corpus.json','--output',index)
            self.assertNotEqual(r.returncode,0);self.assertEqual(index.read_bytes(),old)
            good=(ROOT/'examples/query.json').read_text().strip();lines=p/'queries.jsonl';lines.write_text(good+'\n'+json.dumps(query)+'\n')
            r=run('batch','--index',index,'--tenant','alpha','--queries',lines)
            self.assertEqual(r.returncode,2);responses=[json.loads(x) for x in r.stdout.splitlines()]
            self.assertTrue(responses[0]['exact']);self.assertIn('error',responses[1])

    @unittest.skipUnless(sys.platform == 'linux', 'uses Linux procfs to observe a pending stdin read')
    def test_sigterm_interrupts_blocked_stdin(self):
        with tempfile.TemporaryDirectory() as tmp:
            index = Path(tmp) / 'index.fq'
            cancelled_index = Path(tmp) / 'cancelled.fq'
            fixture = subprocess.run([BIN, 'build', '--input', ROOT / 'examples/corpus.json', '--output', index],
                                     capture_output=True, timeout=10, check=True)
            self.assertTrue(json.loads(fixture.stdout))
            commands = [
                ['build', '--input', '-', '--output', cancelled_index],
                ['search', '--index', index, '--tenant', 'alpha', '--query', '-'],
            ]
            for args in commands:
                with self.subTest(command=args[0]), subprocess.Popen(
                    [BIN, *args], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                ) as process:
                    try:
                        tasks = Path(f'/proc/{process.pid}/task')
                        deadline = time.monotonic() + 5
                        blocked = False
                        while process.poll() is None and time.monotonic() < deadline:
                            for thread in tasks.glob('*/wchan'):
                                try:
                                    blocked = thread.read_text().strip().endswith('pipe_read')
                                except (FileNotFoundError, ProcessLookupError):
                                    continue
                                if blocked:
                                    break
                            if blocked:
                                break
                            time.sleep(0.01)
                        self.assertTrue(blocked, 'CLI did not reach a pending stdin read')
                        process.send_signal(signal.SIGTERM)
                        self.assertEqual(process.wait(timeout=3), 3)
                        self.assertEqual(process.stdout.read(), b'')
                        self.assertEqual(json.load(process.stderr)['error']['code'], 'E_CANCELLED')
                    finally:
                        if process.poll() is None:
                            process.kill()
                            process.wait(timeout=3)
            self.assertFalse(cancelled_index.exists())

    def test_unknown_command_is_json_error(self):
        r=subprocess.run([str(BIN),'not-a-command'],text=True,capture_output=True,timeout=10)
        self.assertEqual(r.returncode,2);self.assertEqual(json.loads(r.stderr)['error']['code'],'E_INPUT')
if __name__=='__main__':unittest.main()
