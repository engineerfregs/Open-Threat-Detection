import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from detection_evidence.__main__ import main, analyse
from detection_evidence.reporting import write_reports

ROOT = Path(__file__).resolve().parents[1]

class CliTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
    def call(self, args):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return main(args)
    def test_demo_end_to_end(self):
        out=self.root/'demo'
        self.assertEqual(self.call(['demo','--out',str(out)]),0)
        r=json.loads((out/'report.json').read_text())
        self.assertTrue(r['synthetic'])
        self.assertEqual(r['summary']['tests'],10)
        self.assertEqual(r['summary']['reviewer_supported_adversary_tests'],1)
        self.assertEqual(r['summary']['eligible_adversary_tests'],6)
        self.assertEqual(r['summary']['shared_alerts'],1)
        self.assertEqual(r['summary']['reviewed_benign_alert_tests'],1)
        self.assertEqual(r['summary']['outcomes'], {'inconclusive':2,'needs_review':3,'no_expected_alert':1,'no_supporting_alert':2,'reviewed_benign_alert':1,'supported_detection':1})
        for file in ['report.html','report.md','report.json','results.csv','review_queue.csv']:
            self.assertTrue((out/file).exists())
    def test_refuse_report_overwrite(self):
        out=self.root/'demo'
        self.assertEqual(self.call(['demo','--out',str(out)]),0)
        old=(out/'report.json').read_bytes()
        self.assertEqual(self.call(['demo','--out',str(out)]),2)
        self.assertEqual((out/'report.json').read_bytes(),old)
    def test_missing_file_clean_error(self):
        self.assertEqual(self.call(['analyse','--tests',str(self.root/'missing'),'--alerts',str(self.root/'missing'),'--out',str(self.root/'out')]),2)
        self.assertFalse((self.root/'out').exists())
    def test_no_reviews_no_supported_cases(self):
        out=self.root/'no-review'
        self.assertEqual(self.call(['analyse','--tests',str(ROOT/'examples/tests.csv'),'--alerts',str(ROOT/'examples/alerts.jsonl'),'--out',str(out),'--synthetic']),0)
        r=json.loads((out/'report.json').read_text())
        self.assertEqual(r['summary']['reviewer_supported_adversary_tests'],0)
    def test_html_input_escaped(self):
        out=self.root/'xss'
        report=analyse(ROOT/'examples/tests.csv',ROOT/'examples/alerts.jsonl',None,out,grace=0,label='<script>alert(1)</script>',synthetic=True)
        self.assertNotIn('<script>',(out/'report.html').read_text())
        self.assertIn('&lt;script&gt;', (out/'report.html').read_text())
    def test_json_manifest_has_hashes(self):
        out=self.root/'hashes'
        report=analyse(ROOT/'examples/tests.csv',ROOT/'examples/alerts.jsonl',None,out,grace=0,label='fixture',synthetic=True)
        self.assertEqual(len(report['inputs']['tests']['sha256']),64)
        self.assertNotIn(str(ROOT),json.dumps(report['inputs']))
    def test_snort_import_command(self):
        out=self.root/'alerts.jsonl'
        self.assertEqual(self.call(['import-snort','--input',str(ROOT/'examples/snort_alerts.jsonl'),'--output',str(out),'--asset-field','src_addr']),0)
        self.assertEqual(len(out.read_text().splitlines()),6)
    def test_installed_fixture_parity(self):
        for name in ['tests.csv','alerts.jsonl','reviews.csv']:
            self.assertEqual((ROOT/'examples'/name).read_bytes(),(ROOT/'detection_evidence/data'/name).read_bytes())

if __name__=='__main__': unittest.main()
