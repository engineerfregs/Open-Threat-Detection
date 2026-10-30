from __future__ import annotations
import csv
import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from datetime import timedelta
from detection_evidence.core import (Alert, InputError, Review, TestCase, asset_id, correlate,
    iso, load_alerts, load_reviews, load_tests as load_test_cases, read_csv, read_jsonl, timestamp)
from detection_evidence.reporting import csv_safe
from detection_evidence.snort import normalise_snort, save_jsonl

T0 = timestamp('2026-10-01T10:00:00Z', 'test')

def case(tid='T-1', **changes):
    value = TestCase(tid, 'Synthetic scenario', '192.0.2.10', 'adversary', 'succeeded', 'verified', T0, T0 + timedelta(seconds=30), ('1:100:1',))
    return replace(value, **changes)

def alert(aid='A-1', **changes):
    return replace(Alert(aid, T0 + timedelta(seconds=10), '192.0.2.10', '1:100:1', 'fixture'), **changes)

def review(tid='T-1', aid='A-1', decision='confirm'):
    return Review(tid, aid, decision, 'Test fixture reviewer', 'Synthetic rationale')

class CorrelationTests(unittest.TestCase):
    def outcome(self, test, events, reviews=(), grace=0):
        return correlate([test], events, list(reviews), grace)['results'][0]['outcome']
    def test_candidate_not_automatic_support(self):
        self.assertEqual(self.outcome(case(), [alert()]), 'needs_review')
    def test_confirmed_exclusive_support(self):
        self.assertEqual(self.outcome(case(), [alert()], [review()]), 'supported_detection')
    def test_rejected_candidate(self):
        self.assertEqual(self.outcome(case(), [alert()], [review(decision='reject')]), 'no_supporting_alert')
    def test_uncertain_review(self):
        self.assertEqual(self.outcome(case(), [alert()], [review(decision='uncertain')]), 'needs_review')
    def test_wrong_asset(self):
        self.assertEqual(self.outcome(case(), [alert(asset_id='192.0.2.20')]), 'no_supporting_alert')
    def test_wrong_rule_revision(self):
        self.assertEqual(self.outcome(case(), [alert(rule_id='1:100:2')]), 'no_supporting_alert')
    def test_before_window(self):
        self.assertEqual(self.outcome(case(), [alert(timestamp=T0-timedelta(microseconds=1))]), 'no_supporting_alert')
    def test_after_window(self):
        self.assertEqual(self.outcome(case(), [alert(timestamp=T0+timedelta(seconds=31))]), 'no_supporting_alert')
    def test_inclusive_start(self):
        self.assertEqual(self.outcome(case(), [alert(timestamp=T0)]), 'needs_review')
    def test_inclusive_end(self):
        self.assertEqual(self.outcome(case(), [alert(timestamp=T0+timedelta(seconds=30))]), 'needs_review')
    def test_end_grace(self):
        self.assertEqual(self.outcome(case(), [alert(timestamp=T0+timedelta(seconds=31))], grace=1), 'needs_review')
    def test_invalid_grace(self):
        for g in [-1, float('nan'), float('inf'), 3601]:
            with self.subTest(g=g), self.assertRaises(InputError):
                correlate([case()], [], [], g)
    def test_failed_execution_not_missed_detection(self):
        self.assertEqual(self.outcome(case(execution_status='failed'), []), 'inconclusive')
    def test_skipped_execution(self):
        self.assertEqual(self.outcome(case(execution_status='skipped'), [alert()], [review()]), 'inconclusive')
    def test_missing_telemetry(self):
        self.assertEqual(self.outcome(case(telemetry_status='missing'), [alert()], [review()]), 'inconclusive')
    def test_unknown_telemetry(self):
        self.assertEqual(self.outcome(case(telemetry_status='unknown'), []), 'inconclusive')
    def test_benign_reviewed_alert(self):
        self.assertEqual(self.outcome(case(kind='benign'), [alert()], [review()]), 'reviewed_benign_alert')
    def test_benign_no_expected_alert(self):
        self.assertEqual(self.outcome(case(kind='benign'), []), 'no_expected_alert')
    def test_shared_alert_not_double_counted(self):
        report = correlate([case(), case('T-2')], [alert()], [review(), review('T-2')])
        self.assertEqual(report['summary']['shared_alerts'], 1)
        self.assertEqual(report['summary']['reviewer_supported_adversary_tests'], 0)
        self.assertTrue(all(r['outcome'] == 'needs_review' for r in report['results']))
    def test_unmatched_alert_not_false_positive(self):
        report = correlate([case()], [alert(asset_id='unrelated')], [])
        self.assertEqual(report['unmatched_alert_ids'], ['A-1'])
        self.assertNotIn('false_positive_rate', report['summary'])
    def test_non_candidate_review_rejected(self):
        with self.assertRaises(InputError):
            correlate([case()], [alert()], [review(aid='not-present')])
    def test_duplicate_review_rejected(self):
        with self.assertRaises(InputError):
            correlate([case()], [alert()], [review(), review()])
    def test_zero_denominator_is_null(self):
        r = correlate([case(execution_status='failed')], [], [])
        self.assertIsNone(r['summary']['reviewer_supported_fraction'])
    def test_any_expected_rule_is_alternative(self):
        self.assertEqual(self.outcome(case(expected_rule_ids=('1:999:1','1:100:1')), [alert()], [review()]), 'supported_detection')
    def test_failed_and_unknown_not_in_denominator(self):
        r = correlate([case(), case('T-2', execution_status='failed'), case('T-3',telemetry_status='unknown'), case('T-4',kind='benign')], [], [])
        self.assertEqual(r['summary']['eligible_adversary_tests'], 1)
    def test_timezone_equivalence(self):
        self.assertEqual(timestamp('2026-10-01T11:00:00+01:00','test'), T0)
    def test_no_naive_timestamps(self):
        for s in ['2026-10-01T10:00:00','10/01-10:00:00.000000','2026-02-30T10:00:00Z']:
            with self.subTest(s=s), self.assertRaises(InputError): timestamp(s,'test')
    def test_ipv6_canonicalisation(self):
        self.assertEqual(asset_id('2001:db8:0:0::1','test'), '2001:db8::1')
    def test_named_asset_case_preserved(self):
        self.assertEqual(asset_id('Lab-Host-A','test'), 'Lab-Host-A')
    def test_csv_formula_neutralised(self):
        for s in ['=HYPERLINK("x")','+cmd','-cmd','@SUM(1)','  =1+1','\tformula']:
            self.assertTrue(csv_safe(s).startswith("'"))
    def test_sort_order_independent(self):
        a,b=alert(),alert('A-2',timestamp=T0+timedelta(seconds=5))
        self.assertEqual(correlate([case()],[a,b],[]),correlate([case()],[b,a],[]))

class FileTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
    def file(self, content, name='input.jsonl'):
        path = self.root/name
        path.write_text(content,encoding='utf-8')
        return path
    def test_nan_json_rejected(self):
        with self.assertRaises(InputError): read_jsonl(self.file('{"a": NaN}\n'))
    def test_duplicate_json_key_rejected(self):
        with self.assertRaises(InputError): read_jsonl(self.file('{"a":1,"a":2}\n'))
    def test_non_object_json_rejected(self):
        with self.assertRaises(InputError): read_jsonl(self.file('[]\n'))
    def test_empty_alert_file_allowed(self):
        self.assertEqual(load_alerts(self.file('')),[])
    def test_missing_alert_fields_rejected(self):
        with self.assertRaises(InputError): load_alerts(self.file('{}\n'))
    def test_duplicate_alert_id_rejected(self):
        a=json.dumps({'alert_id':'A-1','timestamp':iso(T0),'asset_id':'192.0.2.10','rule_id':'1:100:1'})+'\n'
        with self.assertRaises(InputError): load_alerts(self.file(a+a))
    def test_duplicate_csv_header_rejected(self):
        with self.assertRaises(InputError): read_csv(self.file('a,a\n1,2\n','input.csv'),{'a'})
    def test_extra_csv_cell_rejected(self):
        with self.assertRaises(InputError): read_csv(self.file('a\n1,2\n','input.csv'),{'a'})
    def test_missing_csv_cell_rejected(self):
        with self.assertRaises(InputError): read_csv(self.file('a,b\n1\n','input.csv'),{'a','b'})
    def test_review_requires_rationale(self):
        with self.assertRaises(InputError): load_reviews(self.file('test_id,alert_id,decision,reviewer,rationale\nT-1,A-1,confirm,Person,\n','r.csv'))
    def test_review_rejects_unknown_decision(self):
        with self.assertRaises(InputError): load_reviews(self.file('test_id,alert_id,decision,reviewer,rationale\nT-1,A-1,approve,Person,Rationale\n','r.csv'))
    def test_fixture_tests_load(self):
        path=Path(__file__).resolve().parents[1]/'examples/tests.csv'
        self.assertEqual(len(load_test_cases(path)),10)
    def test_unknown_execution_status_rejected(self):
        source=(Path(__file__).resolve().parents[1]/'examples/tests.csv').read_text()
        with self.assertRaises(InputError): load_test_cases(self.file(source.replace('succeeded','success'),'tests.csv'))
    def test_reversed_window_rejected(self):
        source=(Path(__file__).resolve().parents[1]/'examples/tests.csv').read_text()
        with self.assertRaises(InputError): load_test_cases(self.file(source.replace('10:00:30Z','09:00:30Z'),'tests.csv'))
    def test_missing_rule_mapping_rejected(self):
        source=(Path(__file__).resolve().parents[1]/'examples/tests.csv').read_text()
        with self.assertRaises(InputError): load_test_cases(self.file(source.replace('1:9000001:1,',','),'tests.csv'))
    def test_snort_import(self):
        row={'seconds':T0.timestamp(),'src_addr':'192.0.2.10','dst_addr':'192.0.2.20','rule':'1:100:1','msg':'fixture'}
        out=normalise_snort(self.file(json.dumps(row)), 'src_addr')
        self.assertEqual(out[0]['timestamp'],iso(T0))
        self.assertEqual(out[0]['asset_id'],'192.0.2.10')
        self.assertEqual(out[0]['rule_id'],'1:100:1')
    def test_snort_asset_direction_explicit(self):
        row={'seconds':T0.timestamp(),'src_addr':'192.0.2.10','dst_addr':'192.0.2.20','rule':'1:100:1'}
        out=normalise_snort(self.file(json.dumps(row)), 'dst_addr')
        self.assertEqual(out[0]['asset_id'],'192.0.2.20')
    def test_snort_will_not_guess_year(self):
        row={'timestamp':'10/01-10:00:00.000000','src_addr':'192.0.2.10','rule':'1:100:1'}
        with self.assertRaises(InputError): normalise_snort(self.file(json.dumps(row)),'src_addr')
    def test_snort_rejects_boolean_epoch(self):
        row={'seconds':True,'src_addr':'192.0.2.10','rule':'1:100:1'}
        with self.assertRaises(InputError): normalise_snort(self.file(json.dumps(row)),'src_addr')
    def test_snort_rejects_missing_revision(self):
        row={'seconds':T0.timestamp(),'src_addr':'192.0.2.10','rule':'1:100'}
        with self.assertRaises(InputError): normalise_snort(self.file(json.dumps(row)),'src_addr')
    def test_snort_invalid_ip(self):
        row={'seconds':T0.timestamp(),'src_addr':'not-an-ip','rule':'1:100:1'}
        with self.assertRaises(InputError): normalise_snort(self.file(json.dumps(row)),'src_addr')
    def test_snort_rejects_non_string_ip_addresses(self):
        # ipaddress accepts integers and booleans as addresses. Log fields must
        # be explicit text so malformed evidence cannot become a valid host.
        for field in ['src_addr', 'dst_addr']:
            for value in [True, False, 123, 1.5, None, [], {}]:
                with self.subTest(field=field, value=value):
                    row={'seconds':T0.timestamp(),field:value,'rule':'1:100:1'}
                    with self.assertRaises(InputError):
                        normalise_snort(self.file(json.dumps(row)),field)
    def test_snort_rejects_rule_ids_outside_normalised_schema(self):
        row={'seconds':T0.timestamp(),'src_addr':'192.0.2.10','rule':'1:'+'9'*160+':1'}
        with self.assertRaises(InputError):
            normalise_snort(self.file(json.dumps(row)),'src_addr')
    def test_snort_import_round_trips_through_alert_loader(self):
        row={'seconds':T0.timestamp(),'src_addr':'2001:0db8::1','rule':'01:00100:01'}
        rows=normalise_snort(self.file(json.dumps(row)),'src_addr')
        output=self.root/'normalised.jsonl'
        save_jsonl(rows,output)
        events=load_alerts(output)
        self.assertEqual(events[0].asset_id,'2001:db8::1')
        self.assertEqual(events[0].rule_id,'1:100:1')
        self.assertEqual(events[0].timestamp,T0)
    def test_export_refuses_overwrite(self):
        path=self.file('do not destroy')
        with self.assertRaises(FileExistsError): save_jsonl([],path)
        self.assertEqual(path.read_text(),'do not destroy')

if __name__=='__main__': unittest.main()
