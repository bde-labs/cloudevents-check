from __future__ import annotations

import base64
import contextlib
import io
import json
import unittest
from pathlib import Path
from cloudevents_check import check_json_text, run_cli
from cloudevents_check.cli import format_text_report


class CheckTests(unittest.TestCase):
    def event(self, **values):
        event = dict(id='x', source='https://example.com', specversion='1.0', type='com.example.x')
        event.update(values)
        return event

    def report(self, obj, mode='auto'):
        return check_json_text(json.dumps(obj), mode)

    def codes(self, obj, mode='auto'):
        return [f.code for f in self.report(obj, mode).findings]

    def cli(self, args, text=None):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = run_cli(args, text)
        return status, out.getvalue(), err.getvalue()

    def http(self, **headers):
        h = {'ce-id': 'x', 'ce-source': 'https://example.com', 'ce-type': 'com.example.x', 'ce-specversion': '1.0'}
        h.update(headers)
        return {'headers': h}

    def test_cli_missing_file_argument_exits_2(self):
        status, _, err = self.cli([])
        self.assertEqual(status, 2); self.assertTrue(err.startswith('usage error:'))

    def test_cli_invalid_mode_option_exits_2(self):
        status, _, err = self.cli(['-', '--mode', 'xml'])
        self.assertEqual(status, 2); self.assertTrue(err.startswith('usage error:'))

    def test_cli_missing_file_path_exits_2(self):
        status, _, err = self.cli(['no-such-file.json'])
        self.assertEqual(status, 2); self.assertTrue(err.startswith('input error:'))

    def test_cli_invalid_json_and_nan_constant_exit_2(self):
        for val in ('{', 'NaN', 'Infinity', '-Infinity'):
            status, _, err = self.cli(['-'], val)
            self.assertEqual(status, 2); self.assertTrue(err.startswith('json error:'))

    def test_cli_invalid_root_type_and_explicit_mode_mismatch(self):
        self.assertEqual(self.report(1).mode, 'unknown')
        for obj, mode in (([], 'event'), ({}, 'batch'), ([], 'http')):
            self.assertIn('invalid-root-type', self.codes(obj, mode))

    def test_missing_each_required_attribute(self):
        for key in ('id', 'source', 'specversion', 'type'):
            event = self.event(); del event[key]
            self.assertIn('missing-required-attr', self.codes(event))

    def test_null_empty_and_non_string_required_attributes(self):
        for key in ('id', 'source', 'specversion', 'type'):
            for val in (None, '', 123):
                code = 'invalid-specversion' if key == 'specversion' and val == '' else 'invalid-required-attr'
                self.assertIn(code, self.codes(self.event(**{key: val})))

    def test_invalid_specversion_rejected(self):
        self.assertIn('invalid-specversion', self.codes(self.event(specversion='2.0')))

    def test_source_relative_warns_and_invalid_uri_errors(self):
        self.assertIn('source-not-absolute', self.codes(self.event(source='/relative')))
        self.assertTrue(self.report(self.event(source='urn:example:x')).ok)
        for val in ('bad uri', '1bad:foo', 'http://x/%ZZ', 'http://[fe80::1%25eth0]', 'https://example.com/?q=[bad]', 'https://bad[user]@example.com/'):
            self.assertIn('invalid-source', self.codes(self.event(source=val)))

    def test_dataschema_absolute_uri_rules(self):
        self.assertTrue(self.report(self.event(dataschema='https://example.com/?q=x')).ok)
        for val in ('relative', '#fragment', '', 1):
            self.assertIn('invalid-dataschema', self.codes(self.event(dataschema=val)))

    def test_time_rfc3339_strict_validation(self):
        for val in (
            '2024-02-29T12:34:56Z',
            '2026-01-01t00:00:00+23:59',
            '2016-12-31T23:59:60Z',
            '1990-12-31T15:59:60-08:00',
            '2017-01-01T00:59:60+01:00',
            '2015-07-01T01:59:60+02:00',
        ):
            self.assertTrue(self.report(self.event(time=val)).ok, val)
        for val in (
            '2026-02-29T12:00:00Z',
            '0000-01-01T00:00:00Z',
            '2026-01-01 00:00:00Z',
            '2026-01-01T00:00:00',
            '2026-01-01T00:00:60Z',
            '2026-01-01T00:00:00+24:00',
            '2016-12-30T23:59:60Z',
            '2016-12-30T23:59:60-01:00',
            '2016-12-31T23:59:60+01:00',
            '2016-06-30T23:59:60Z',
            '2020-12-31T23:59:60Z',
            '2026-12-31T23:59:60Z',
            '2030-06-30T23:59:60Z',
            '2030-07-01T00:59:60+01:00',
            '1970-12-31T23:59:60Z',
            '2030-06-29T23:59:60Z',
            '0001-01-01T00:00:60+01:00',
            '9999-12-31T23:59:60-01:00',
            1,
        ):
            self.assertIn('invalid-time', self.codes(self.event(time=val)), val)

    def test_optional_attributes_null_accepted_and_empty_subject_rejected(self):
        self.assertTrue(self.report(self.event(subject=None, time=None, dataschema=None, datacontenttype=None, extra=None)).ok)
        self.assertIn('invalid-subject', self.codes(self.event(subject='')))

    def test_datacontenttype_rfc2046_parsing(self):
        for val in ('application/json', 'text/plain; charset=utf-8', 'text/plain; x="hello world"'):
            self.assertTrue(self.report(self.event(datacontenttype=val)).ok)
        for val in ('text', 'text/plain;', 'text/plain; x=', 'text/plain ', 'text/plain;\tx=y', 1):
            self.assertIn('invalid-datacontenttype', self.codes(self.event(datacontenttype=val)))

    def test_data_and_data_base64_mutually_exclusive(self):
        self.assertIn('data-and-data-base64-both-present', self.codes(self.event(data=None, data_base64=None)))

    def test_data_base64_strict_rfc4648(self):
        for val in ('', 'AA==', 'SGVsbG8=', None):
            self.assertTrue(self.report(self.event(data_base64=val)).ok)
        for val in ('AB==', 'AA== ', 'AA', '-AAA', '!!!!'):
            self.assertIn('invalid-data-base64', self.codes(self.event(data_base64=val)))
        self.assertIn('data-base64-not-string', self.codes(self.event(data_base64=1)))

    def test_json_vs_non_json_data_consistency(self):
        for ct in (None, 'application/json', 'application/problem+json'):
            for value in (None, {}, 'a\nb'):
                self.assertTrue(self.report(self.event(datacontenttype=ct, data=value)).ok)
        for ct in ('text/xml', 'text/plain', 'application/+json'):
            self.assertIn('non-json-data-not-string', self.codes(self.event(datacontenttype=ct, data=None)))

    def test_attribute_naming_and_length_warning(self):
        for key in ('X', 'a-b', 'a_b', 'a.b', ''):
            self.assertIn('invalid-attr-name', self.codes(self.event(**{key: 1})))
        self.assertIn('attr-name-length', self.codes(self.event(**{'a'*21: 1})))

    def test_extension_type_system_bounds_and_disallowed_types(self):
        for value in (True, -2147483648, 2147483647, 'str', None):
            self.assertTrue(self.report(self.event(extra=value)).ok)
        for value in (-2147483649, 2147483648):
            self.assertIn('ext-int-out-of-range', self.codes(self.event(extra=value)))
        for value in (1.0, [], {}):
            self.assertIn('ext-invalid-type', self.codes(self.event(extra=value)))

    def test_string_disallowed_control_noncharacter_and_surrogate_codepoints(self):
        self.assertTrue(self.report(self.event(extra='😀')).ok)
        for cp in (0, 31, 127, 133, 0xfdd0, 0xfffe, 0xffff, 0xdead):
            self.assertIn('invalid-string-char', self.codes(self.event(extra=chr(cp))))

    def test_duplicate_json_keys_in_envelope_detected_but_data_ignored(self):
        text = '{"id":"x","id":"x","source":"urn:x","type":"x","specversion":"1.0","data":{"a":1,"a":2}}'
        self.assertEqual([f.code for f in check_json_text(text).findings], ['duplicate-attribute'])
        event = '{"id":"x","source":"urn:x","type":"x","specversion":"1.0","data":{"a":{"x":1,"x":2},"a":0}}'
        self.assertEqual(check_json_text(event).findings, [])
        self.assertEqual(check_json_text('[' + event + ']').findings, [])
        fixture = json.dumps({'headers': {'Content-Type': 'application/cloudevents+json'}, 'body': event})
        self.assertEqual(check_json_text(fixture).findings, [])

    def test_empty_batch_valid(self):
        report = self.report([])
        self.assertEqual((report.ok, report.mode, report.event_count, report.findings), (True, 'batch', 0, []))

    def test_batch_non_object_item_mixed_specversion_and_duplicate_id(self):
        codes = self.codes([self.event(), 1, self.event(specversion='0.3')])
        for code in ('batch-item-not-object', 'batch-mixed-specversion', 'batch-duplicate-event-id', 'invalid-specversion'):
            self.assertIn(code, codes)

    def test_event_size_advisory_boundary_65536_vs_65537(self):
        event = self.event(data='')
        size = len(json.dumps(event, ensure_ascii=False, separators=(',', ':')).encode())
        event['data'] = 'a' * (65536-size)
        self.assertEqual(self.report(event).warning_count, 0)
        event['data'] += 'a'
        self.assertIn('event-size-exceeded', self.codes(event))

    def test_http_fixture_schema_validation(self):
        obj = self.http(); obj.update(unknown=1, method=1, status=True, body=1, body_base64='AA==')
        obj['headers'].update({'CE-ID': 'x', 'bad': 1})
        codes = self.codes(obj, 'http')
        for code in ('http-fixture-unknown-field', 'http-fixture-invalid-field', 'http-body-both-present', 'http-duplicate-header', 'http-header-not-string'):
            self.assertIn(code, codes)
        report = self.report(self.http(**{'CE-K': 'value'}))
        self.assertTrue(any(f.code == 'invalid-attr-name' and f.location == 'http.headers.ce-K' for f in report.findings))

    def test_http_missing_headers_object(self):
        self.assertIn('http-invalid-headers', self.codes({}, 'http'))

    def test_http_binary_forbidden_headers_and_no_cascade_on_data_base64(self):
        codes = self.codes(self.http(**{'ce-data': 'x', 'ce-data_base64': 'x', 'ce-datacontenttype': 'x'}))
        self.assertEqual(codes.count('http-forbidden-ce-header'), 3); self.assertNotIn('invalid-attr-name', codes)

    def test_http_binary_quoted_string_unescaping_and_single_round_percent_decode(self):
        for val in ('"a\\"b"', '"%e2%82%ac"', '"%2520"'):
            codes = self.codes(self.http(**{'ce-subject': val}))
            self.assertEqual(codes, ['http-header-quoted-string'])

    def test_http_binary_header_encoding_errors(self):
        for val, expected in (('%C0%A0', 'http-header-invalid-utf8'), ('%2Z', 'http-header-invalid-percent-escape'), ('raw space', 'http-header-unencoded-char'), ('café', 'http-header-unencoded-char'), ('"bad', 'http-header-malformed-quoted-string'), ('"bad"x', 'http-header-malformed-quoted-string'), ('%0A', 'invalid-string-char')):
            self.assertIn(expected, self.codes(self.http(**{'ce-subject': val})))
        codes = self.codes(self.http(**{'ce-id': '%2Z'}))
        self.assertNotIn('missing-required-attr', codes)
        codes = self.codes(self.http(**{'ce-subject': 'raw %C0%A0'}))
        self.assertIn('http-header-unencoded-char', codes); self.assertIn('http-header-invalid-utf8', codes)

    def test_http_binary_body_base64_and_size_advisory(self):
        obj = self.http(); obj['body_base64'] = 'AB=='
        self.assertIn('invalid-body-base64', self.codes(obj))
        obj = self.http(); obj['body'] = 'a' * 65537
        self.assertIn('event-size-exceeded', self.codes(obj))

    def test_http_structured_mode_clean_canonical_match_and_single_round(self):
        body = self.event(flag=True, count=7, subject='literal%20pct')
        obj = {'headers': {'Content-Type': 'application/cloudevents+json', 'ce-id': 'x', 'ce-flag': 'true', 'ce-count': '7', 'ce-subject': 'literal%2520pct'}, 'body': json.dumps(body)}
        self.assertEqual(self.report(obj).findings, [])

    def test_http_structured_mode_body_invalid_and_header_mismatch(self):
        obj = {'headers': {'Content-Type': 'application/cloudevents+json'}, 'body': '{'}
        self.assertIn('http-structured-body-invalid', self.codes(obj))
        obj['body'] = self.event(extra=1.0); obj['headers'].update({'ce-id': 'y', 'ce-missing': 'x', 'ce-extra': 'x'})
        codes = self.codes(obj)
        self.assertIn('http-structured-header-mismatch', codes); self.assertEqual(codes.count('http-structured-header-mismatch'), 1)
        self.assertIn('http-structured-header-missing-in-body', codes)
        obj['headers']['ce-bad_name'] = 'x'
        self.assertIn('invalid-attr-name', self.codes(obj))

    def test_http_batched_mode_clean_and_header_checks(self):
        obj = {'headers': {'Content-Type': 'application/cloudevents-batch+json', 'ce-id': 'x', 'ce-datacontenttype': 'x'}, 'body': [self.event()]}
        codes = self.codes(obj)
        self.assertIn('http-batched-unexpected-ce-header', codes); self.assertIn('http-forbidden-ce-header', codes)
        for value, expected in (('bad%C0%A0', 'http-header-invalid-utf8'), ('%2Z', 'http-header-invalid-percent-escape'), ('valid%20%E2%82%AC', None)):
            obj = {'headers': {'Content-Type': 'application/cloudevents-batch+json', 'ce-subject': value}, 'body': []}
            report = self.report(obj)
            codes = [finding.code for finding in report.findings]
            self.assertIn('http-batched-unexpected-ce-header', codes)
            if expected:
                self.assertIn(expected, codes)
                self.assertFalse(report.ok)
            else:
                self.assertTrue(report.ok)
                self.assertEqual(codes, ['http-batched-unexpected-ce-header'])

    def test_http_structured_and_batched_body_base64(self):
        event_b64 = base64.b64encode(json.dumps(self.event(subject='encoded')).encode('utf-8')).decode('ascii')
        structured = {'headers': {'Content-Type': 'application/cloudevents+json', 'ce-id': 'x'}, 'body_base64': event_b64}
        report = self.report(structured)
        self.assertEqual((report.ok, report.mode, report.event_count, report.findings), (True, 'http-structured', 1, []))

        dup_b64 = base64.b64encode(b'{"id":"x","id":"x","source":"https://example.com","specversion":"1.0","type":"com.example.x"}').decode('ascii')
        self.assertIn('duplicate-attribute', self.codes({'headers': {'Content-Type': 'application/cloudevents+json'}, 'body_base64': dup_b64}))

        bad_b64 = {'headers': {'Content-Type': 'application/cloudevents+json'}, 'body_base64': 'AB=='}
        bad_codes = self.codes(bad_b64)
        self.assertIn('invalid-body-base64', bad_codes)
        self.assertIn('http-structured-body-invalid', bad_codes)

        bad_utf8 = {'headers': {'Content-Type': 'application/cloudevents+json'}, 'body_base64': base64.b64encode(b'\xff').decode('ascii')}
        self.assertEqual(self.codes(bad_utf8), ['http-structured-body-invalid'])

        batch_b64 = base64.b64encode(json.dumps([self.event(id='1'), self.event(id='2')]).encode('utf-8')).decode('ascii')
        batched = {'headers': {'Content-Type': 'application/cloudevents-batch+json'}, 'body_base64': batch_b64}
        batch_report = self.report(batched)
        self.assertEqual((batch_report.ok, batch_report.mode, batch_report.event_count, batch_report.findings), (True, 'http-batched', 2, []))

        bad_batched = {'headers': {'Content-Type': 'application/cloudevents-batch+json'}, 'body_base64': 'AB=='}
        bad_batch_codes = self.codes(bad_batched)
        self.assertIn('invalid-body-base64', bad_batch_codes)
        self.assertIn('http-batched-body-invalid', bad_batch_codes)

    def test_http_batched_mode_invalid_body_and_unsupported_event_formats(self):
        for ct in ('application/cloudevents+avro', 'application/cloudevents-batch+avro'):
            obj = {'headers': {'Content-Type': ct}, 'body': {}}
            self.assertIn('http-unsupported-event-format', self.codes(obj))
        self.assertIn('http-batched-body-invalid', self.codes({'headers': {'Content-Type': 'application/cloudevents-batch+json'}, 'body': {}}))

    def test_http_invalid_content_type_falls_back_to_binary_mode(self):
        obj = self.http(**{'Content-Type': 'bad'}); del obj['headers']['ce-id']
        report = self.report(obj)
        self.assertEqual(report.mode, 'http-binary')
        self.assertIn('http-invalid-content-type', [f.code for f in report.findings]); self.assertIn('missing-required-attr', [f.code for f in report.findings])
        null_ct_report = self.report(self.http(**{'Content-Type': None}))
        null_ct_codes = [f.code for f in null_ct_report.findings]
        self.assertEqual(null_ct_report.mode, 'http-binary')
        self.assertIn('http-header-not-string', null_ct_codes)
        self.assertIn('http-invalid-content-type', null_ct_codes)
        self.assertNotIn('http-invalid-content-type', self.codes(self.http()))

    def test_cli_json_output_schema_and_determinism(self):
        status, out, _ = self.cli(['--json', 'samples/clean_event.json'])
        self.assertEqual(status, 0)
        self.assertEqual(out, json.dumps(dict(ok=True, mode='event', eventCount=1, errorCount=0, warningCount=0, findings=[]), indent=2) + '\n')

    def test_bundled_samples_exact_outputs_and_exit_codes(self):
        expected = {'clean_event.json': (0, 'OK mode=event events=1 errors=0 warnings=0\n'), 'bad_envelope.json': (1, "FAIL mode=event events=1 errors=9 warnings=2\nERROR data-and-data-base64-both-present event: event must not contain both 'data' and 'data_base64'\nERROR ext-invalid-type event.Bad_Ext: extension attribute 'Bad_Ext' has unsupported JSON type 'float'\nERROR invalid-attr-name event.Bad_Ext: attribute name 'Bad_Ext' must match ^[a-z0-9]+$\nERROR non-json-data-not-string event.data: data must be a JSON string when datacontenttype is non-JSON\nERROR invalid-data-base64 event.data_base64: data_base64 is not valid strict RFC 4648 Base64\nERROR invalid-dataschema event.dataschema: dataschema is not a valid RFC 3986 absolute URI: '/relative/schema.json'\nWARN source-not-absolute event.source: source is a relative URI-reference; an absolute URI is recommended: '/relative/orders'\nERROR invalid-specversion event.specversion: specversion must be '1.0', got '2.0'\nERROR invalid-time event.time: time is not a valid RFC 3339 timestamp: '2026-02-29T12:00:00Z'\nERROR ext-int-out-of-range event.verylongextensionname1: extension integer 3000000000 is outside signed 32-bit range [-2147483648, 2147483647]\nWARN attr-name-length event.verylongextensionname1: attribute name 'verylongextensionname1' exceeds 20 characters (22)\n"), 'bad_batch.json': (1, "FAIL mode=batch events=2 errors=3 warnings=0\nERROR batch-mixed-specversion event: all batched events must share one specversion; found '0.3', '1.0'\nERROR batch-duplicate-event-id event[1]: duplicate (source, id) pair ('https://example.com/jobs', 'batch-1') already seen at event[0]\nERROR invalid-specversion event[1].specversion: specversion must be '1.0', got '0.3'\n"), 'clean_http_binary.json': (0, 'OK mode=http-binary events=1 errors=0 warnings=0\n'), 'bad_http_binary.json': (1, "FAIL mode=http-binary events=1 errors=3 warnings=0\nERROR http-forbidden-ce-header http.headers.ce-datacontenttype: HTTP header 'ce-datacontenttype' is forbidden by the CloudEvents HTTP binding\nERROR http-header-unencoded-char http.headers.ce-note: HTTP header value contains unencoded space or double-quote\nERROR http-header-invalid-utf8 http.headers.ce-subject: HTTP header percent-decoded bytes are invalid or overlong UTF-8\n"), 'bad_http_structured.json': (1, "FAIL mode=http-structured events=1 errors=2 warnings=0\nERROR http-structured-header-missing-in-body http.headers.ce-extra: HTTP header 'ce-extra' is missing or null in the structured JSON payload\nERROR http-structured-header-mismatch http.headers.ce-id: HTTP header 'ce-id' ('different-id') does not match structured JSON payload ('body-id-0001')\n")}
        for name, (expected_status, expected_output) in expected.items():
            status, out, _ = self.cli(['samples/' + name])
            self.assertEqual(status, expected_status)
            self.assertEqual(out, expected_output)


if __name__ == '__main__':
    unittest.main()
