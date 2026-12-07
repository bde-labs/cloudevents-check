from __future__ import annotations

import base64
import json
import re
from typing import Any, Dict, List, Tuple
from .model import CheckReport, Finding, build_report
from .validators import (parse_json_strict, is_valid_attr_name, find_invalid_ce_string_char,
    validate_rfc3986, validate_rfc3339, parse_media_type, is_json_media_type,
    validate_base64_strict, compact_json_utf8_size, decode_ce_header_value)


def ascii_lower(value: str) -> str:
    return value.translate(str.maketrans('ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz'))


class Validator:
    def __init__(self, duplicates: Dict[int, Tuple[dict, List[str]]]) -> None:
        self.duplicates = duplicates
        self.findings: List[Finding] = []

    def add(self, code: str, location: str, message: str, severity: str = 'error') -> None:
        self.findings.append(Finding(severity, code, location, message))

    def duplicates_at(self, obj: dict, prefix: str, headers: bool = False) -> None:
        entry = self.duplicates.get(id(obj))
        for key in entry[1] if entry is not None and entry[0] is obj else []:
            loc = prefix + '.' + (ascii_lower(key) if headers else key)
            self.add('http-duplicate-header' if headers else 'duplicate-attribute', loc, 'duplicate key %r' % key)

    def event(self, event: Dict[str, Any], prefix: str, size: bool = True, duplicates: bool = True) -> None:
        if duplicates:
            self.duplicates_at(event, prefix)
        required = ('id', 'source', 'specversion', 'type')
        standard = set(required + ('subject', 'dataschema', 'time', 'datacontenttype'))
        for key in required:
            loc = prefix + '.' + key
            if key not in event:
                self.add('missing-required-attr', loc, 'required attribute %r is missing' % key)
            elif not isinstance(event[key], str) or (not event[key] and key != 'specversion'):
                self.add('invalid-required-attr', loc, 'required attribute %r must be a non-empty string' % key)
            else:
                value = event[key]
                if find_invalid_ce_string_char(value) is not None:
                    self.add('invalid-string-char', loc, 'attribute contains a disallowed string character')
                if key == 'specversion' and value != '1.0':
                    self.add('invalid-specversion', loc, "specversion must be '1.0', got %r" % value)
                if key == 'source':
                    if not validate_rfc3986(value):
                        self.add('invalid-source', loc, 'source is not a valid RFC 3986 URI-reference: %r' % value)
                    elif not re.match(r'^[A-Za-z][A-Za-z0-9+.-]*:', value):
                        self.add('source-not-absolute', loc, 'source is a relative URI-reference; an absolute URI is recommended: %r' % value, 'warning')
        for key, value in event.items():
            if key in ('data', 'data_base64'):
                continue
            loc = prefix + '.' + key
            if not is_valid_attr_name(key):
                self.add('invalid-attr-name', loc, "attribute name %r must match ^[a-z0-9]+$" % key)
            if len(key) > 20:
                self.add('attr-name-length', loc, 'attribute name %r exceeds 20 characters (%d)' % (key, len(key)), 'warning')
            if value is None or key in required:
                continue
            if key == 'subject':
                # CloudEvents v1.0.2 spec.md: subject, if present, MUST be a non-empty string.
                if not isinstance(value, str) or not value:
                    self.add('invalid-subject', loc, 'subject must be a non-empty string')
                elif find_invalid_ce_string_char(value) is not None:
                    self.add('invalid-string-char', loc, 'attribute contains a disallowed string character')
            elif key == 'dataschema':
                if not isinstance(value, str) or not validate_rfc3986(value, True):
                    self.add('invalid-dataschema', loc, 'dataschema is not a valid RFC 3986 absolute URI: %r' % value)
            elif key == 'time':
                if not isinstance(value, str) or not validate_rfc3339(value):
                    self.add('invalid-time', loc, 'time is not a valid RFC 3339 timestamp: %r' % value)
            elif key == 'datacontenttype':
                if not isinstance(value, str) or not parse_media_type(value):
                    self.add('invalid-datacontenttype', loc, 'datacontenttype is not a valid media type: %r' % value)
            elif key not in standard:
                if isinstance(value, bool):
                    pass
                elif isinstance(value, int):
                    if not -2147483648 <= value <= 2147483647:
                        self.add('ext-int-out-of-range', loc, 'extension integer %d is outside signed 32-bit range [-2147483648, 2147483647]' % value)
                elif isinstance(value, str):
                    if find_invalid_ce_string_char(value) is not None:
                        self.add('invalid-string-char', loc, 'attribute contains a disallowed string character')
                else:
                    self.add('ext-invalid-type', loc, "extension attribute %r has unsupported JSON type %r" % (key, type(value).__name__))
        if 'data' in event and 'data_base64' in event:
            self.add('data-and-data-base64-both-present', prefix, "event must not contain both 'data' and 'data_base64'")
        val = event.get('data_base64')
        if val is not None:
            if not isinstance(val, str):
                self.add('data-base64-not-string', prefix + '.data_base64', 'data_base64 must be a string or null')
            elif not validate_base64_strict(val):
                self.add('invalid-data-base64', prefix + '.data_base64', 'data_base64 is not valid strict RFC 4648 Base64')
        ct = event.get('datacontenttype')
        media = parse_media_type(ct) if isinstance(ct, str) else None
        if (ct is None or media is not None) and not is_json_media_type(media) and 'data' in event and not isinstance(event['data'], str):
            self.add('non-json-data-not-string', prefix + '.data', 'data must be a JSON string when datacontenttype is non-JSON')
        if size and compact_json_utf8_size(event) > 65536:
            self.add('event-size-exceeded', prefix, 'event exceeds 65536 bytes', 'warning')

    def batch(self, batch: List[Any], prefix: str) -> None:
        versions = set()
        seen = {}
        for i, event in enumerate(batch):
            loc = '%s[%d]' % (prefix, i)
            if not isinstance(event, dict):
                self.add('batch-item-not-object', loc, 'batch item must be an object')
                continue
            version = event.get('specversion')
            if isinstance(version, str) and version:
                versions.add(version)
            source, ident = event.get('source'), event.get('id')
            if isinstance(source, str) and source and isinstance(ident, str) and ident:
                pair = (source, ident)
                if pair in seen:
                    self.add('batch-duplicate-event-id', loc, 'duplicate (source, id) pair %r already seen at %s' % (pair, seen[pair]))
                else:
                    seen[pair] = loc
            self.event(event, loc)
        if len(versions) > 1:
            self.add('batch-mixed-specversion', prefix, 'all batched events must share one specversion; found ' + ', '.join(repr(v) for v in sorted(versions)))

    def http(self, fixture: Dict[str, Any]) -> Tuple[str, int]:
        self.duplicates_at(fixture, 'http')
        for key, val in fixture.items():
            if key not in ('headers', 'body', 'body_base64', 'method', 'path', 'status'):
                self.add('http-fixture-unknown-field', 'http.' + key, 'unknown HTTP fixture field %r' % key)
            elif key in ('method', 'path') and val is not None and not isinstance(val, str) or key == 'status' and val is not None and (isinstance(val, bool) or not isinstance(val, int)):
                self.add('http-fixture-invalid-field', 'http.' + key, 'invalid HTTP fixture field %r' % key)
        if 'body' in fixture and 'body_base64' in fixture:
            self.add('http-body-both-present', 'http', 'body and body_base64 cannot both be present')
        headers = fixture.get('headers')
        if not isinstance(headers, dict):
            self.add('http-invalid-headers', 'http.headers', 'headers must be an object')
            headers = {}
        self.duplicates_at(headers, 'http.headers', True)
        normalized = {}
        for key, val in headers.items():
            name = ascii_lower(key)
            loc = 'http.headers.' + name
            if name in normalized:
                self.add('http-duplicate-header', loc, 'duplicate HTTP header %r' % name)
            normalized[name] = val
            if not isinstance(val, str):
                self.add('http-header-not-string', loc, 'HTTP header value must be a string')
        has_ct = 'content-type' in normalized
        ct = normalized.get('content-type')
        media = parse_media_type(ct) if isinstance(ct, str) else None
        if has_ct and media is None:
            self.add('http-invalid-content-type', 'http.headers.content-type', 'Content-Type is not a valid media type')
        mode = 'http-binary'
        if media and media[0] == 'application':
            if media[1].startswith('cloudevents-batch'):
                mode = 'http-batched'
                supported = media[1] == 'cloudevents-batch+json'
            elif media[1].startswith('cloudevents'):
                mode = 'http-structured'
                supported = media[1] == 'cloudevents+json'
            else:
                supported = True
            if not supported:
                self.add('http-unsupported-event-format', 'http.headers.content-type', 'unsupported CloudEvents event format')
        decoded = {}
        for name, value in normalized.items():
            if not name.startswith('ce-'):
                continue
            loc = 'http.headers.' + name
            if name in ('ce-data', 'ce-data_base64', 'ce-datacontenttype'):
                self.add('http-forbidden-ce-header', loc, 'HTTP header %r is forbidden by the CloudEvents HTTP binding' % name)
                continue
            if mode == 'http-batched':
                self.add('http-batched-unexpected-ce-header', loc, 'unexpected CloudEvents header in batched mode', 'warning')
            if isinstance(value, str):
                result, findings = decode_ce_header_value(value)
                for severity, code, message in findings:
                    self.add(code, loc, message, severity)
                if result is not None:
                    decoded[name[3:]] = result
        b64 = fixture.get('body_base64')
        b64_valid = b64 is not None and validate_base64_strict(b64)
        if b64 is not None and not b64_valid:
            self.add('invalid-body-base64', 'http.body_base64', 'body_base64 is not valid strict Base64')
        if mode == 'http-binary':
            self.event(decoded, 'http.headers.ce-', size=False, duplicates=False)
            self.findings[:] = [f for f in self.findings if not (f.code == 'missing-required-attr' and f.location[len('http.headers.ce-.'):] in {name[3:] for name in normalized if name.startswith('ce-')})]
            # Event locations use a dot; HTTP headers use a hyphen.
            for f in self.findings:
                f.location = f.location.replace('http.headers.ce-.', 'http.headers.ce-')
            if b64_valid:
                body_size = len(base64.b64decode(b64))
            elif fixture.get('body') is None:
                body_size = 0
            elif isinstance(fixture['body'], str):
                body_size = len(fixture['body'].encode('utf-8', errors='replace'))
            else:
                body_size = compact_json_utf8_size(fixture['body'])
            wire = sum(len(('%s: %s\r\n' % (k, v)).encode('utf-8', errors='replace')) for k, v in headers.items()) + body_size
            if wire > 65536:
                self.add('event-size-exceeded', 'http', 'HTTP event exceeds 65536 bytes', 'warning')
            return mode, 1
        if 'body' in fixture:
            body = fixture.get('body')
        elif b64_valid:
            try:
                body = base64.b64decode(b64).decode('utf-8')
            except UnicodeDecodeError:
                body = None
        else:
            body = None
        if isinstance(body, str):
            try:
                body, nested = parse_json_strict(body)
                self.duplicates.update(nested)
            except (ValueError, RecursionError):
                body = None
        if mode in ('http-structured', 'http-batched'):
            for key in decoded:
                loc = 'http.headers.ce-' + key
                if not is_valid_attr_name(key):
                    self.add('invalid-attr-name', loc, "attribute name %r must match ^[a-z0-9]+$" % key)
                if len(key) > 20:
                    self.add('attr-name-length', loc, 'attribute name %r exceeds 20 characters (%d)' % (key, len(key)), 'warning')
        if mode == 'http-structured':
            if not isinstance(body, dict):
                self.add('http-structured-body-invalid', 'http.body', 'structured body must be a JSON object')
                return mode, 0
            self.event(body, 'http.body')
            for key, value in decoded.items():
                loc = 'http.headers.ce-' + key
                if key not in body or body[key] is None:
                    self.add('http-structured-header-missing-in-body', loc, "HTTP header 'ce-%s' is missing or null in the structured JSON payload" % key)
                elif isinstance(body[key], (str, bool, int)):
                    canonical = str(body[key]).lower() if isinstance(body[key], bool) else str(body[key])
                    if value != canonical:
                        self.add('http-structured-header-mismatch', loc, "HTTP header 'ce-%s' (%r) does not match structured JSON payload (%r)" % (key, value, canonical))
            return mode, 1
        if not isinstance(body, list):
            self.add('http-batched-body-invalid', 'http.body', 'batched body must be a JSON array')
            return mode, 0
        self.batch(body, 'http.body')
        return mode, len(body)


def validate_event_object(event: Dict[str, Any], prefix: str = 'event') -> CheckReport:
    validator = Validator({})
    validator.event(event, prefix)
    return build_report('event', 1, validator.findings)


def validate_batch_list(batch: List[Any], prefix: str = 'event') -> CheckReport:
    validator = Validator({})
    validator.batch(batch, prefix)
    return build_report('batch', len(batch), validator.findings)


def check_json_text(text: str, mode: str = 'auto') -> CheckReport:
    root, duplicates = parse_json_strict(text)
    validator = Validator(duplicates)
    if mode == 'auto':
        if isinstance(root, list):
            mode = 'batch'
        elif isinstance(root, dict):
            # Auto mode requires an exact HTTP fixture shape so CloudEvents with a `headers` extension are not misrouted; use --mode http for malformed fixtures.
            mode = 'http' if isinstance(root.get('headers'), dict) and 'specversion' not in root and set(root) <= {'headers', 'body', 'body_base64', 'method', 'path', 'status'} else 'event'
        else:
            mode = 'unknown'
    count = 0
    if mode == 'event' and isinstance(root, dict):
        validator.event(root, 'event')
        count = 1
    elif mode == 'batch' and isinstance(root, list):
        validator.batch(root, 'event')
        count = len(root)
    elif mode == 'http' and isinstance(root, dict):
        mode, count = validator.http(root)
    else:
        validator.add('invalid-root-type', 'root', 'JSON root does not match the selected mode')
        if mode == 'http':
            mode = 'unknown'
    return build_report(mode, count, validator.findings)
