# cloudevents-check

Check saved CloudEvents JSON and HTTP fixtures for specification violations without a network connection.

[![Checks](https://github.com/bde-labs/cloudevents-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/cloudevents-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen) ![MIT](https://img.shields.io/badge/license-MIT-blue)

## Quickstart

From a checkout with the bundled samples:

```sh
uvx --from git+https://github.com/bde-labs/cloudevents-check cloudevents-check samples/clean_event.json
pipx install git+https://github.com/bde-labs/cloudevents-check
python3 -B -m cloudevents_check samples/clean_event.json
```

A clean event reports:

```text
$ python3 -B -m cloudevents_check samples/clean_event.json
OK mode=event events=1 errors=0 warnings=0
```

An invalid envelope reports the location and reason for each finding:

```text
$ python3 -B -m cloudevents_check samples/bad_envelope.json
FAIL mode=event events=1 errors=9 warnings=2
ERROR data-and-data-base64-both-present event: event must not contain both 'data' and 'data_base64'
ERROR ext-invalid-type event.Bad_Ext: extension attribute 'Bad_Ext' has unsupported JSON type 'float'
ERROR invalid-attr-name event.Bad_Ext: attribute name 'Bad_Ext' must match ^[a-z0-9]+$
ERROR non-json-data-not-string event.data: data must be a JSON string when datacontenttype is non-JSON
ERROR invalid-data-base64 event.data_base64: data_base64 is not valid strict RFC 4648 Base64
ERROR invalid-dataschema event.dataschema: dataschema is not a valid RFC 3986 absolute URI: '/relative/schema.json'
WARN source-not-absolute event.source: source is a relative URI-reference; an absolute URI is recommended: '/relative/orders'
ERROR invalid-specversion event.specversion: specversion must be '1.0', got '2.0'
ERROR invalid-time event.time: time is not a valid RFC 3339 timestamp: '2026-02-29T12:00:00Z'
ERROR ext-int-out-of-range event.verylongextensionname1: extension integer 3000000000 is outside signed 32-bit range [-2147483648, 2147483647]
WARN attr-name-length event.verylongextensionname1: attribute name 'verylongextensionname1' exceeds 20 characters (22)
```

A binary HTTP fixture reports header errors:

```text
$ python3 -B -m cloudevents_check samples/bad_http_binary.json
FAIL mode=http-binary events=1 errors=3 warnings=0
ERROR http-forbidden-ce-header http.headers.ce-datacontenttype: HTTP header 'ce-datacontenttype' is forbidden by the CloudEvents HTTP binding
ERROR http-header-unencoded-char http.headers.ce-note: HTTP header value contains unencoded space or double-quote
ERROR http-header-invalid-utf8 http.headers.ce-subject: HTTP header percent-decoded bytes are invalid or overlong UTF-8
```

Use `--json` for structured output, `--mode event`, `--mode batch`, or `--mode http` to select a fixture type, and `-` to read standard input. The exit code is 0 for no errors, 1 for validation errors, and 2 for usage, input, or JSON errors. Warnings do not cause failure.

## What it checks

The checker validates CloudEvents v1.0.2 JSON envelopes, batches, and saved HTTP binary, structured, and batched fixtures. It checks required attributes, names and values, URI and timestamp syntax, media types, Base64, duplicate attributes and batch identities, HTTP header encoding, and size advisories.

## Scope and non-goals

The tool works offline on saved JSON fixtures. It does not send HTTP requests, fetch schemas, validate application payloads against schemas, or replace a full interoperability test. Size checks are advisory; the fixture representation cannot reproduce every detail of a real HTTP wire message.

## Contributing

Issues, synthetic fixtures, and pull requests are welcome. Run `bash check` from the project directory before submitting changes.

Report bugs and request features at https://github.com/bde-labs/cloudevents-check/issues. Ask questions and share ideas at https://github.com/bde-labs/cloudevents-check/discussions.
