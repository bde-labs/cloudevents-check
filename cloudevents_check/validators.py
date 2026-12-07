from __future__ import annotations

import base64
import datetime
import ipaddress
import json
import re
from typing import Any, Dict, List, NoReturn, Optional, Tuple


def parse_json_strict(text: str) -> Tuple[Any, Dict[int, Tuple[dict, List[str]]]]:
    duplicates = {}
    def pairs(items: List[Tuple[str, Any]]) -> Dict[str, Any]:
        obj = {}
        dup = set()
        for key, value in items:
            if key in obj:
                dup.add(key)
            obj[key] = value
        if dup:
            # Retain the object so its ID cannot be reused during parsing.
            duplicates[id(obj)] = (obj, sorted(dup))
        return obj
    def reject(value: str) -> NoReturn:
        raise ValueError('invalid JSON constant ' + value)
    return json.loads(text, object_pairs_hook=pairs, parse_constant=reject), duplicates


def is_valid_attr_name(name: str) -> bool:
    return bool(re.fullmatch(r'[a-z0-9]+', name))


def find_invalid_ce_string_char(value: str) -> Optional[str]:
    for char in value:
        cp = ord(char)
        if cp <= 31 or 127 <= cp <= 159 or 0xd800 <= cp <= 0xdfff or 0xfdd0 <= cp <= 0xfdef or cp & 0xffff in (0xfffe, 0xffff):
            return char
    return None


def validate_rfc3986(value: str, require_absolute: bool = False) -> bool:
    if not value or re.search(r'%(?![0-9A-Fa-f]{2})', value):
        return False
    pct = r"(?:%[0-9A-Fa-f]{2})"
    unreserved = r"A-Za-z0-9\-._~"
    sub = r"!$&'()*+,;="
    pchar = r"(?:[" + unreserved + sub + r":@]|" + pct + r")"
    tail = re.fullmatch(r"([^?#]*)(?:\?([^#]*))?(?:#(.*))?", value)
    if not tail or (require_absolute and tail.group(3) is not None):
        return False
    main, query, fragment = tail.groups()
    for component in (query, fragment):
        if component is not None and not re.fullmatch(r"(?:" + pchar + r"|[/?])*", component):
            return False
    first = main.split('/', 1)[0]
    scheme = ':' in first
    if scheme:
        scheme_name = first.split(':', 1)[0]
        if not re.fullmatch(r'[A-Za-z][A-Za-z0-9+.-]*', scheme_name):
            return False
        main = main[len(scheme_name) + 1:]
    if require_absolute and not scheme:
        return False
    if main.startswith('//'):
        authority, _, path = main[2:].partition('/')
        if authority.count('@') > 1:
            return False
        if '@' in authority:
            userinfo, hostport = authority.split('@', 1)
            if not re.fullmatch(r"(?:[" + unreserved + sub + r":]|" + pct + r")*", userinfo):
                return False
        else:
            hostport = authority
        if hostport.startswith('['):
            match = re.fullmatch(r'\[([^\]]+)\](?::[0-9]*)?', hostport)
            if not match or '%' in match.group(1):
                return False
            literal = match.group(1)
            if not re.fullmatch(r"v[0-9A-Fa-f]+\.[A-Za-z0-9\-._~!$&'()*+,;=:]+", literal, re.I):
                try:
                    ipaddress.IPv6Address(literal)
                except ValueError:
                    return False
        elif not re.fullmatch(r"(?:[" + unreserved + sub + r"]|" + pct + r")*(?::[0-9]*)?", hostport):
            return False
        main = '/' + path
    return bool(re.fullmatch(r"(?:" + pchar + r"|/)*", main))


# Announced UTC positive leap seconds (IERS Bulletin C through Bulletin C 72 / Dec 2026).
_ANNOUNCED_LEAP_SECONDS = frozenset({
    datetime.date(1972, 6, 30), datetime.date(1972, 12, 31),
    datetime.date(1973, 12, 31), datetime.date(1974, 12, 31),
    datetime.date(1975, 12, 31), datetime.date(1976, 12, 31),
    datetime.date(1977, 12, 31), datetime.date(1978, 12, 31),
    datetime.date(1979, 12, 31), datetime.date(1981, 6, 30),
    datetime.date(1982, 6, 30), datetime.date(1983, 6, 30),
    datetime.date(1985, 6, 30), datetime.date(1987, 12, 31),
    datetime.date(1989, 12, 31), datetime.date(1990, 12, 31),
    datetime.date(1992, 6, 30), datetime.date(1993, 6, 30),
    datetime.date(1994, 6, 30), datetime.date(1995, 12, 31),
    datetime.date(1997, 6, 30), datetime.date(1998, 12, 31),
    datetime.date(2005, 12, 31), datetime.date(2008, 12, 31),
    datetime.date(2012, 6, 30), datetime.date(2015, 6, 30),
    datetime.date(2016, 12, 31),
})


def validate_rfc3339(value: str) -> bool:
    m = re.fullmatch(r'([0-9]{4})-([0-9]{2})-([0-9]{2})[Tt]([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.[0-9]+)?(?:[Zz]|([+-])([0-9]{2}):([0-9]{2}))', value)
    if not m:
        return False
    y, mo, d, h, mi, s = map(int, m.groups()[:6])
    try:
        datetime.date(y, mo, d)
    except ValueError:
        return False
    if h > 23 or mi > 59 or s > 60:
        return False
    if m.group(7) is not None:
        oh, om = int(m.group(8)), int(m.group(9))
        if oh > 23 or om > 59:
            return False
        offset_min = (oh * 60 + om) * (1 if m.group(7) == '+' else -1)
    else:
        offset_min = 0
    if s == 60:
        try:
            utc = datetime.datetime(y, mo, d, h, mi) - datetime.timedelta(minutes=offset_min)
        except OverflowError:
            return False
        return utc.hour == 23 and utc.minute == 59 and utc.date() in _ANNOUNCED_LEAP_SECONDS
    return True


_T = r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+"
_MEDIA = re.compile(r'^(' + _T + r')/(' + _T + r')(?: *; *' + _T + r'=(?:' + _T + r'|"(?:[\x20-\x21\x23-\x5b\x5d-\x7e]|\\[\x20-\x7e])*"))*$')


def parse_media_type(value: str) -> Optional[Tuple[str, str]]:
    match = _MEDIA.fullmatch(value)
    return (match.group(1).lower(), match.group(2).lower()) if match else None


def is_json_media_type(media: Optional[Tuple[str, str]]) -> bool:
    return media is None or media[1] == 'json' or (len(media[1]) > 5 and media[1].endswith('+json'))


def validate_base64_strict(value: Any) -> bool:
    if not isinstance(value, str) or not re.fullmatch(r'(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?', value):
        return False
    try:
        return base64.b64encode(base64.b64decode(value, validate=True)).decode('ascii') == value
    except ValueError:
        return False


def compact_json_utf8_size(value: Any) -> int:
    return len(json.dumps(value, ensure_ascii=False, separators=(',', ':')).encode('utf-8', errors='replace'))


def decode_ce_header_value(raw: str) -> Tuple[Optional[str], List[Tuple[str, str, str]]]:
    findings = []
    if any(ord(c) < 32 or ord(c) > 126 for c in raw):
        return None, [('error', 'http-header-unencoded-char', 'HTTP header value contains an unencoded control or non-ASCII character')]
    if raw.startswith('"'):
        out, i, closed = '', 1, False
        while i < len(raw):
            c = raw[i]
            if c == '"':
                closed = i == len(raw) - 1
                break
            if c == '\\':
                i += 1
                if i == len(raw):
                    break
                c = raw[i]
            out += c
            i += 1
        if not closed:
            return None, [('error', 'http-header-malformed-quoted-string', 'HTTP header has a malformed quoted-string')]
        findings.append(('warning', 'http-header-quoted-string', 'HTTP header uses a legacy quoted-string'))
        raw = out
    elif ' ' in raw or '"' in raw:
        findings.append(('error', 'http-header-unencoded-char', 'HTTP header value contains unencoded space or double-quote'))
    data = bytearray()
    i = 0
    while i < len(raw):
        if raw[i] == '%':
            if not re.fullmatch(r'[0-9a-fA-F]{2}', raw[i+1:i+3]):
                findings.append(('error', 'http-header-invalid-percent-escape', 'HTTP header contains an invalid percent escape'))
                return None, findings
            data.append(int(raw[i+1:i+3], 16))
            i += 3
        else:
            data.append(ord(raw[i]))
            i += 1
    try:
        decoded = data.decode('utf-8')
    except UnicodeDecodeError:
        findings.append(('error', 'http-header-invalid-utf8', 'HTTP header percent-decoded bytes are invalid or overlong UTF-8'))
        return None, findings
    if find_invalid_ce_string_char(decoded) is not None:
        findings.append(('error', 'invalid-string-char', 'attribute contains a disallowed string character'))
        return None, findings
    return decoded, findings
