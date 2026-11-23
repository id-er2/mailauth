#!/usr/bin/env python3
"""Small DNS-over-HTTPS client. Reads DNS records, never visits the target."""

import argparse
import ipaddress
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

ENDPOINT = "https://dns.google/resolve"
TYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12,
         "MX": 15, "TXT": 16, "AAAA": 28, "SRV": 33, "CAA": 257}
TYPE_NAMES = {v: k for k, v in TYPES.items()}
STATUSES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN",
            4: "NOTIMP", 5: "REFUSED"}
MAX_RESPONSE = 1024 * 1024


class LookupError(ValueError):
    pass


def normalize_name(name):
    if not isinstance(name, str) or not name or name != name.strip():
        raise LookupError("Use a DNS name without whitespace")
    if any(c.isspace() for c in name) or any(c in name for c in '/:@?#\\'):
        raise LookupError("Use a DNS name, not a URL or IP address")
    name = name[:-1] if name.endswith('.') else name
    try:
        ipaddress.ip_address(name)
    except ValueError:
        pass
    else:
        raise LookupError("Use --reverse for an IP address")
    try:
        name = name.encode('idna').decode('ascii').lower()
    except UnicodeError as exc:
        raise LookupError("Invalid international DNS name") from exc
    if not 1 <= len(name) <= 253:
        raise LookupError("DNS names must be between 1 and 253 bytes")
    for label in name.split('.'):
        if not re.fullmatch(r'[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?', label):
            raise LookupError("Invalid DNS label (1-63 letters, digits, underscores or hyphens)")
    return name


def record_type(value):
    value = value.upper()
    if value not in TYPES:
        raise LookupError("Supported types: " + ', '.join(TYPES))
    return value


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def request_json(name, kind, timeout):
    query = urllib.parse.urlencode({'name': name, 'type': kind, 'cd': 'false',
                                    'edns_client_subnet': '0.0.0.0/0'})
    request = urllib.request.Request(ENDPOINT + '?' + query,
                                     headers={'Accept': 'application/dns-json',
                                              'User-Agent': 'dnslookup/1.0'})
    opener = urllib.request.build_opener(NoRedirect())
    try:
        with opener.open(request, timeout=timeout) as response:
            raw = response.read(MAX_RESPONSE + 1)
    except urllib.error.HTTPError as exc:
        raise LookupError(f"DNS resolver returned HTTP {exc.code}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise LookupError("Could not reach the DNS resolver (network or timeout)") from exc
    if len(raw) > MAX_RESPONSE:
        raise LookupError("DNS response exceeded 1 MiB")
    try:
        return json.loads(raw)
    except (ValueError, UnicodeError) as exc:
        raise LookupError("DNS resolver returned invalid JSON") from exc


def parse_response(payload, name, kind):
    if not isinstance(payload, dict) or type(payload.get('Status')) is not int:
        raise LookupError("Malformed DNS response: missing status")
    status = payload['Status']
    if not 0 <= status <= 65535:
        raise LookupError("Malformed DNS response: invalid status")
    records = payload.get('Answer', [])
    if not isinstance(records, list) or len(records) > 4096:
        raise LookupError("Malformed DNS answer list")
    answer = []
    for item in records:
        if (not isinstance(item, dict) or not isinstance(item.get('name'), str)
                or type(item.get('type')) is not int
                or not 1 <= item['type'] <= 65535
                or type(item.get('TTL')) is not int or item['TTL'] < 0
                or not isinstance(item.get('data'), str)):
            raise LookupError("Malformed DNS record")
        answer.append({'name': item['name'], 'type': TYPE_NAMES.get(item['type'], str(item['type'])),
                       'ttl': item['TTL'], 'data': item['data']})
    return {'name': name, 'type': kind, 'status_code': status,
            'status': STATUSES.get(status, str(status)), 'answers': answer,
            'dnssec_validated': payload.get('AD') is True,
            'truncated': payload.get('TC') is True,
            'resolver': ENDPOINT}


def lookup(name, kind='A', timeout=10):
    name = normalize_name(name)
    kind = record_type(kind)
    if not 1 <= timeout <= 30:
        raise LookupError("Timeout must be between 1 and 30 seconds")
    return parse_response(request_json(name, kind, timeout), name, kind)


def safe_text(value):
    return ''.join(c if c.isprintable() else '\\x' + format(ord(c), '02x') for c in value)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('name', help='DNS name, or an IP address with --reverse')
    parser.add_argument('-t', '--type', default=None, help='Record type (default: A)')
    parser.add_argument('--reverse', action='store_true', help='Look up PTR records for an IP address')
    parser.add_argument('--timeout', type=float, default=10, help='Request timeout, 1-30 seconds')
    parser.add_argument('--json', action='store_true', help='Print machine-readable JSON')
    args = parser.parse_args(argv)
    try:
        name, kind = args.name, args.type or 'A'
        if args.reverse:
            if args.type and args.type.upper() != 'PTR':
                raise LookupError("--reverse only supports PTR records")
            try:
                name = ipaddress.ip_address(name).reverse_pointer
            except ValueError as exc:
                raise LookupError("--reverse needs a valid IPv4 or IPv6 address") from exc
            kind = 'PTR'
        result = lookup(name, kind, args.timeout)
    except LookupError as exc:
        if args.json:
            print(json.dumps({'error': str(exc)}))
        else:
            print('dnslookup: ' + str(exc), file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(result, ensure_ascii=True, indent=2))
    else:
        print(f"{result['name']} {result['type']}: {result['status']}")
        for row in result['answers']:
            print(f"{safe_text(row['name'])}  {row['ttl']}  {row['type']}  {safe_text(row['data'])}")
        if not result['answers'] and result['status_code'] == 0:
            print('No answer records for this type (this is not NXDOMAIN).')
        print('DNSSEC validated by resolver: ' + ('yes' if result['dnssec_validated'] else 'no'))
        if result['truncated']:
            print('Warning: response is truncated; results may be incomplete.')
    return 0 if result['status_code'] == 0 and not result['truncated'] else 1


if __name__ == '__main__':
    sys.exit(main())
