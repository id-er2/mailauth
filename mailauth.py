#!/usr/bin/env python3
"""Inspect reported email-authentication headers or public DNS policy records."""

import argparse
from email import policy
from email.parser import Parser
from email.utils import getaddresses
import json
import re
import shlex
import sys

import dnslookup

MAX_BYTES = 256 * 1024
AUTH = re.compile(r'\b(spf|dkim|dmarc)\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror|policy)\b', re.I)


class MailError(ValueError):
    pass


def inspect_headers(text):
    if len(text.encode('utf-8')) > MAX_BYTES:
        raise MailError('Headers exceed 256 KiB')
    # Parse only the header block. Body is never inspected or returned.
    message = Parser(policy=policy.default).parsestr(text, headersonly=True)
    reports = []
    for header in message.get_all('Authentication-Results', []):
        value = str(header)
        authserv = value.split(';', 1)[0].strip()
        reports.append({'authserv_id_claim': authserv,
                        'reported_results': [{'method': m[1].lower(), 'result': m[2].lower()} for m in AUTH.finditer(value)]})
    signatures = []
    for header in message.get_all('DKIM-Signature', []):
        tags = {}
        for part in str(header).split(';'):
            if '=' in part:
                key, value = part.strip().split('=', 1)
                if key in ('d', 's', 'a', 'c'): tags[key] = value.strip()
        signatures.append(tags)
    senders = []
    for _, addr in getaddresses([str(x) for x in message.get_all('From', [])]):
        if '@' in addr:
            senders.append(addr.rsplit('@', 1)[1].lower())
    return {'from_domains_claim': senders, 'authentication_results': reports,
            'dkim_signature_metadata': signatures,
            'note': 'Header claims only. Authentication-Results can be forged outside a trusted receiving boundary. No SPF, DKIM signature or DMARC verification was performed.'}


def txt_value(value):
    # DNS JSON TXT data is a sequence of quoted chunks. Join them.
    if not value.startswith('"'):
        return value
    try:
        chunks = shlex.split(value, posix=True)
    except ValueError as exc:
        raise MailError('Malformed quoted DNS TXT data') from exc
    return ''.join(chunks)


def policy_records(payload, prefix):
    return [txt_value(row['data']) for row in payload['answers']
            if row['type'] == 'TXT' and re.match(re.escape(prefix) + r'(?:\s|;|$)', txt_value(row['data']), re.I)]


def lookup_policy(domain, selector=None, timeout=10):
    try:
        domain = dnslookup.normalize_name(domain)
        if selector is not None:
            selector = dnslookup.normalize_name(selector)
            if '.' in selector:
                raise MailError('Use one DKIM selector label')
        names = [('spf', domain, 'v=spf1'), ('dmarc', '_dmarc.' + domain, 'v=dmarc1')]
        if selector: names.append(('dkim', selector + '._domainkey.' + domain, 'v=dkim1'))
        result = {}
        for kind, name, prefix in names:
            response = dnslookup.lookup(name, 'TXT', timeout)
            if response['truncated'] or response['status_code'] not in (0, 3):
                raise MailError(f'{kind}: DNS lookup incomplete or failed ({response["status"]})')
            records = policy_records(response, prefix)
            # DKIM v= is optional. Keep key records lacking it too.
            if kind == 'dkim':
                records = [txt_value(x['data']) for x in response['answers'] if x['type']=='TXT'
                           and re.search(r'(?:^|;)\s*p\s*=', txt_value(x['data']))]
            result[kind] = {'query': name, 'dns_status': response['status'], 'records': records,
                            'multiple_records': len(records) > 1}
    except dnslookup.LookupError as exc:
        raise MailError(str(exc)) from exc
    return {'domain': domain, 'policies': result,
            'note': 'Published TXT records only. No message authentication or policy validity verdict. No organizational-domain fallback, SPF include expansion, alignment evaluation or DKIM signature validation.'}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    headers = sub.add_parser('headers', help='Inspect a UTF-8 header file or stdin offline')
    headers.add_argument('file', nargs='?')
    dns = sub.add_parser('dns', help='Read public SPF/DMARC and optional DKIM TXT records')
    dns.add_argument('domain'); dns.add_argument('--selector'); dns.add_argument('--timeout', type=float, default=10)
    for p in [headers,dns]: p.add_argument('--json', action='store_true')
    args = parser.parse_args(argv)
    try:
        if args.command == 'headers':
            if args.file:
                with open(args.file, 'rb') as f: data=f.read(MAX_BYTES+1)
            else: data=sys.stdin.buffer.read(MAX_BYTES+1)
            if len(data)>MAX_BYTES: raise MailError('Headers exceed 256 KiB')
            result=inspect_headers(data.decode('utf-8'))
        else: result=lookup_policy(args.domain,args.selector,args.timeout)
    except (MailError,OSError,UnicodeError) as exc:
        error=str(exc) if isinstance(exc,MailError) else 'Could not read UTF-8 headers'
        if args.json: print(json.dumps({'error':error}))
        else: print('mailauth: '+error,file=sys.stderr)
        return 2
    # JSON escaping also prevents untrusted header content from controlling a terminal.
    print(json.dumps(result,ensure_ascii=True,indent=2))
    return 0


if __name__=='__main__':sys.exit(main())
