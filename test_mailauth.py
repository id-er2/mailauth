import json
import os
import subprocess
import sys
import unittest
from unittest.mock import patch

import mailauth as m


def dns(records=(),status=0,truncated=False):
    return {'answers':[{'type':'TXT','data':r} for r in records], 'status_code':status,
            'status':'NOERROR' if status==0 else 'NXDOMAIN' if status==3 else 'SERVFAIL','truncated':truncated}


class Headers(unittest.TestCase):
    def test_reports_are_claims(self):
        text='From: A <a@example.com>\nAuthentication-Results: mx.example; spf=pass smtp.mailfrom=example.com; dkim=fail; dmarc=none\n\nbody'
        r=m.inspect_headers(text)
        self.assertEqual(r['from_domains_claim'],['example.com'])
        self.assertEqual(r['authentication_results'][0]['reported_results'],[
            {'method':'spf','result':'pass'},{'method':'dkim','result':'fail'},{'method':'dmarc','result':'none'}])
        self.assertIn('forged',r['note'])

    def test_multiple(self):
        r=m.inspect_headers('Authentication-Results: one; spf=pass\nAuthentication-Results: two; spf=fail\n')
        self.assertEqual(len(r['authentication_results']),2)

    def test_folded(self):
        r=m.inspect_headers('Authentication-Results: mx.example;\n dkim=pass;\n dmarc=fail\n')
        self.assertEqual(len(r['authentication_results'][0]['reported_results']),2)

    def test_dkim_metadata_only(self):
        r=m.inspect_headers('DKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=key; b=secret-signature; bh=hash\n')
        self.assertEqual(r['dkim_signature_metadata'],[{'a':'rsa-sha256','d':'example.com','s':'key'}])
        self.assertNotIn('secret-signature',json.dumps(r))

    def test_body_not_scanned(self):
        self.assertEqual(m.inspect_headers('Subject: hi\n\nAuthentication-Results: attacker; spf=pass')['authentication_results'],[])

    def test_empty(self):
        self.assertEqual(m.inspect_headers('')['from_domains_claim'],[])

    def test_limit(self):
        with self.assertRaises(m.MailError):m.inspect_headers('a'*(m.MAX_BYTES+1))


class Policies(unittest.TestCase):
    def test_txt_chunks(self):
        self.assertEqual(m.txt_value('"v=spf1 ""-all"'),'v=spf1 -all')
        self.assertEqual(m.txt_value('"v=spf1 -all"'),'v=spf1 -all')
        self.assertEqual(m.txt_value('v=spf1 -all'),'v=spf1 -all')
        with self.assertRaises(m.MailError):m.txt_value('"unclosed')

    @patch('mailauth.dnslookup.lookup',side_effect=[dns(['v=spf1 -all','not a policy']),dns(['"v=DMARC1; p=reject"'])])
    def test_dns(self,lookup):
        r=m.lookup_policy('EXAMPLE.com')
        self.assertEqual(r['policies']['spf']['records'],['v=spf1 -all'])
        self.assertEqual(r['policies']['dmarc']['records'],['v=DMARC1; p=reject'])
        self.assertEqual(lookup.call_count,2)

    @patch('mailauth.dnslookup.lookup',side_effect=[dns(),dns(),dns(['"k=rsa; p=abc"'])])
    def test_selector(self,lookup):
        r=m.lookup_policy('example.com','key')
        self.assertEqual(r['policies']['dkim']['query'],'key._domainkey.example.com')
        self.assertEqual(len(r['policies']['dkim']['records']),1)

    @patch('mailauth.dnslookup.lookup',side_effect=[dns(['v=spf1 -all','v=spf1 ~all']),dns(status=3)])
    def test_duplicates_and_absence(self,lookup):
        r=m.lookup_policy('example.com')
        self.assertTrue(r['policies']['spf']['multiple_records'])
        self.assertEqual(r['policies']['dmarc']['records'],[])

    @patch('mailauth.dnslookup.lookup',return_value=dns(status=2))
    def test_dns_error(self,lookup):
        with self.assertRaises(m.MailError):m.lookup_policy('example.com')

    @patch('mailauth.dnslookup.lookup',return_value=dns(truncated=True))
    def test_truncated(self,lookup):
        with self.assertRaises(m.MailError):m.lookup_policy('example.com')

    @patch('mailauth.dnslookup.lookup')
    def test_bad_input(self,lookup):
        for domain,selector in [('https://example.com',None),('example.com','a.b'),('example.com','bad/name')]:
            with self.subTest(domain=domain,selector=selector),self.assertRaises(m.MailError):m.lookup_policy(domain,selector)
        lookup.assert_not_called()


class CLI(unittest.TestCase):
    def run_cli(self,args,data=b''):
        return subprocess.run([sys.executable,os.path.join(os.path.dirname(__file__),'mailauth.py')]+args,input=data,stdout=subprocess.PIPE,stderr=subprocess.PIPE)

    def test_headers(self):
        p=self.run_cli(['headers','--json'],b'Authentication-Results: example; spf=pass\n')
        self.assertEqual(p.returncode,0);self.assertEqual(len(json.loads(p.stdout)['authentication_results']),1)

    def test_invalid_utf8(self):
        p=self.run_cli(['headers','--json'],b'\xff');self.assertEqual(p.returncode,2);self.assertIn('error',json.loads(p.stdout))

    def test_missing(self):
        self.assertEqual(self.run_cli(['headers','/no/file']).returncode,2)


if __name__=='__main__':unittest.main()
