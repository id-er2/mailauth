# mailauth

Inspect email-authentication claims in headers, or read public SPF,
DMARC and DKIM TXT records. Python 3.9+, standard library only.

This is an inspector, not an email authentication engine. It does not
verify DKIM signatures, evaluate SPF against a sending IP, calculate
DMARC alignment or decide whether a message is genuine.

## Offline header inspection

> **Windows:** type `python` where these examples say `python3`. The Python
> installer puts `python` and `py` on PATH, not `python3`.

```
git clone https://github.com/id-er2/mailauth.git
cd mailauth
python3 mailauth.py headers message-headers.txt
cat message-headers.txt | python3 mailauth.py headers --json
```

Reads up to 256 KiB of UTF-8 headers, stopping header parsing at the first
blank line. The body is not inspected or returned. Output contains:

- Claimed From domains, without the local part or display name
- Each Authentication-Results field's claimed authserv-id and recognized
  `spf`, `dkim` and `dmarc` result words
- Selected DKIM-Signature metadata: domain (`d`), selector (`s`), algorithm
  (`a`) and canonicalization (`c`), not the signature value

All output is escaped JSON, including without `--json`, so untrusted
header text cannot inject terminal control characters.

Authentication-Results is meaningful only when it came through a known,
trusted receiving boundary. Anyone can put a forged field in a message.
This program cannot identify that boundary from pasted text. It labels
these values as claims and never promotes a reported pass to verified
sender identity. Comment text or unusual syntax can produce misleading
matches; this is a small pattern-based summary, not a full RFC parser.
Review the original headers in your trusted mail client.

## Sample output

Header inspection is offline and prints JSON. This is an excerpt; the real
output is the full pretty-printed object:

    $ python3 mailauth.py headers message-headers.txt
    {
      "from_domains_claim": ["paypa1-secure.example"],
      "authentication_results": [
        {"authserv_id_claim": "mx.example.org",
         "reported_results": [{"method": "spf", "result": "softfail"},
                              {"method": "dkim", "result": "none"},
                              {"method": "dmarc", "result": "fail"}]}
      ],
      "dkim_signature_metadata": [],
      "note": "Header claims only. Authentication-Results can be forged outside a trusted receiving boundary. ..."
    }

The `dns` mode is the only part that goes to the network; the header mode above
never does.

## Public DNS records

```
python3 mailauth.py dns example.com
python3 mailauth.py dns example.com --selector key1 --json
python3 mailauth.py dns example.com --timeout 5
```

Makes one TXT query for the domain (SPF) and one for `_dmarc` at that exact
domain. With `--selector`, makes one more query for
`selector._domainkey.domain`. The selector must be one DNS label.
DKIM selectors are not guessed or enumerated.

The bundled `dnslookup.py` uses Google Public DNS over HTTPS with TLS
verification, no redirects, 1 MiB response limits and no automatic
retries. Google sees the query names and client IP. Do not query private
internal names. EDNS Client Subnet is set to `0.0.0.0/0`, which does not
hide your IP from Google. Timeout is per query, 1 to 30 seconds.

The result keeps raw policy text, joins quoted TXT chunks, reports DNS
status and flags multiple matching records. It does not decide that the
records are valid. An empty list means no matching record was returned,
not that email from the domain is unsafe. NXDOMAIN is shown explicitly;
DNS errors or truncated replies fail instead of appearing as absence.

Important limits:

- No organizational-domain or public-suffix fallback for DMARC
- No SPF include/redirect recursion or DNS-lookup budget evaluation
- No message/IP-based SPF evaluation
- No DKIM signature, body hash, key strength or revocation validation
- No DMARC alignment or policy enforcement evaluation
- Public resolver cache/view can differ from your own network

## Privacy

Header mode is offline. DNS mode only sends the domain/selector query
names, never header contents. No files or query history are saved. Your
shell and terminal may retain inputs and output. Do not paste private
messages, addresses or secrets into a chat bot just to inspect them.

## Exit codes

- `0`: inspection or requested DNS queries completed, even if no records
  or recognized header claims were found
- `2`: invalid input, unreadable UTF-8 or DNS/network failure

With `--json`, runtime errors contain an `error` field. Argument syntax
errors use argparse's usual usage output.

## Tests

```
python3 -m unittest -v test_mailauth
```

Tests use synthetic headers and fake DNS results. They cover folded and
multiple headers, signature metadata, body exclusion, TXT chunk joining,
missing/multiple policies, failure handling and CLI output. No network
requests are made by the test suite.

References:

- https://www.rfc-editor.org/rfc/rfc8601
- https://www.rfc-editor.org/rfc/rfc7208
- https://www.rfc-editor.org/rfc/rfc7489
- https://developers.google.com/speed/public-dns/docs/doh/json

## License

MIT. See [LICENSE](LICENSE).
