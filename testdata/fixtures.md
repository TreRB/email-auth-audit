# Test fixtures

All tests use the in-memory `dnsutil.MockResolver` and `httpfetch.MockFetcher`
rather than hitting the public internet. This keeps the test suite hermetic
and fast.

Synthetic fixtures exercised by the suite:

## Good posture (example.com in TestRunSmoke)

- `example.com` TXT `v=spf1 include:_spf.google.com -all`
- `google._domainkey.example.com` TXT `v=DKIM1; k=rsa; p=ABC`
- `_dmarc.example.com` TXT `v=DMARC1; p=reject; sp=reject; rua=mailto:r@example.com`
- `example.com` NS `ns1.example.com.`
- `example.com` MX `10 mx1.example.com.`
- `mx1.example.com` A `192.0.2.1`

Expected: Grade A or B.

## Bad posture

- No SPF record --> EA1 FAIL
- Multiple SPF records --> EA1 FAIL (RFC 7208 one-record rule)
- SPF `+all` --> EA12 FAIL
- DMARC `p=none` --> EA3 WARN + EA10 FAIL (bulk-sender)
- Missing DKIM at all selectors --> EA2 WARN + EA10 FAIL
- No MX --> EA9 FAIL + EA11 SKIP
- No DMARC --> EA3 FAIL + EA4 SKIP + EA10 FAIL
- MTA-STS DNS but policy returns 200 over HTTP (no TLS) --> EA5 FAIL

## Real-world smoke target

The only non-synthetic test is the README smoke against `valtikstudios.com`
performed manually. Expected outputs for that domain at the time of tool
release are recorded in the parent session memory, not in this repo.
