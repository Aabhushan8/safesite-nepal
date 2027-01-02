# SafeSite Nepal 🇳🇵

A small, honest website security checker for small sites — schools, shops,
NGOs, and personal pages in Nepal and anywhere else.

SafeSite makes **one normal request** to your URL, the same request a
browser makes, and grades what the server sends back: HTTPS, security
headers, cookie flags, and version disclosure. Every problem comes with the
exact fix. It does not scan ports, brute-force paths, or probe for
vulnerabilities.

> Only check sites you own or have permission to test.

## Install

No dependencies — Python 3.10+ standard library only.

```bash
git clone https://github.com/Aabhushan8/safesite-nepal.git
cd safesite-nepal
python3 -m safesite_nepal check yoursite.example
```

Or install it as a command:

```bash
pip install .
safesite check yoursite.example
```

## Usage

```bash
safesite check example.com
safesite check https://example.com --json
safesite check example.com --min-score 70   # exit 1 below 70 — handy in CI
```

Example output:

```
SafeSite Nepal — https://example.com/
HTTP 200 · Score 62/100 · Grade C

[PASS] https: Site is served over HTTPS.
[WARN] hsts: No Strict-Transport-Security header — browsers may still try HTTP first.
       Fix: Add: Strict-Transport-Security: max-age=31536000; includeSubDomains
[FAIL] csp: No Content-Security-Policy — injected scripts would run unrestricted.
       Fix: Start with: Content-Security-Policy: default-src 'self' and relax only what breaks.
...
```

## What it checks

- HTTPS is actually used after redirects
- `Strict-Transport-Security` (HSTS), including max-age strength —
  `max-age=0` (HSTS switched off) and short policies warn instead of passing
- `Content-Security-Policy`, including `unsafe-inline` / `unsafe-eval` —
  a `Content-Security-Policy-Report-Only` policy on its own warns (it
  reports violations but blocks nothing, and its `frame-ancestors` is
  ignored); report-only alongside an enforced policy is fine
- `X-Content-Type-Options: nosniff`
- Clickjacking protection (`X-Frame-Options` / CSP `frame-ancestors`)
- `Referrer-Policy` and `Permissions-Policy`
- Cookie flags: `Secure`, `HttpOnly`, `SameSite` — attributes are parsed,
  not substring-matched, so a cookie named `secure_token` doesn't fake the
  flags; an invalid `SameSite` value and `SameSite=None` without `Secure`
  (which browsers reject) warn too
- Server version disclosure (`Server`, `X-Powered-By`)

## Roadmap

- TLS certificate expiry and protocol checks
- Mixed-content detection on the homepage
- Nepali-language report output (`--lang ne`)
- A hosted checker for people who don't use a terminal

## Contributing

Issues and pull requests are welcome — especially fix wording that a
non-technical site owner can act on, and Nepali translations. Run the tests
with:

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT — see [LICENSE](LICENSE). Built by
[Aabhushan Ghimire](https://github.com/Aabhushan8) in Kathmandu, Nepal.
