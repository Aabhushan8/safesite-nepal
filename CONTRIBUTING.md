# Contributing to SafeSite Nepal

SafeSite stays passive by design: one normal request, grade the response,
explain the fix in plain language. Contributions that keep that promise are
very welcome.

## Setup

```bash
git clone https://github.com/Aabhushan8/safesite-nepal.git
cd safesite-nepal
python3 -m unittest discover -s tests -v
```

No dependencies to install — standard library only, on purpose, so it runs
on any old laptop.

## Good contributions

- A new passive check with a test and a fix a site owner can copy-paste.
- Nepali translations of findings and fixes.
- Clearer wording. If a shop owner in Pokhara wouldn't understand it, rewrite it.

## Ground rules

- No port scanning, path brute-forcing, or vulnerability probing. Ever.
- Every check needs a unit test in `tests/test_checks.py`.
- Fixes must be exact: the header name, a safe value, and where it goes.
