# Crypto & Signature Datasets

Reference databases used by TraceQL's `crypto-finder` post-link pass:

- `findcrypt3.rules` — from `polymorf/findcrypt-yara` (126 YARA rules).
- `signsrch.sig` — Luigi Auriemma's `Signsrch` database (70,624 lines, 1,272 `TITLE` entries).
- `build_crypto_dataset.py` — extracts, filters trivial patterns, deduplicates identical byte sequences across both upstream files, and compiles `signatures.tqsig`.
- `signatures.tqsig` — compact binary pack (**766 unique deduplicated signatures**, ~48 KB) loaded by `traceql_analysis/crypto_dataset.h` with a 65,536-bucket 2-byte prefix index.

Rebuild after updating upstream files:

```bash
python3 datasets/crypto/build_crypto_dataset.py
```
