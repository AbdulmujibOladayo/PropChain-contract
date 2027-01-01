# 🛡️ Automated Security & Mutation Audit Log
Generated on: Fri Jan  1 09:17:50 UTC 2027
---
## 📦 Dependency License & Advisory Checks (cargo-deny)
```text
cargo-deny failed or flagged warnings
```
---
## 🔍 Vulnerability Advisory Scans (cargo-audit)
```text
[0m[0m[1m[31mCrate:    [0m crypto-bigint
[0m[0m[1m[31mVersion:  [0m 0.5.5
[0m[0m[1m[31mTitle:    [0m Multiple timing variability issues in operations intended to be constant-time
[0m[0m[1m[31mDate:     [0m 2026-10-23
[0m[0m[1m[31mID:       [0m RUSTSEC-2026-0387
[0m[0m[1m[31mURL:      [0m https://github.com/RustCrypto/crypto-bigint/pull/1365
[0m[0m[1m[31mSolution: [0m Upgrade to >=0.7.6

[0m[0m[1m[31mCrate:    [0m curve25519-dalek
[0m[0m[1m[31mVersion:  [0m 3.2.0
[0m[0m[1m[31mTitle:    [0m Scalar Multiplication Arithmetic Bug in AVX-512 Backend
[0m[0m[1m[31mDate:     [0m 2026-11-29
[0m[0m[1m[31mID:       [0m RUSTSEC-2026-0620
[0m[0m[1m[31mURL:      [0m https://rustsec.org/advisories/RUSTSEC-2026-0620
[0m[0m[1m[31mSolution: [0m Upgrade to >=4.1.4, <4.2.0 OR >=5.1.0

[0m[0m[1m[31mCrate:    [0m curve25519-dalek
[0m[0m[1m[31mVersion:  [0m 4.1.3
[0m[0m[1m[31mTitle:    [0m Scalar Multiplication Arithmetic Bug in AVX-512 Backend
[0m[0m[1m[31mDate:     [0m 2026-11-29
[0m[0m[1m[31mID:       [0m RUSTSEC-2026-0620
[0m[0m[1m[31mURL:      [0m https://rustsec.org/advisories/RUSTSEC-2026-0620
[0m[0m[1m[31mSolution: [0m Upgrade to >=4.1.4, <4.2.0 OR >=5.1.0

[0m[0m[1m[31mCrate:    [0m h2
[0m[0m[1m[31mVersion:  [0m 0.3.27
[0m[0m[1m[31mTitle:    [0m h2 unbounded empty DATA frames
[0m[0m[1m[31mDate:     [0m 2026-08-17
[0m[0m[1m[31mID:       [0m RUSTSEC-2026-0258
[0m[0m[1m[31mURL:      [0m https://rustsec.org/advisories/RUSTSEC-2026-0258
[0m[0m[1m[31mSolution: [0m Upgrade to >=0.4.16

[0m[0m[1m[31mCrate:    [0m rustls
[0m[0m[1m[31mVersion:  [0m 0.21.12
[0m[0m[1m[31mTitle:    [0m Unauthenticated ServerHello can downgrade later connections to classical key exchange
[0m[0m[1m[31mDate:     [0m 2026-10-14
[0m[0m[1m[31mID:       [0m RUSTSEC-2026-0349
[0m[0m[1m[31mURL:      [0m https://rustsec.org/advisories/RUSTSEC-2026-0349
[0m[0m[1m[31mSeverity: [0m 3.7 (low)
[0m[0m[1m[31mSolution: [0m Upgrade to >=0.23.46

[0m[0m[1m[31mCrate:    [0m rustls
[0m[0m[1m[31mVersion:  [0m 0.21.12
[0m[0m[1m[31mTitle:    [0m `Debug` impls for client session values expose TLS secrets
[0m[0m[1m[31mDate:     [0m 2026-10-14
[0m[0m[1m[31mID:       [0m RUSTSEC-2026-0346
[0m[0m[1m[31mURL:      [0m https://rustsec.org/advisories/RUSTSEC-2026-0346
[0m[0m[1m[31mSeverity: [0m 4 (medium)
[0m[0m[1m[31mSolution: [0m Upgrade to >=0.23.46

[0m[0m[1m[31mCrate:    [0m rustls
[0m[0m[1m[31mVersion:  [0m 0.22.4
[0m[0m[1m[31mTitle:    [0m Unauthenticated ServerHello can downgrade later connections to classical key exchange
[0m[0m[1m[31mDate:     [0m 2026-10-14
[0m[0m[1m[31mID:       [0m RUSTSEC-2026-0349
[0m[0m[1m[31mURL:      [0m https://rustsec.org/advisories/RUSTSEC-2026-0349
[0m[0m[1m[31mSeverity: [0m 3.7 (low)
[0m[0m[1m[31mSolution: [0m Upgrade to >=0.23.46

[0m[0m[1m[31mCrate:    [0m rustls
[0m[0m[1m[31mVersion:  [0m 0.22.4
[0m[0m[1m[31mTitle:    [0m `Debug` impls for client session values expose TLS secrets
[0m[0m[1m[31mDate:     [0m 2026-10-14
[0m[0m[1m[31mID:       [0m RUSTSEC-2026-0346
[0m[0m[1m[31mURL:      [0m https://rustsec.org/advisories/RUSTSEC-2026-0346
[0m[0m[1m[31mSeverity: [0m 4 (medium)
[0m[0m[1m[31mSolution: [0m Upgrade to >=0.23.46

[0m[0m[1m[31mCrate:    [0m rustls-webpki
[0m[0m[1m[31mVersion:  [0m 0.101.7
[0m[0m[1m[31mTitle:    [0m Certificate verification may accept distrusted intermediates
[0m[0m[1m[31mDate:     [0m 2026-10-20
[0m[0m[1m[31mID:       [0m RUSTSEC-2026-0382
[0m[0m[1m[31mURL:      [0m https://rustsec.org/advisories/RUSTSEC-2026-0382
[0m[0m[1m[31mSolution: [0m Upgrade to >=0.103.16, <0.104.0-alpha.1 OR >=0.104.0-alpha.8

[0m[0m[1m[31mCrate:    [0m rustls-webpki
[0m[0m[1m[31mVersion:  [0m 0.101.7
[0m[0m[1m[31mTitle:    [0m Name constraints were accepted for certificates asserting a wildcard name
[0m[0m[1m[31mDate:     [0m 2026-04-14
[0m[0m[1m[31mID:       [0m RUSTSEC-2026-0099
[0m[0m[1m[31mURL:      [0m https://rustsec.org/advisories/RUSTSEC-2026-0099
[0m[0m[1m[31mSolution: [0m Upgrade to >=0.103.12, <0.104.0-alpha.1 OR >=0.104.0-alpha.6

[0m[0m[1m[31mCrate:    [0m rustls-webpki
[0m[0m[1m[31mVersion:  [0m 0.101.7
[0m[0m[1m[31mTitle:    [0m Reachable panic in certificate revocation list parsing
[0m[0m[1m[31mDate:     [0m 2026-04-22
[0m[0m[1m[31mID:       [0m RUSTSEC-2026-0104
[0m[0m[1m[31mURL:      [0m https://rustsec.org/advisories/RUSTSEC-2026-0104
[0m[0m[1m[31mSolution: [0m Upgrade to >=0.103.13, <0.104.0-alpha.1 OR >=0.104.0-alpha.7

[0m[0m[1m[31mCrate:    [0m rustls-webpki
[0m[0m[1m[31mVersion:  [0m 0.101.7
[0m[0m[1m[31mTitle:    [0m Name constraints for URI names were incorrectly accepted
[0m[0m[1m[31mDate:     [0m 2026-04-14
[0m[0m[1m[31mID:       [0m RUSTSEC-2026-0098
[0m[0m[1m[31mURL:      [0m https://rustsec.org/advisories/RUSTSEC-2026-0098
[0m[0m[1m[31mSolution: [0m Upgrade to >=0.103.12, <0.104.0-alpha.1 OR >=0.104.0-alpha.6

[0m[0m[1m[31mCrate:    [0m rustls-webpki
[0m[0m[1m[31mVersion:  [0m 0.102.8
[0m[0m[1m[31mTitle:    [0m Certificate verification may accept distrusted intermediates
[0m[0m[1m[31mDate:     [0m 2026-10-20
[0m[0m[1m[31mID:       [0m RUSTSEC-2026-0382
[0m[0m[1m[31mURL:      [0m https://rustsec.org/advisories/RUSTSEC-2026-0382
[0m[0m[1m[31mSolution: [0m Upgrade to >=0.103.16, <0.104.0-alpha.1 OR >=0.104.0-alpha.8

[0m[0m[1m[31mCrate:    [0m rustls-webpki
[0m[0m[1m[31mVersion:  [0m 0.102.8
[0m[0m[1m[31mTitle:    [0m CRLs not considered authoritative by Distribution Point due to faulty matching logic
[0m[0m[1m[31mDate:     [0m 2026-03-20
[0m[0m[1m[31mID:       [0m RUSTSEC-2026-0049
[0m[0m[1m[31mURL:      [0m https://rustsec.org/advisories/RUSTSEC-2026-0049
[0m[0m[1m[31mSolution: [0m Upgrade to >=0.103.10

[0m[0m[1m[31mCrate:    [0m rustls-webpki
[0m[0m[1m[31mVersion:  [0m 0.102.8
[0m[0m[1m[31mTitle:    [0m Name constraints were accepted for certificates asserting a wildcard name
[0m[0m[1m[31mDate:     [0m 2026-04-14
[0m[0m[1m[31mID:       [0m RUSTSEC-2026-0099
[0m[0m[1m[31mURL:      [0m https://rustsec.org/advisories/RUSTSEC-2026-0099
[0m[0m[1m[31mSolution: [0m Upgrade to >=0.103.12, <0.104.0-alpha.1 OR >=0.104.0-alpha.6

[0m[0m[1m[31mCrate:    [0m rustls-webpki
[0m[0m[1m[31mVersion:  [0m 0.102.8
[0m[0m[1m[31mTitle:    [0m Reachable panic in certificate revocation list parsing
[0m[0m[1m[31mDate:     [0m 2026-04-22
[0m[0m[1m[31mID:       [0m RUSTSEC-2026-0104
[0m[0m[1m[31mURL:      [0m https://rustsec.org/advisories/RUSTSEC-2026-0104
[0m[0m[1m[31mSolution: [0m Upgrade to >=0.103.13, <0.104.0-alpha.1 OR >=0.104.0-alpha.7

[0m[0m[1m[31mCrate:    [0m rustls-webpki
[0m[0m[1m[31mVersion:  [0m 0.102.8
[0m[0m[1m[31mTitle:    [0m Name constraints for URI names were incorrectly accepted
[0m[0m[1m[31mDate:     [0m 2026-04-14
[0m[0m[1m[31mID:       [0m RUSTSEC-2026-0098
[0m[0m[1m[31mURL:      [0m https://rustsec.org/advisories/RUSTSEC-2026-0098
[0m[0m[1m[31mSolution: [0m Upgrade to >=0.103.12, <0.104.0-alpha.1 OR >=0.104.0-alpha.6

[0m[0m[1m[31mCrate:    [0m ruzstd
[0m[0m[1m[31mVersion:  [0m 0.5.0
[0m[0m[1m[31mTitle:    [0m Decompression bomb in `ruzstd`: a tiny input can exhaust memory (OOM)
[0m[0m[1m[31mDate:     [0m 2026-10-11
[0m[0m[1m[31mID:       [0m RUSTSEC-2026-0344
[0m[0m[1m[31mURL:      [0m https://rustsec.org/advisories/RUSTSEC-2026-0344
[0m[0m[1m[31mSeverity: [0m 7.5 (high)
[0m[0m[1m[31mSolution: [0m Upgrade to >=0.9.1

[0m[0m[1m[31mCrate:    [0m serde_json
[0m[0m[1m[31mVersion:  [0m 1.0.149
[0m[0m[1m[31mTitle:    [0m Deserializing RawValue from Map skips JSON validation
[0m[0m[1m[31mDate:     [0m 2026-12-06
[0m[0m[1m[31mID:       [0m RUSTSEC-2026-0649
[0m[0m[1m[31mURL:      [0m https://rustsec.org/advisories/RUSTSEC-2026-0649
[0m[0m[1m[31mSolution: [0m Upgrade to >=1.0.157

[0m[0m[1m[31mCrate:    [0m serde_json
[0m[0m[1m[31mVersion:  [0m 1.0.149
[0m[0m[1m[31mTitle:    [0m Deserialization of `bool` in a map key can produce non-UTF-8 error message
[0m[0m[1m[31mDate:     [0m 2026-12-06
[0m[0m[1m[31mID:       [0m RUSTSEC-2026-0659
[0m[0m[1m[31mURL:      [0m https://rustsec.org/advisories/RUSTSEC-2026-0659
[0m[0m[1m[31mSolution: [0m Upgrade to >=1.0.156

[0m[0m[1m[31mCrate:    [0m serde_json
[0m[0m[1m[31mVersion:  [0m 1.0.149
[0m[0m[1m[31mTitle:    [0m Parsing Value from untrusted input can overflow stack
[0m[0m[1m[31mDate:     [0m 2026-12-06
[0m[0m[1m[31mID:       [0m RUSTSEC-2026-0650
[0m[0m[1m[31mURL:      [0m https://rustsec.org/advisories/RUSTSEC-2026-0650
[0m[0m[1m[31mSolution: [0m Upgrade to >=1.0.157

[0m[0m[1m[31mCrate:    [0m url
[0m[0m[1m[31mVersion:  [0m 2.5.8
[0m[0m[1m[31mTitle:    [0m Stack overflow in `Url::origin()` on nested `blob:` URLs
[0m[0m[1m[31mDate:     [0m 2026-11-20
[0m[0m[1m[31mID:       [0m RUSTSEC-2026-0592
[0m[0m[1m[31mURL:      [0m https://rustsec.org/advisories/RUSTSEC-2026-0592
[0m[0m[1m[31mSolution: [0m Upgrade to >=2.5.9

[0m[0m[1m[31mCrate:    [0m zip
[0m[0m[1m[31mVersion:  [0m 2.3.0
[0m[0m[1m[31mTitle:    [0m zip: `ZipArchive::extract` aborts the process on a symlink entry with a large declared size
[0m[0m[1m[31mDate:     [0m 2026-10-22
[0m[0m[1m[31mID:       [0m RUSTSEC-2026-0429
[0m[0m[1m[31mURL:      [0m https://rustsec.org/advisories/RUSTSEC-2026-0429
[0m[0m[1m[31mSeverity: [0m 7.5 (high)
[0m[0m[1m[31mSolution: [0m Upgrade to >=9.0.0

[0m[0m[1m[31mCrate:    [0m zip
[0m[0m[1m[31mVersion:  [0m 2.3.0
[0m[0m[1m[31mTitle:    [0m AES entries returned without checking their authentication code when the data ends early or is empty
[0m[0m[1m[31mDate:     [0m 2026-10-22
[0m[0m[1m[31mID:       [0m RUSTSEC-2026-0545
[0m[0m[1m[31mURL:      [0m https://rustsec.org/advisories/RUSTSEC-2026-0545
[0m[0m[1m[31mSeverity: [0m 6.5 (medium)
[0m[0m[1m[31mSolution: [0m Upgrade to >=9.0.0

[0m[0m[1m[31mCrate:    [0m zip
[0m[0m[1m[31mVersion:  [0m 2.3.0
[0m[0m[1m[31mTitle:    [0m `ZipStreamReader` extracts entries under local-header names that can differ from the central directory
[0m[0m[1m[31mDate:     [0m 2026-10-17
[0m[0m[1m[31mID:       [0m RUSTSEC-2026-0548
[0m[0m[1m[31mURL:      [0m https://rustsec.org/advisories/RUSTSEC-2026-0548
[0m[0m[1m[31mSolution: [0m Upgrade to >=9.0.5

[0m[0m[1m[31mCrate:    [0m zip
[0m[0m[1m[31mVersion:  [0m 2.3.0
[0m[0m[1m[31mTitle:    [0m ZipStreamReader::extract() and ZipArchive::extract() apply Unix permissions through symlinks without confining the target
[0m[0m[1m[31mDate:     [0m 2026-10-10
[0m[0m[1m[31mID:       [0m RUSTSEC-2026-0369
[0m[0m[1m[31mURL:      [0m https://rustsec.org/advisories/RUSTSEC-2026-0369
[0m[0m[1m[31mSeverity: [0m 9.1 (critical)
[0m[0m[1m[31mSolution: [0m Upgrade to >=9.0.0

[0m[0m[1m[31mCrate:    [0m zip
[0m[0m[1m[31mVersion:  [0m 2.3.0
[0m[0m[1m[31mTitle:    [0m zip: `ZipArchive::extract` creates symbolic links whose attacker-controlled targets are outside the destination directory
[0m[0m[1m[31mDate:     [0m 2026-10-09
[0m[0m[1m[31mID:       [0m RUSTSEC-2026-0368
[0m[0m[1m[31mURL:      [0m https://rustsec.org/advisories/RUSTSEC-2026-0368
[0m[0m[1m[31mSolution: [0m Upgrade to >=9.0.0

[0m[0m[1m[31mCrate:    [0m zip
[0m[0m[1m[31mVersion:  [0m 2.3.0
[0m[0m[1m[31mTitle:    [0m  Insecure Preservation of SUID/SGID Bits during ZIP Extraction Leading to Potential Privilege Escalation
[0m[0m[1m[31mDate:     [0m 2026-10-09
[0m[0m[1m[31mID:       [0m RUSTSEC-2026-0367
[0m[0m[1m[31mURL:      [0m https://rustsec.org/advisories/RUSTSEC-2026-0367
[0m[0m[1m[31mSeverity: [0m 7.3 (high)
[0m[0m[1m[31mSolution: [0m Upgrade to >=9.0.0

[0m[0m[1m[33mCrate:    [0m chrono
[0m[0m[1m[33mVersion:  [0m 0.4.44
[0m[0m[1m[33mWarning:  [0m unmaintained
[0m[0m[1m[33mTitle:    [0m chrono is unmaintained
[0m[0m[1m[33mDate:     [0m 2026-09-14
[0m[0m[1m[33mID:       [0m RUSTSEC-2026-0543
[0m[0m[1m[33mURL:      [0m https://rustsec.org/advisories/RUSTSEC-2026-0543

[0m[0m[1m[33mCrate:    [0m humantime
[0m[0m[1m[33mVersion:  [0m 2.3.0
[0m[0m[1m[33mWarning:  [0m unmaintained
[0m[0m[1m[33mTitle:    [0m humantime is unmaintained
[0m[0m[1m[33mDate:     [0m 2026-09-14
[0m[0m[1m[33mID:       [0m RUSTSEC-2026-0542
[0m[0m[1m[33mURL:      [0m https://rustsec.org/advisories/RUSTSEC-2026-0542

[0m[0m[1m[33mCrate:    [0m instant
[0m[0m[1m[33mVersion:  [0m 0.1.13
[0m[0m[1m[33mWarning:  [0m unmaintained
[0m[0m[1m[33mTitle:    [0m `instant` is unmaintained
[0m[0m[1m[33mDate:     [0m 2024-09-01
[0m[0m[1m[33mID:       [0m RUSTSEC-2024-0384
[0m[0m[1m[33mURL:      [0m https://rustsec.org/advisories/RUSTSEC-2024-0384

[0m[0m[1m[33mCrate:    [0m libsecp256k1
[0m[0m[1m[33mVersion:  [0m 0.7.2
[0m[0m[1m[33mWarning:  [0m unmaintained
[0m[0m[1m[33mTitle:    [0m libsecp256k1 is unmaintained
[0m[0m[1m[33mDate:     [0m 2025-01-14
[0m[0m[1m[33mID:       [0m RUSTSEC-2025-0161
[0m[0m[1m[33mURL:      [0m https://rustsec.org/advisories/RUSTSEC-2025-0161

[0m[0m[1m[33mCrate:    [0m parity-wasm
[0m[0m[1m[33mVersion:  [0m 0.45.0
[0m[0m[1m[33mWarning:  [0m unmaintained
[0m[0m[1m[33mTitle:    [0m Crate `parity-wasm` deprecated by the author
[0m[0m[1m[33mDate:     [0m 2022-10-01
[0m[0m[1m[33mID:       [0m RUSTSEC-2022-0061
[0m[0m[1m[33mURL:      [0m https://rustsec.org/advisories/RUSTSEC-2022-0061

[0m[0m[1m[33mCrate:    [0m paste
[0m[0m[1m[33mVersion:  [0m 1.0.15
[0m[0m[1m[33mWarning:  [0m unmaintained
[0m[0m[1m[33mTitle:    [0m paste - no longer maintained
[0m[0m[1m[33mDate:     [0m 2024-10-07
[0m[0m[1m[33mID:       [0m RUSTSEC-2024-0436
[0m[0m[1m[33mURL:      [0m https://rustsec.org/advisories/RUSTSEC-2024-0436

[0m[0m[1m[33mCrate:    [0m rustls-pemfile
[0m[0m[1m[33mVersion:  [0m 1.0.4
[0m[0m[1m[33mWarning:  [0m unmaintained
[0m[0m[1m[33mTitle:    [0m rustls-pemfile is unmaintained
[0m[0m[1m[33mDate:     [0m 2025-11-28
[0m[0m[1m[33mID:       [0m RUSTSEC-2025-0134
[0m[0m[1m[33mURL:      [0m https://rustsec.org/advisories/RUSTSEC-2025-0134

[0m[0m[1m[33mCrate:    [0m rustls-pemfile
[0m[0m[1m[33mVersion:  [0m 2.2.0
[0m[0m[1m[33mWarning:  [0m unmaintained
[0m[0m[1m[33mTitle:    [0m rustls-pemfile is unmaintained
[0m[0m[1m[33mDate:     [0m 2025-11-28
[0m[0m[1m[33mID:       [0m RUSTSEC-2025-0134
[0m[0m[1m[33mURL:      [0m https://rustsec.org/advisories/RUSTSEC-2025-0134

[0m[0m[1m[33mCrate:    [0m term_size
[0m[0m[1m[33mVersion:  [0m 0.3.2
[0m[0m[1m[33mWarning:  [0m unmaintained
[0m[0m[1m[33mTitle:    [0m `term_size` is unmaintained; use `terminal_size` instead
[0m[0m[1m[33mDate:     [0m 2020-11-03
[0m[0m[1m[33mID:       [0m RUSTSEC-2020-0163
[0m[0m[1m[33mURL:      [0m https://rustsec.org/advisories/RUSTSEC-2020-0163

[0m[0m[1m[33mCrate:    [0m anyhow
[0m[0m[1m[33mVersion:  [0m 1.0.102
[0m[0m[1m[33mWarning:  [0m unsound
[0m[0m[1m[33mTitle:    [0m Unsoundness in `Error::downcast_mut()`
[0m[0m[1m[33mDate:     [0m 2026-06-25
[0m[0m[1m[33mID:       [0m RUSTSEC-2026-0190
[0m[0m[1m[33mURL:      [0m https://rustsec.org/advisories/RUSTSEC-2026-0190

[0m[0m[1m[33mCrate:    [0m cxx
[0m[0m[1m[33mVersion:  [0m 1.0.194
[0m[0m[1m[33mWarning:  [0m unsound
[0m[0m[1m[33mTitle:    [0m `let_cxx_string!` uses uninitialized value due to exception safety violations
[0m[0m[1m[33mDate:     [0m 2026-07-05
[0m[0m[1m[33mID:       [0m RUSTSEC-2026-0202
[0m[0m[1m[33mURL:      [0m https://rustsec.org/advisories/RUSTSEC-2026-0202

[0m[0m[1m[33mCrate:    [0m event-listener
[0m[0m[1m[33mVersion:  [0m 5.4.1
[0m[0m[1m[33mWarning:  [0m unsound
[0m[0m[1m[33mTitle:    [0m `event-listener` allows `!Send` tags to cross thread boundaries via `StackSlot`
[0m[0m[1m[33mDate:     [0m 2026-07-13
[0m[0m[1m[33mID:       [0m RUSTSEC-2026-0221
[0m[0m[1m[33mURL:      [0m https://rustsec.org/advisories/RUSTSEC-2026-0221

[0m[0m[1m[33mCrate:    [0m lru
[0m[0m[1m[33mVersion:  [0m 0.12.5
[0m[0m[1m[33mWarning:  [0m unsound
[0m[0m[1m[33mTitle:    [0m `IterMut` violates Stacked Borrows by invalidating internal pointer
[0m[0m[1m[33mDate:     [0m 2026-01-07
[0m[0m[1m[33mID:       [0m RUSTSEC-2026-0002
[0m[0m[1m[33mURL:      [0m https://rustsec.org/advisories/RUSTSEC-2026-0002

[0m[0m[1m[33mCrate:    [0m lru
[0m[0m[1m[33mVersion:  [0m 0.12.5
[0m[0m[1m[33mWarning:  [0m unsound
[0m[0m[1m[33mTitle:    [0m Potential use-after-free due to lack of panic safety in `LruCache::pop()`
[0m[0m[1m[33mDate:     [0m 2026-05-12
[0m[0m[1m[33mID:       [0m RUSTSEC-2026-0253
[0m[0m[1m[33mURL:      [0m https://rustsec.org/advisories/RUSTSEC-2026-0253

[0m[0m[1m[33mCrate:    [0m rustix
[0m[0m[1m[33mVersion:  [0m 1.1.4
[0m[0m[1m[33mWarning:  [0m unsound
[0m[0m[1m[33mTitle:    [0m xattr functions mark unwritten bytes as initialized when given a zero-length buffer
[0m[0m[1m[33mDate:     [0m 2026-10-27
[0m[0m[1m[33mID:       [0m RUSTSEC-2026-0486
[0m[0m[1m[33mURL:      [0m https://rustsec.org/advisories/RUSTSEC-2026-0486

[0m[0m[1m[33mCrate:    [0m tokio
[0m[0m[1m[33mVersion:  [0m 1.52.1
[0m[0m[1m[33mWarning:  [0m unsound
[0m[0m[1m[33mTitle:    [0m `AsyncFd::new` and related constructors violate I/O safety
[0m[0m[1m[33mDate:     [0m 2026-10-13
[0m[0m[1m[33mID:       [0m RUSTSEC-2026-0386
[0m[0m[1m[33mURL:      [0m https://rustsec.org/advisories/RUSTSEC-2026-0386

[0m[0m[1m[33mCrate:    [0m async-executor
[0m[0m[1m[33mVersion:  [0m 1.14.0
[0m[0m[1m[33mWarning:  [0m yanked

[0m[0m[1m[33mCrate:    [0m pin-project-lite
[0m[0m[1m[33mVersion:  [0m 0.2.17
[0m[0m[1m[33mWarning:  [0m yanked

[0m[0m[1m[33mCrate:    [0m spin
[0m[0m[1m[33mVersion:  [0m 0.9.8
[0m[0m[1m[33mWarning:  [0m yanked

cargo-audit detected critical vulnerability markers
```
---
## 🧬 Mutation Gate: lending
```text
[33m WARN[0m Package "lending" not found in source tree
Found 0 mutants to test
[33m WARN[0m No mutants found under the active filters
```
## 🧬 Mutation Gate: bridge
```text
[33m WARN[0m Package "bridge" not found in source tree
Found 0 mutants to test
[33m WARN[0m No mutants found under the active filters
```
## 🧬 Mutation Gate: oracle
```text
Found 0 mutants to test
[33m WARN[0m No mutants found under the active filters
```
