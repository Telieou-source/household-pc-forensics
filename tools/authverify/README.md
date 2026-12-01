# authverify
Offline Authenticode check of PE files: computes the Authenticode digest, compares it with the signed digest, verifies the PKCS#7 signer with `openssl smime -verify -noverify` (no chain/revocation check), prints signer and signing time. Verdict VALID / INVALID / UNSIGNED.
`python3 -I authverify.py <pe_file> [...]` (needs `pefile` and `openssl`)
Used to clear antivirus false positives on vendor files; it does not establish trust in the certificate chain.
