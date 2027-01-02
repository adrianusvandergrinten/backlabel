# backlabel identity

This module separates identity assessment, isolated tests and structural validation from permanent trust establishment. Review the repository revision before executing. Run as a non-root user from the repository root:

```bash
bash identity/inspect.sh
bash identity/test.sh
python3 -B identity/validate.py instance /path/to/instance.json
```

The test operation requires human authorization for disposable temporary artifacts. It creates two disposable unencrypted keys in a private temporary directory and removes that directory on normal exit. Abrupt termination may leave disposable artifacts. No production trust or permanent key is used. Do not run with sudo.

The validator supports instance, execution, authorization, verification, identity and identity-registry records. It uses Draft 2020-12, local schema references and UUID/date-time format checking, rejects duplicate JSON members and non-standard constants, and does not print record contents. Exit 0 means structural conformance only; nonzero means failure. Semantic bindings, signature checks, authorization, revocation, replay protection and trust transactions are not implemented by this validator.

## Reference capability assessment

Human-reported terminal output confirms Bash 5.3.20, jq 1.8.2, Python 3.14.10, OpenSSL 4.1.1, flock and uuidgen 2.42.4, sha256sum 9.12, and successful jsonschema import. OpenSSH 10.6p2 was previously assessed. No packages were installed. Exact jsonschema version and new module functional execution remain unverified. Missing capabilities require assessment, not automatic installation.

Permanent bootstrap and independent trust verification are not implemented. Do not create live trust configuration using these scripts.
