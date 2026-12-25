# Changelog

## [1.0.1] - 2026-12-25

### Fixed

- `reuseKey` of `CertificateManager` keeps the key of the stored certificate also after it expired or when the identifiers changed, so a DANE TLSA record for the key stays valid. Issuance stops with an error when the stored key does not belong to the stored certificate, instead of switching to a new key.

## [1.0.0] - 2026-12-25

### Added

- `AcmeClient` with `createAccount`, `findAccount`, `updateAccount`, `changeAccountKey`, `deactivateAccount`, `issue`, `renewalInfo` and `revokeCertificate`.
- HTTP and DNS validation, wildcard certificates and IP address certificates (RFC 8738). Every challenge is set before any is checked, and every challenge is cleared afterwards.
- External Account Binding for ZeroSSL, Google Trust Services and other certificate authorities that need it.
- Certificate profiles and ACME Renewal Information (RFC 9773) with `replaces`.
- `CertificateManager`, which issues and renews one certificate on its own using renewal information, retries with backoff and supports two-phase activation for DANE through `beforeActivate`, `afterActivate` and pending certificates.
- `checkDns` for `issue` and `waitForTxtRecord`, which wait until DNS challenges are visible through DNS-over-HTTPS or a custom lookup before validation.
- P-256, P-384, RSA 2048, RSA 3072 and RSA 4096 keys. Keys are read from PKCS#8, SEC1 and PKCS#1 PEM or from JSON Web Keys.
- Post-quantum ML-DSA-44 certificate keys for Let's Encrypt's `mtcshortlived` profile, through Web Crypto in Node.js 24 and later, Deno and Bun. Seed only and OpenSSL keys with both the seed and the expanded key are read. ML-DSA-44 keys are refused for signing ACME requests.
- `certificateInfo`, `certificateCovers`, `certificateMatchesKey`, `needsRenewal`, `splitCertificates`, `createCsr`, `generateKey` and `jwkThumbprint`.
- `AcmeError` with the problem `code`, HTTP `status`, `subproblems` and `retryAfter`.
- A timeout for every request (`requestTimeout`, 30 seconds by default) and up to three retries with backoff for requests that only read. Requests that change something are never repeated.
- The directory is loaded again after a day and the old copy is kept when that fails.
- Directory URLs and DNS-over-HTTPS resolvers must use https, except on loopback addresses.
- The certificate manager follows `Retry-After` after rate limits and creates a new account when the stored one no longer exists.
- Challenge tokens must be base64url, authorizations must be for requested names, and the certificate key must differ from the account key.
- An order with `replaces` is sent again without it when the certificate authority refuses the link, for example for a certificate from another account or certificate authority.
- Strict DER parsing that refuses indefinite lengths, non-minimal lengths, truncated data and trailing bytes.
- Runs on Node.js 22 and later, Deno and Bun. ML-DSA-44 keys need Node.js 24 or later.
