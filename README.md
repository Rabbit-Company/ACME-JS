# ACME-JS

Lightweight ACME client for Let's Encrypt and other certificate authorities, built on Web Crypto with no dependencies.

It runs in Bun, Node.js and Deno and implements RFC 8555 with HTTP and DNS validation, wildcard and IP address certificates, External Account Binding, certificate profiles and ACME Renewal Information (RFC 9773). Keys can be P-256, P-384, RSA or post-quantum ML-DSA-44 for certificates. Certificates are read with a small built-in DER parser, so no OpenSSL or X.509 library is needed.

## Installation

```bash
bun add @rabbit-company/acme
```

## Account

```ts
import { AcmeClient, directories, generateKey } from "@rabbit-company/acme";

const accountKey = await generateKey();
const client = new AcmeClient({ directoryUrl: directories.letsEncrypt.staging, accountKey });
await client.createAccount({ termsOfServiceAgreed: true });

// Store accountKey and client.accountUrl. Next time:
const again = new AcmeClient({ directoryUrl: directories.letsEncrypt.staging, accountKey, accountUrl: storedAccountUrl });
```

Use the staging directory while testing. `findAccount` looks up the account of a key, `updateAccount` replaces its contacts, `changeAccountKey` moves it to a new key and `deactivateAccount` closes it for good.

## HTTP validation

Serve each key authorization as plain text at `/.well-known/acme-challenge/<token>` on port 80.

```ts
const challenges = new Map<string, string>();

const { certificate, privateKey } = await client.issue({
	identifiers: ["example.com", "www.example.com"],
	setChallenge: (challenge) => {
		if (challenge.type === "http-01") challenges.set(challenge.token, challenge.keyAuthorization);
	},
	clearChallenge: (challenge) => {
		if (challenge.type === "http-01") challenges.delete(challenge.token);
	},
});
```

`certificate` is the PEM chain, leaf first, and `privateKey` is a new P-256 key in PEM form. Pass `keyType: "P-384"` or `"RSA-2048"` for another type, or `privateKey` to reuse an existing key, for example to keep a DANE TLSA record valid. IP addresses work the same way when the certificate authority issues for them. At Let's Encrypt they need `profile: "shortlived"`.

## DNS validation

Publish a TXT record called `challenge.name` with the text `challenge.value`. Wildcards always use DNS validation.

```ts
await client.issue({
	identifiers: ["example.com", "*.example.com"],
	challengeTypes: ["dns-01"],
	setChallenge: async (challenge) => {
		if (challenge.type === "dns-01") await dns.createTxt(challenge.name, challenge.value);
	},
	clearChallenge: async (challenge) => {
		if (challenge.type === "dns-01") await dns.deleteTxt(challenge.name, challenge.value);
	},
});
```

`checkDns: true` waits until Cloudflare and Google both see every TXT record over DNS-over-HTTPS before the certificate authority is asked to check them, which avoids most failed validations. Pass `checkDns: { resolvers: [...] }` for other DNS-over-HTTPS resolvers, or `resolveTxt` to ask the authoritative name servers directly where `node:dns` is available:

```ts
import { Resolver } from "node:dns/promises";

const resolver = new Resolver();
resolver.setServers(["198.51.100.53"]);

await client.issue({
	identifiers: ["*.example.com"],
	challengeTypes: ["dns-01"],
	checkDns: { resolveTxt: async (name) => (await resolver.resolveTxt(name).catch(() => [])).map((parts) => parts.join("")) },
	...callbacks,
});
```

`waitForTxtRecord(name, value, options)` does the same check on its own.

Every challenge is set before the certificate authority checks any of them, so a wildcard and its base name can keep two TXT records under the same name. `challengeTypes: ["dns-01", "http-01"]` tries DNS first and falls back to HTTP for names where DNS cannot be used.

## Renewal

```ts
import { certificateInfo, needsRenewal } from "@rabbit-company/acme";

const info = certificateInfo(certificate);
const window = await client.renewalInfo(certificate);

if (window ? window.renewAt <= new Date() : needsRenewal(info, ["example.com", "www.example.com"])) {
	await client.issue({ identifiers: ["example.com", "www.example.com"], replaces: certificate, ...callbacks });
}
```

`renewalInfo` asks the certificate authority when to renew and returns null when it does not support ACME Renewal Information. Let's Encrypt moves the window earlier when a certificate has to be revoked, so check it daily. `needsRenewal` works without the certificate authority: it renews when less than a third of the lifetime is left, at most 30 days before expiry, or when the names changed. `replaces` tells the certificate authority which certificate the new one replaces.

## Certificate manager

`CertificateManager` keeps one certificate valid on its own. It issues the certificate when it is missing, no longer covers the identifiers or does not match its key, renews it at the time ACME Renewal Information suggests (or a third of the lifetime before expiry), links each renewal with `replaces` and retries failures after 5 minutes, 15 minutes, 1 hour, 3 hours and then every 6 hours.

```ts
import { CertificateManager, directories } from "@rabbit-company/acme";

const manager = new CertificateManager({
	identifiers: ["mail.example.com"],
	directoryUrl: directories.letsEncrypt.production,
	termsOfServiceAgreed: true,
	store: {
		loadAccount: () => db.get("acme-account"),
		saveAccount: (account) => db.set("acme-account", account),
		loadCertificate: () => db.get("certificate"),
		saveCertificate: (certificate) => db.set("certificate", certificate),
	},
	...callbacks,
	onCertificate: ({ certificate, privateKey }) => server.setCertificate(certificate, privateKey),
	log: console.log,
});

await manager.start();
```

`start` activates a stored certificate that is still valid right away and checks the rest in the background. `status` tells the state, expiry, renewal time, last error and next check. `renewNow` renews at once and `retry` checks again without waiting for the retry delay. Timers do not keep the process alive.

`beforeActivate` runs before a new certificate is used, for example to publish a DANE TLSA record for its key, and keeps the old certificate when it throws. When the store also has `loadPendingCertificate`, `savePendingCertificate` and `clearPendingCertificate`, a certificate issued just before a restart is finished after it instead of being ordered again. `afterActivate` runs afterwards, for example to remove the old record, `reuseKey` keeps the key across renewals, also after the certificate expired, and `reconcile` runs on every check that keeps the current certificate.

## Other certificate authorities

ZeroSSL and Google Trust Services need External Account Binding credentials from their websites.

```ts
const client = new AcmeClient({ directoryUrl: directories.zeroSsl.production, accountKey });
await client.createAccount({ termsOfServiceAgreed: true, externalAccountBinding: { keyId: "EAB KID", hmacKey: "EAB HMAC key" } });
```

`profile` picks a certificate profile, such as `tlsserver` or `shortlived` at Let's Encrypt. The available profiles are in `(await client.directory()).meta.profiles`.

## Post-quantum certificates

`keyType: "ML-DSA-44"` creates a certificate key with the post-quantum ML-DSA-44 signature algorithm (FIPS 204). Let's Encrypt staging issues Merkle Tree Certificates for these keys with the `mtcshortlived` profile.

```ts
const client = new AcmeClient({ directoryUrl: directories.letsEncrypt.staging, accountKey });
await client.createAccount({ termsOfServiceAgreed: true });

const { certificate, privateKey } = await client.issue({
	identifiers: ["example.com"],
	profile: "mtcshortlived",
	keyType: "ML-DSA-44",
	setChallenge,
	clearChallenge,
});
```

ML-DSA-44 keys use Web Crypto, which has ML-DSA in Node.js 24 and later, Deno and Bun. Node.js 24 prints an experimental warning the first time. Keys are written as PKCS#8 with only the 32 byte seed, and keys from OpenSSL that also hold the expanded key are read as well. They are for certificates only, the account key stays P-256, P-384 or RSA.

The profile is for testing. Merkle Tree Certificates are trusted only by Chrome Canary with its test root store, last 6 days, and have no revocation or renewal information yet. Renewals fall back to the expiry date.

## Errors

Refusals from the certificate authority throw an `AcmeError` with a `code` such as `rateLimited`, `unauthorized`, `rejectedIdentifier` or `timeout`, the HTTP `status`, the `subproblems` for single identifiers and `retryAfter` when the certificate authority says when to try again. A failed validation reads like `Validation of example.com failed: ...` with the reason the certificate authority gave. A request that gets no answer within `requestTimeout` (30 seconds by default) fails with `requestTimeout`, and one that cannot connect fails with `network`.

Rejected nonces are retried on their own. Requests that only read, such as the directory, nonces, order and authorization status, the certificate download and renewal information, are repeated up to three times after a dropped connection, a timeout or a server error, waiting 1, 2 and 4 seconds or as long as `Retry-After` asks, at most 30 seconds. Requests that change something, such as a new order or finalization, are never repeated, so an outage cannot create duplicate orders.

## Revocation

```ts
await client.revokeCertificate(certificate, { reason: 4 });
await client.revokeCertificate(certificate, { privateKey, reason: 1 });
```

The second form signs with the certificate's own key and works without the account that ordered it.

## Running in production

- Keep the account key and certificate keys private. Anyone with the account key can order and revoke certificates for the account. Store them encrypted where you can, and never log them.
- Test against the staging directory first. Let's Encrypt allows 5 failed validations per name per hour and 50 certificates per registered domain per week, and staging has much higher limits.
- Directory URLs and DNS-over-HTTPS resolvers must use https. Plain http is only accepted for `localhost` and loopback addresses, for local test certificate authorities.
- The directory is loaded again after a day, so a long running process picks up changes such as a new renewal information URL.
- `checkDns: true` sends the names of challenge records to Cloudflare and Google. Use `resolvers` or `resolveTxt` to keep them elsewhere.
- Run one `CertificateManager` per certificate. With several servers, let one of them manage the certificate and share it through the store, or make the store take a lock, so they do not order the same certificate at once.
- The manager waits as long as the certificate authority asks after a rate limit, and creates a new account by itself when the stored one no longer exists.
- Challenge callbacks only receive tokens in base64url and only names that were requested, so a token is safe to use as a file name and a TXT record never lands in a zone you did not ask for. International names must not contain URL characters such as `@`, `/` or `:`.
- Error messages can contain text from the certificate authority. Escape them before showing them in HTML.

## Testing

`bun test` runs the unit tests and the protocol tests against a small fake certificate authority. Set `PEBBLE_DIR` to a folder with the [Pebble](https://github.com/letsencrypt/pebble) and `pebble-challtestsrv` binaries and Pebble's `test/certs` folder to also issue real certificates against Pebble.
