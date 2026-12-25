import { afterAll, beforeEach, describe, expect, setSystemTime, test } from "bun:test";

import {
	AcmeClient,
	AcmeError,
	CertificateManager,
	generateKey,
	waitForTxtRecord,
	type CertificateStore,
	type StoredAccount,
	type StoredCertificate,
} from "../src/acme.ts";
import { toBase64Url } from "../src/encoding.ts";
import { FakeCa } from "./support/fake-ca.ts";
import { opensslAvailable, selfSigned } from "./support/openssl.ts";

class MemoryStore implements CertificateStore {
	certificate: StoredCertificate | null = null;
	account: StoredAccount | null = null;
	async loadCertificate() {
		return this.certificate;
	}
	async saveCertificate(certificate: StoredCertificate) {
		this.certificate = certificate;
	}
	async loadAccount() {
		return this.account;
	}
	async saveAccount(account: StoredAccount) {
		this.account = account;
	}
}

const ca = new FakeCa();
afterAll(() => ca.stop());

beforeEach(() => {
	ca.rejectNonces = 0;
	ca.externalAccountRequired = false;
	ca.eabKeys = {};
	ca.renewalInfo = null;
	ca.requests.length = 0;
});

async function newClient(keyType: Parameters<typeof generateKey>[0] = "P-256") {
	const accountKey = await generateKey(keyType);
	return { accountKey, client: new AcmeClient({ directoryUrl: ca.directoryUrl, accountKey }) };
}

describe("accounts", () => {
	test("creates accounts with every key type, signs with the key and then with the account URL", async () => {
		for (const type of ["P-256", "P-384", "RSA-2048"] as const) {
			const { client } = await newClient(type);
			const account = await client.createAccount({ termsOfServiceAgreed: true, contact: ["admin@example.com", "mailto:ops@example.com"] });
			expect(account).toEqual({ url: client.accountUrl as string, status: "valid", contact: ["mailto:admin@example.com", "mailto:ops@example.com"] });

			await client.updateAccount(["new@example.com"]);
			const [create, update] = ca.requests.slice(-2);
			expect(create?.header.jwk).toBeDefined();
			expect(create?.header.kid).toBeUndefined();
			expect(create?.header.alg).toBe(type === "P-384" ? "ES384" : type === "P-256" ? "ES256" : "RS256");
			expect(update?.header.kid).toBe(account.url);
			expect(update?.header.jwk).toBeUndefined();
		}
	});

	test("needs agreement to the terms and refuses to sign with no account", async () => {
		const { client } = await newClient();
		await expect(client.createAccount({ termsOfServiceAgreed: false })).rejects.toThrow("termsOfServiceAgreed");
		await expect(client.updateAccount([])).rejects.toThrow("No account yet");
		await expect(client.issue({ identifiers: ["example.com"], setChallenge: () => undefined })).rejects.toThrow("No account yet");
	});

	test("finds an existing account and reports a missing one with its code", async () => {
		const { client, accountKey } = await newClient();
		const missing = await client.findAccount().catch((error: unknown) => error);
		expect(missing).toBeInstanceOf(AcmeError);
		expect((missing as AcmeError).code).toBe("accountDoesNotExist");
		expect((missing as AcmeError).status).toBe(400);

		const created = await client.createAccount({ termsOfServiceAgreed: true });
		const again = new AcmeClient({ directoryUrl: ca.directoryUrl, accountKey });
		expect((await again.findAccount()).url).toBe(created.url);
		expect(again.accountUrl).toBe(created.url);
		expect(ca.requests.at(-1)?.payload).toEqual({ onlyReturnExisting: true });
	});

	test("uses a stored account URL without asking for it", async () => {
		const { client, accountKey } = await newClient();
		const { url } = await client.createAccount({ termsOfServiceAgreed: true });
		const stored = new AcmeClient({ directoryUrl: ca.directoryUrl, accountKey, accountUrl: url });
		expect((await stored.updateAccount([])).contact).toEqual([]);
	});

	test("deactivates the account", async () => {
		const { client } = await newClient();
		await client.createAccount({ termsOfServiceAgreed: true });
		expect((await client.deactivateAccount()).status).toBe("deactivated");
	});

	test("binds external accounts with HMAC and refuses to start without the binding when it is required", async () => {
		ca.externalAccountRequired = true;
		ca.eabKeys = { "kid-1": toBase64Url(crypto.getRandomValues(new Uint8Array(32))) };

		const { client } = await newClient();
		await expect(client.createAccount({ termsOfServiceAgreed: true })).rejects.toThrow("External Account Binding");

		const wrong = await client
			.createAccount({ termsOfServiceAgreed: true, externalAccountBinding: { keyId: "kid-1", hmacKey: toBase64Url(new Uint8Array(32)) } })
			.catch((error: unknown) => error);
		expect((wrong as AcmeError).code).toBe("unauthorized");

		const account = await client.createAccount({
			termsOfServiceAgreed: true,
			externalAccountBinding: { keyId: "kid-1", hmacKey: ca.eabKeys["kid-1"] as string },
		});
		expect(account.status).toBe("valid");
	});

	test("rolls the account over to a new key and keeps working with it", async () => {
		const { client, accountKey } = await newClient();
		const { url } = await client.createAccount({ termsOfServiceAgreed: true });
		const newKey = await generateKey("P-384");
		await client.changeAccountKey(newKey);
		await client.updateAccount(["after@example.com"]);
		expect(ca.requests.at(-1)?.header.alg).toBe("ES384");

		const old = new AcmeClient({ directoryUrl: ca.directoryUrl, accountKey, accountUrl: url });
		await expect(old.updateAccount([])).rejects.toThrow("Bad signature");
		const renewed = new AcmeClient({ directoryUrl: ca.directoryUrl, accountKey: newKey });
		expect((await renewed.findAccount()).url).toBe(url);
	});

	test("keeps ML-DSA-44 keys to certificates", async () => {
		const mlDsa = await generateKey("ML-DSA-44");
		const signedWith = new AcmeClient({ directoryUrl: "https://127.0.0.1:1/directory", accountKey: mlDsa });
		await expect(signedWith.createAccount({ termsOfServiceAgreed: true })).rejects.toThrow("for certificates only");
		await expect(signedWith.findAccount()).rejects.toThrow("for certificates only");

		const { client } = await newClient();
		await client.createAccount({ termsOfServiceAgreed: true });
		await expect(client.changeAccountKey(mlDsa)).rejects.toThrow("for certificates only");
		await client.updateAccount(["still@example.com"]);
		expect(ca.requests.at(-1)?.header.alg).toBe("ES256");

		const before = ca.requests.length;
		await expect(
			client.revokeCertificate(await selfSigned({ key: mlDsa, subject: "CN = example.com", altNames: "DNS:example.com", digest: false }), {
				privateKey: mlDsa,
			}),
		).rejects.toThrow("for certificates only");
		expect(ca.requests.length).toBe(before);
	});
});

describe("requests", () => {
	test("retries with a fresh nonce when the certificate authority rejects one", async () => {
		const { client } = await newClient();
		ca.rejectNonces = 3;
		await client.createAccount({ termsOfServiceAgreed: true });
		expect(ca.rejectNonces).toBe(0);
	});

	test("gives up after repeated nonce rejections", async () => {
		const { client } = await newClient();
		ca.rejectNonces = 50;
		const error = await client.createAccount({ termsOfServiceAgreed: true }).catch((caught: unknown) => caught);
		expect((error as AcmeError).code).toBe("badNonce");
	});

	test("reports problems with their type, subproblems and retry time", async () => {
		const { client } = await newClient();
		await client.createAccount({ termsOfServiceAgreed: true });
		ca.failNext("/new-order", {
			status: 429,
			problem: {
				type: "urn:ietf:params:acme:error:rateLimited",
				detail: "Too many certificates",
				subproblems: [{ type: "urn:ietf:params:acme:error:rejectedIdentifier", detail: "Blocked", identifier: { type: "dns", value: "example.com" } }],
			},
			headers: { "Retry-After": "120" },
		});

		const error = (await client.issue({ identifiers: ["example.com"], setChallenge: () => undefined }).catch((caught: unknown) => caught)) as AcmeError;
		expect(error).toBeInstanceOf(AcmeError);
		expect(error.message).toBe("Too many certificates");
		expect(error.code).toBe("rateLimited");
		expect(error.status).toBe(429);
		expect(error.subproblems[0]?.identifier?.value).toBe("example.com");
		expect((error.retryAfter?.valueOf() ?? 0) - Date.now()).toBeGreaterThan(100_000);
	});

	test("checks options before any order is made", async () => {
		const { client } = await newClient();
		await client.createAccount({ termsOfServiceAgreed: true });
		const count = ca.requests.length;
		await expect(client.issue({ identifiers: ["*.example.com"], setChallenge: () => undefined })).rejects.toThrow("dns-01");
		await expect(client.issue({ identifiers: ["192.0.2.1"], challengeTypes: ["dns-01"], setChallenge: () => undefined })).rejects.toThrow("http-01");
		await expect(client.issue({ identifiers: ["example.com"], profile: "missing", setChallenge: () => undefined })).rejects.toThrow(
			"Available: classic, shortlived",
		);
		await expect(client.issue({ identifiers: ["exa mple.com"], setChallenge: () => undefined })).rejects.toThrow("host name");
		expect(ca.requests.length).toBe(count);
	});

	test("sends a User-Agent and refuses a broken directory", async () => {
		const seen: string[] = [];
		const client = new AcmeClient({
			directoryUrl: ca.directoryUrl,
			accountKey: await generateKey(),
			userAgent: "BurrowGate/1.0",
			fetch: (input, init) => {
				seen.push(new Headers(init.headers).get("user-agent") ?? "");
				return fetch(input, init);
			},
		});
		await client.directory();
		expect(seen).toEqual(["BurrowGate/1.0 rabbit-company-acme"]);

		const broken = new AcmeClient({ directoryUrl: `${ca.url}/nonce`, accountKey: await generateKey() });
		await expect(broken.directory()).rejects.toThrow();
	});
});

describe.skipIf(!opensslAvailable)("renewal information and revocation", () => {
	test("reads the suggested window and picks a time inside it", async () => {
		const { client } = await newClient();
		const certificate = await selfSigned({ key: await generateKey(), subject: "CN = example.com", altNames: "DNS:example.com" });
		const start = new Date(Date.now() + 86_400_000);
		const end = new Date(Date.now() + 2 * 86_400_000);
		ca.renewalInfo = {
			status: 200,
			body: { suggestedWindow: { start: start.toISOString(), end: end.toISOString() }, explanationURL: "https://example.com/why" },
			headers: { "Retry-After": "3600" },
		};

		const info = await client.renewalInfo(certificate);
		expect(info?.start.valueOf()).toBe(start.valueOf());
		expect(info?.end.valueOf()).toBe(end.valueOf());
		expect(info?.renewAt.valueOf()).toBeGreaterThanOrEqual(start.valueOf());
		expect(info?.renewAt.valueOf()).toBeLessThanOrEqual(end.valueOf());
		expect(info?.explanationUrl).toBe("https://example.com/why");
		expect(Math.round(((info?.retryAfter.valueOf() ?? 0) - Date.now()) / 60_000)).toBe(60);

		ca.renewalInfo = { status: 200, body: { suggestedWindow: { start: new Date(0).toISOString(), end: new Date(1000).toISOString() } } };
		const late = await client.renewalInfo(certificate);
		expect(Math.abs((late?.renewAt.valueOf() ?? 0) - Date.now())).toBeLessThan(5000);
		expect(Math.round(((late?.retryAfter.valueOf() ?? 0) - Date.now()) / 3_600_000)).toBe(6);

		ca.renewalInfo = { status: 200, body: { suggestedWindow: { start: "nope" } } };
		await expect(client.renewalInfo(certificate)).rejects.toThrow("no valid window");

		const noAki = await selfSigned({ key: await generateKey(), subject: "CN = x", altNames: "DNS:example.com", authorityKeyId: false });
		expect(await client.renewalInfo(noAki)).toBeNull();
	});

	test("revokes with the account key or with the certificate key", async () => {
		const { client } = await newClient();
		await client.createAccount({ termsOfServiceAgreed: true });
		const key = await generateKey();
		const certificate = await selfSigned({ key, subject: "CN = example.com", altNames: "DNS:example.com" });

		await client.revokeCertificate(certificate, { reason: 4 });
		expect(ca.requests.at(-1)?.header.kid).toBe(client.accountUrl);
		expect(ca.requests.at(-1)?.payload.reason).toBe(4);

		const anonymous = new AcmeClient({ directoryUrl: ca.directoryUrl, accountKey: await generateKey() });
		await anonymous.revokeCertificate(certificate, { privateKey: key, reason: 1 });
		const request = ca.requests.at(-1);
		expect(request?.header.kid).toBeUndefined();
		expect(request?.header.jwk?.kty).toBe("EC");
		expect(request?.payload.certificate).toMatch(/^[A-Za-z0-9_-]+$/);
	});
});

describe("resilience", () => {
	test("repeats safe requests after a server error or a dropped connection", async () => {
		let dropped = false;
		const client = new AcmeClient({
			directoryUrl: ca.directoryUrl,
			accountKey: await generateKey(),
			fetch: (input, init) => {
				if (!dropped && input.endsWith("/nonce")) {
					dropped = true;
					return Promise.reject(new TypeError("socket hang up"));
				}
				return fetch(input, init);
			},
		});
		ca.failHttp("/dir", 503);
		const before = ca.hits.get("/dir") ?? 0;
		await client.createAccount({ termsOfServiceAgreed: true });
		expect((ca.hits.get("/dir") ?? 0) - before).toBe(2);
		expect(dropped).toBe(true);
	}, 15_000);

	test("never repeats a request that changes something", async () => {
		const { client } = await newClient();
		await client.createAccount({ termsOfServiceAgreed: true });
		ca.failHttp("/new-order", 503);
		const before = ca.hits.get("/new-order") ?? 0;
		const error = (await client.issue({ identifiers: ["example.com"], setChallenge: () => undefined }).catch((caught: unknown) => caught)) as AcmeError;
		expect(error.status).toBe(503);
		expect((ca.hits.get("/new-order") ?? 0) - before).toBe(1);
	});

	test("gives up on a request that gets no answer", async () => {
		const client = new AcmeClient({ directoryUrl: ca.directoryUrl, accountKey: await generateKey(), requestTimeout: 300 });
		await client.createAccount({ termsOfServiceAgreed: true });
		ca.hang.add("/new-order");
		try {
			const started = Date.now();
			const error = (await client.issue({ identifiers: ["example.com"], setChallenge: () => undefined }).catch((caught: unknown) => caught)) as AcmeError;
			expect(error).toBeInstanceOf(AcmeError);
			expect(error.code).toBe("requestTimeout");
			expect(error.message).toContain("did not answer within");
			expect(Date.now() - started).toBeLessThan(2000);
		} finally {
			ca.hang.delete("/new-order");
		}

		const unreachable = new AcmeClient({ directoryUrl: "http://127.0.0.1:9/dir", accountKey: await generateKey() });
		const network = (await unreachable.directory().catch((caught: unknown) => caught)) as AcmeError;
		expect(network.code).toBe("network");
	}, 15_000);

	test("loads the directory again after a day and keeps the old copy when that fails", async () => {
		const { client } = await newClient();
		const start = Date.now();
		const before = ca.hits.get("/dir") ?? 0;
		try {
			await client.directory();
			await client.directory();
			expect((ca.hits.get("/dir") ?? 0) - before).toBe(1);

			setSystemTime(new Date(start + 25 * 3_600_000));
			await client.directory();
			expect((ca.hits.get("/dir") ?? 0) - before).toBe(2);

			setSystemTime(new Date(start + 50 * 3_600_000));
			ca.failHttp("/dir", 404);
			expect((await client.directory()).newOrder).toBe(`${ca.url}/new-order`);
			expect((ca.hits.get("/dir") ?? 0) - before).toBe(3);
			await client.directory();
			expect((ca.hits.get("/dir") ?? 0) - before).toBe(4);
		} finally {
			setSystemTime();
		}
	});

	test("refuses plain http except on this machine", async () => {
		const accountKey = await generateKey();
		expect(() => new AcmeClient({ directoryUrl: "http://acme.example.com/dir", accountKey })).toThrow("must use https");
		expect(() => new AcmeClient({ directoryUrl: "not a url", accountKey })).toThrow("not a valid URL");
		for (const url of ["http://localhost:14000/dir", "http://127.0.0.2/dir", "http://[::1]:14000/dir", "https://acme.example.com/dir"]) {
			expect(() => new AcmeClient({ directoryUrl: url, accountKey })).not.toThrow();
		}
		expect(
			() =>
				new CertificateManager({
					identifiers: ["example.com"],
					directoryUrl: "http://acme.example.com/dir",
					termsOfServiceAgreed: true,
					store: new MemoryStore(),
					setChallenge: () => undefined,
					onCertificate: () => undefined,
				}),
		).toThrow("must use https");
		await expect(waitForTxtRecord("name", "value", { resolvers: ["http://dns.example.com/dns-query"] })).rejects.toThrow("must use https");
	});
});

describe("certificate manager", () => {
	const manager = (store: MemoryStore, errors: { error: unknown; retryAt: Date }[], extra: { reuseKey?: boolean } = {}) =>
		new CertificateManager({
			identifiers: ["example.com"],
			directoryUrl: ca.directoryUrl,
			termsOfServiceAgreed: true,
			store,
			setChallenge: () => undefined,
			onCertificate: () => undefined,
			onError: (error, retryAt) => errors.push({ error, retryAt }),
			...extra,
		});

	const waitFor = async (condition: () => boolean) => {
		for (let i = 0; i < 100 && !condition(); i++) await Bun.sleep(20);
		expect(condition()).toBe(true);
	};

	test("waits as long as the certificate authority asks after a rate limit", async () => {
		const store = new MemoryStore();
		const errors: { error: unknown; retryAt: Date }[] = [];
		ca.failNext("/new-order", {
			status: 429,
			problem: { type: "urn:ietf:params:acme:error:rateLimited", detail: "Too many new orders" },
			headers: { "Retry-After": "7200" },
		});
		const managed = manager(store, errors);
		await managed.start();
		await waitFor(() => errors.length === 1);
		managed.stop();

		expect((errors[0]?.error as AcmeError).code).toBe("rateLimited");
		expect((errors[0]?.retryAt.valueOf() ?? 0) - Date.now()).toBeGreaterThan(7_100_000);
		expect(managed.status.state).toBe("failed");
		expect(store.account?.url).toStartWith(`${ca.url}/acct/`);
	});

	test.skipIf(!opensslAvailable)("stops instead of switching keys when the stored key does not belong to the stored certificate", async () => {
		const store = new MemoryStore();
		const certificate = await selfSigned({ key: await generateKey(), subject: "CN = old.example.com", altNames: "DNS:old.example.com" });
		store.certificate = { certificate, privateKey: await generateKey() };
		const orders = ca.hits.get("/new-order") ?? 0;
		const errors: { error: unknown; retryAt: Date }[] = [];
		const managed = manager(store, errors, { reuseKey: true });
		await managed.start();
		await waitFor(() => errors.length === 1);
		managed.stop();

		expect((errors[0]?.error as Error).message).toContain("does not belong to the stored certificate");
		expect(managed.status.state).toBe("failed");
		expect(store.account).toBeNull();
		expect(ca.hits.get("/new-order") ?? 0).toBe(orders);
		expect(store.certificate.certificate).toBe(certificate);
	});

	test("creates a new account when the stored one no longer exists", async () => {
		const store = new MemoryStore();
		const lost = `${ca.url}/acct/999999`;
		store.account = { directoryUrl: ca.directoryUrl, key: await generateKey(), url: lost };
		const errors: { error: unknown; retryAt: Date }[] = [];
		const managed = manager(store, errors);
		await managed.start();
		await waitFor(() => errors.length === 1);
		expect((errors[0]?.error as AcmeError).code).toBe("accountDoesNotExist");

		managed.retry();
		await waitFor(() => errors.length === 2);
		managed.stop();
		expect(store.account?.url).not.toBe(lost);
		expect(store.account?.url).toStartWith(`${ca.url}/acct/`);
		expect(ca.accounts.has(store.account?.url as string)).toBe(true);
	});
});
