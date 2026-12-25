import { afterAll, beforeAll, describe, expect, setSystemTime, test } from "bun:test";
import { Resolver } from "node:dns/promises";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
	AcmeClient,
	AcmeError,
	CertificateManager,
	certificateInfo,
	certificateMatchesKey,
	generateKey,
	needsRenewal,
	splitCertificates,
	type CertificateStore,
	type Challenge,
	type IssueOptions,
	type StoredAccount,
	type StoredCertificate,
} from "../src/acme.ts";
import { selfSigned } from "./support/openssl.ts";

const pebbleDirectory = Bun.env.PEBBLE_DIR;
const EAB_KEY = "zWNDZM6eQGHWpSRTPal5eIUYFTu7EajVIoguysqZ9wG44nMEtx3MUAsUDkMTQ12W";

class MemoryStore implements CertificateStore {
	certificate: StoredCertificate | null = null;
	pending: StoredCertificate | null = null;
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
	async loadPendingCertificate() {
		return this.pending;
	}
	async savePendingCertificate(certificate: StoredCertificate) {
		this.pending = certificate;
	}
	async clearPendingCertificate() {
		this.pending = null;
	}
}

describe.skipIf(!pebbleDirectory)("issuing against Pebble", () => {
	const processes: Bun.Subprocess[] = [];
	const answers = new Map<string, string>();
	const cleared: Challenge[] = [];
	let challengeServer: Bun.Server<undefined>;
	let directory: string;
	let ca: string;

	const pebbleFetch = (input: string, init: RequestInit) => fetch(input, { ...init, tls: { ca } } as RequestInit);
	const client = async (port = 14000) => new AcmeClient({ directoryUrl: `https://127.0.0.1:${port}/dir`, accountKey: await generateKey(), fetch: pebbleFetch });
	const withAccount = async () => {
		const acme = await client();
		await acme.createAccount({ termsOfServiceAgreed: true, contact: ["admin@example.net"] });
		return acme;
	};

	const callbacks: Pick<IssueOptions, "setChallenge" | "clearChallenge"> = {
		setChallenge: async (challenge) => {
			if (challenge.type === "http-01") answers.set(challenge.token, challenge.keyAuthorization);
			else await fetch("http://127.0.0.1:18055/set-txt", { method: "POST", body: JSON.stringify({ host: `${challenge.name}.`, value: challenge.value }) });
		},
		clearChallenge: async (challenge) => {
			cleared.push(challenge);
			if (challenge.type === "http-01") answers.delete(challenge.token);
			else await fetch("http://127.0.0.1:18055/clear-txt", { method: "POST", body: JSON.stringify({ host: `${challenge.name}.` }) });
		},
	};

	async function waitFor(url: string, init: RequestInit = {}): Promise<void> {
		for (let attempt = 0; attempt < 100; attempt++) {
			try {
				await fetch(url, init);
				return;
			} catch {
				await Bun.sleep(100);
			}
		}
		throw new Error(`${url} did not start`);
	}

	async function startPebble(port: number, extra: Record<string, unknown>): Promise<void> {
		const root = pebbleDirectory as string;
		const config = join(directory, `pebble-${port}.json`);
		await writeFile(
			config,
			JSON.stringify({
				pebble: {
					listenAddress: `127.0.0.1:${port}`,
					managementListenAddress: `127.0.0.1:${port + 1000}`,
					certificate: join(root, "test/certs/localhost/cert.pem"),
					privateKey: join(root, "test/certs/localhost/key.pem"),
					httpPort: 5002,
					tlsPort: 5001,
					ocspResponderURL: "",
					externalAccountBindingRequired: false,
					retryAfter: { authz: 1, order: 1 },
					keyAlgorithm: "ecdsa",
					profiles: {
						default: { description: "Default", validityPeriod: 7776000 },
						shortlived: { description: "Short lived", validityPeriod: 518400 },
					},
					...extra,
				},
			}),
		);
		processes.push(
			Bun.spawn([join(root, "pebble"), "-config", config, "-dnsserver", "127.0.0.1:18053"], {
				env: { ...Bun.env, PEBBLE_VA_NOSLEEP: "1", PEBBLE_WFE_NONCEREJECT: "15", PEBBLE_AUTHZREUSE: "0" },
				stdout: "ignore",
				stderr: "ignore",
			}),
		);
		await waitFor(`https://127.0.0.1:${port}/dir`, { tls: { ca } } as RequestInit);
	}

	beforeAll(async () => {
		const root = pebbleDirectory as string;
		ca = await Bun.file(join(root, "test/certs/pebble.minica.pem")).text();
		directory = await mkdtemp(join(tmpdir(), "acme-pebble-"));
		processes.push(
			Bun.spawn(
				[
					join(root, "pebble-challtestsrv"),
					...["-defaultIPv4", "127.0.0.1", "-defaultIPv6", "", "-dnsserver", "127.0.0.1:18053", "-management", "127.0.0.1:18055"],
					...["-http01", "", "-https01", "", "-tlsalpn01", "", "-doh", ""],
				],
				{ stdout: "ignore", stderr: "ignore" },
			),
		);
		challengeServer = Bun.serve({
			hostname: "127.0.0.1",
			port: 5002,
			fetch(request) {
				const answer = answers.get(new URL(request.url).pathname.split("/").at(-1) ?? "");
				return answer ? new Response(answer) : new Response("Not found", { status: 404 });
			},
		});
		await waitFor("http://127.0.0.1:18055/");
		await startPebble(14000, {});
		await startPebble(14001, { externalAccountBindingRequired: true, externalAccountMACKeys: { "kid-1": EAB_KEY } });
	}, 30_000);

	afterAll(async () => {
		challengeServer?.stop(true);
		for (const child of processes) child.kill();
		await rm(directory, { recursive: true, force: true });
	});

	test("issues over HTTP validation, reads renewal information and links the renewal", async () => {
		const acme = await withAccount();
		const seen: Challenge[] = [];
		const issued = await acme.issue({
			identifiers: ["mx1.example.net", "mx.example.net"],
			setChallenge: async (challenge) => {
				seen.push(challenge);
				await callbacks.setChallenge(challenge);
			},
			clearChallenge: callbacks.clearChallenge,
			pollInterval: 100,
		});

		expect(seen.map((challenge) => [challenge.type, challenge.identifier]).sort()).toEqual([
			["http-01", "mx.example.net"],
			["http-01", "mx1.example.net"],
		]);
		expect(seen.every((challenge) => challenge.type === "http-01" && challenge.path === `/.well-known/acme-challenge/${challenge.token}`)).toBe(true);
		expect(answers.size).toBe(0);
		expect(splitCertificates(issued.certificate).length).toBeGreaterThanOrEqual(2);
		const info = certificateInfo(issued.certificate);
		expect(info.domains.sort()).toEqual(["mx.example.net", "mx1.example.net"]);
		expect(needsRenewal(info, ["mx1.example.net", "mx.example.net"])).toBe(false);
		expect(await certificateMatchesKey(issued.certificate, issued.privateKey)).toBe(true);
		expect(issued.orderUrl).toStartWith("https://127.0.0.1:14000/");

		const window = await acme.renewalInfo(issued.certificate);
		expect(window).not.toBeNull();
		expect(window?.start.valueOf()).toBeLessThan(window?.end.valueOf() ?? 0);
		expect(window?.end.valueOf()).toBeLessThanOrEqual(info.notAfter.valueOf());

		const renewal = await acme.issue({ identifiers: ["mx1.example.net", "mx.example.net"], replaces: issued.certificate, ...callbacks, pollInterval: 100 });
		expect(certificateInfo(renewal.certificate).serialNumber).not.toBe(info.serialNumber);

		const again = await acme.issue({ identifiers: ["mx1.example.net"], replaces: issued.certificate, ...callbacks, pollInterval: 100 });
		expect(certificateInfo(again.certificate).domains).toEqual(["mx1.example.net"]);
	}, 60_000);

	test("rides out dropped connections and server errors while it checks the order", async () => {
		const failed = new Set<string>();
		const acme = new AcmeClient({
			directoryUrl: "https://127.0.0.1:14000/dir",
			accountKey: await generateKey(),
			fetch: (input, init) => {
				const kind = ["/authZ/", "/my-order/", "/certZ/"].find((part) => input.includes(part));
				if (kind && !failed.has(input)) {
					failed.add(input);
					return kind === "/my-order/" ? Promise.reject(new TypeError("socket hang up")) : Promise.resolve(new Response("Bad gateway", { status: 502 }));
				}
				return pebbleFetch(input, init);
			},
		});
		await acme.createAccount({ termsOfServiceAgreed: true });
		const issued = await acme.issue({ identifiers: ["flaky.example.net"], ...callbacks, pollInterval: 100 });

		expect(certificateInfo(issued.certificate).domains).toEqual(["flaky.example.net"]);
		expect([...failed].some((url) => url.includes("/authZ/"))).toBe(true);
		expect([...failed].some((url) => url.includes("/my-order/"))).toBe(true);
		expect([...failed].some((url) => url.includes("/certZ/"))).toBe(true);
	}, 60_000);

	test("refuses tampered challenges and authorizations for names it did not request", async () => {
		const tampered = async (change: (authorization: { identifier: { value: string }; challenges: { token: string }[] }) => void) => {
			const acme = new AcmeClient({
				directoryUrl: "https://127.0.0.1:14000/dir",
				accountKey: await generateKey(),
				fetch: async (input, init) => {
					const response = await pebbleFetch(input, init);
					if (!input.includes("/authZ/") || !response.ok) return response;
					const body = await response.json();
					change(body);
					return new Response(JSON.stringify(body), { status: response.status, headers: response.headers });
				},
			});
			await acme.createAccount({ termsOfServiceAgreed: true });
			const set: Challenge[] = [];
			const error = (await acme
				.issue({ identifiers: ["tamper.example.net"], setChallenge: (challenge) => void set.push(challenge), pollInterval: 100 })
				.catch((caught: unknown) => caught)) as AcmeError;
			return { error, set };
		};

		const token = await tampered((authorization) => {
			for (const challenge of authorization.challenges) challenge.token = "../../../etc/passwd";
		});
		expect(token.error.code).toBe("invalidChallenge");
		expect(token.set).toHaveLength(0);

		const identifier = await tampered((authorization) => {
			authorization.identifier.value = "victim.example.org";
		});
		expect(identifier.error.code).toBe("unexpectedIdentifier");
		expect(identifier.error.message).toContain("victim.example.org");
		expect(identifier.set).toHaveLength(0);
	}, 60_000);

	test("orders without replaces when the old certificate belongs to another account or another certificate authority", async () => {
		const first = await withAccount();
		const old = await first.issue({ identifiers: ["moved.example.net"], ...callbacks, pollInterval: 100 });
		const second = await withAccount();
		const renewed = await second.issue({ identifiers: ["moved.example.net"], replaces: old.certificate, ...callbacks, pollInterval: 100 });
		expect(certificateInfo(renewed.certificate).domains).toEqual(["moved.example.net"]);

		const foreign = await selfSigned({ key: await generateKey(), subject: "CN = moved.example.net", altNames: "DNS:moved.example.net" });
		const fromElsewhere = await second.issue({ identifiers: ["moved.example.net"], replaces: foreign, ...callbacks, pollInterval: 100 });
		expect(certificateInfo(fromElsewhere.certificate).domains).toEqual(["moved.example.net"]);
	}, 60_000);

	test("refuses to use the account key as the certificate key", async () => {
		const accountKey = await generateKey();
		const acme = new AcmeClient({ directoryUrl: "https://127.0.0.1:14000/dir", accountKey, fetch: pebbleFetch });
		await acme.createAccount({ termsOfServiceAgreed: true });
		await expect(acme.issue({ identifiers: ["same.example.net"], privateKey: accountKey, ...callbacks })).rejects.toThrow("must not be the account key");
	}, 60_000);

	test("issues a wildcard and its base name over DNS validation", async () => {
		const acme = await withAccount();
		cleared.length = 0;
		const issued = await acme.issue({ identifiers: ["*.wild.example.net", "wild.example.net"], challengeTypes: ["dns-01"], ...callbacks, pollInterval: 100 });

		expect(certificateInfo(issued.certificate).domains.sort()).toEqual(["*.wild.example.net", "wild.example.net"]);
		expect(cleared.map((challenge) => (challenge.type === "dns-01" ? [challenge.name, challenge.wildcard] : [])).sort()).toEqual([
			["_acme-challenge.wild.example.net", false],
			["_acme-challenge.wild.example.net", true],
		]);
	}, 60_000);

	test("prefers the challenge types in the order given", async () => {
		const acme = await withAccount();
		const types: string[] = [];
		await acme.issue({
			identifiers: ["order.example.net"],
			challengeTypes: ["dns-01", "http-01"],
			setChallenge: async (challenge) => {
				types.push(challenge.type);
				await callbacks.setChallenge(challenge);
			},
			clearChallenge: callbacks.clearChallenge,
			pollInterval: 100,
		});
		expect(types).toEqual(["dns-01"]);
	}, 60_000);

	test("issues for an IP address over HTTP validation", async () => {
		const acme = await withAccount();
		const issued = await acme.issue({ identifiers: ["127.0.0.1"], profile: "shortlived", ...callbacks, pollInterval: 100 });
		const info = certificateInfo(issued.certificate);
		expect(info.ips).toEqual(["127.0.0.1"]);
		expect(info.domains).toEqual([]);
	}, 60_000);

	test("uses the profile, the key type and an existing key", async () => {
		const acme = await withAccount();
		const short = await acme.issue({ identifiers: ["short.example.net"], profile: "shortlived", keyType: "RSA-2048", ...callbacks, pollInterval: 100 });
		const info = certificateInfo(short.certificate);
		expect((info.notAfter.valueOf() - info.notBefore.valueOf()) / 86_400_000).toBeLessThanOrEqual(6.1);
		expect(short.privateKey as string).toContain("BEGIN PRIVATE KEY");

		const key = await generateKey("P-384");
		const reused = await acme.issue({ identifiers: ["reuse.example.net"], privateKey: key, ...callbacks, pollInterval: 100 });
		expect(reused.privateKey).toBe(key);
		expect(await certificateMatchesKey(reused.certificate, key)).toBe(true);
	}, 60_000);

	test("issues an ML-DSA-44 certificate", async () => {
		const acme = await withAccount();
		const issued = await acme.issue({ identifiers: ["pq.example.net"], profile: "shortlived", keyType: "ML-DSA-44", ...callbacks, pollInterval: 100 });
		expect(certificateInfo(issued.certificate).domains).toEqual(["pq.example.net"]);
		expect(await certificateMatchesKey(issued.certificate, issued.privateKey)).toBe(true);
	}, 60_000);

	test("reports a failed validation clearly and still clears the challenge", async () => {
		const acme = await withAccount();
		cleared.length = 0;
		const failure = (await acme
			.issue({ identifiers: ["missing.example.net"], setChallenge: () => undefined, clearChallenge: callbacks.clearChallenge, pollInterval: 100 })
			.catch((error: unknown) => error)) as AcmeError;

		expect(failure).toBeInstanceOf(AcmeError);
		expect(failure.message).toStartWith("Validation of missing.example.net failed: ");
		expect(failure.code).toBe("unauthorized");
		expect(cleared).toHaveLength(1);
	}, 60_000);

	test("stops when the signal aborts and clears what it set", async () => {
		const acme = await withAccount();
		const controller = new AbortController();
		cleared.length = 0;
		const failure = await acme
			.issue({
				identifiers: ["abort.example.net"],
				setChallenge: async (challenge) => {
					await callbacks.setChallenge(challenge);
					controller.abort(new Error("Shutting down"));
				},
				clearChallenge: callbacks.clearChallenge,
				signal: controller.signal,
			})
			.catch((error: unknown) => error);

		expect((failure as Error).message).toBe("Shutting down");
		expect(cleared).toHaveLength(1);
	}, 60_000);

	test("revokes with the certificate key and deactivates the account", async () => {
		const acme = await withAccount();
		const issued = await acme.issue({ identifiers: ["revoke.example.net"], ...callbacks, pollInterval: 100 });
		const stranger = await client();
		await stranger.revokeCertificate(issued.certificate, { privateKey: issued.privateKey, reason: 1 });
		const twice = (await acme.revokeCertificate(issued.certificate).catch((error: unknown) => error)) as AcmeError;
		expect(twice.code).toBe("alreadyRevoked");

		expect((await acme.deactivateAccount()).status).toBe("deactivated");
		const after = (await acme.issue({ identifiers: ["late.example.net"], ...callbacks }).catch((error: unknown) => error)) as AcmeError;
		expect(after).toBeInstanceOf(AcmeError);
	}, 60_000);

	test("waits for DNS challenges through a custom authoritative lookup before validation", async () => {
		const acme = await withAccount();
		const resolver = new Resolver();
		resolver.setServers(["127.0.0.1:18053"]);
		const looked: string[] = [];
		const issued = await acme.issue({
			identifiers: ["*.checked.example.net", "checked.example.net"],
			challengeTypes: ["dns-01"],
			...callbacks,
			checkDns: {
				interval: 100,
				resolveTxt: async (name) => {
					looked.push(name);
					return (await resolver.resolveTxt(name).catch(() => [] as string[][])).map((parts) => parts.join(""));
				},
			},
			pollInterval: 100,
		});

		expect(certificateInfo(issued.certificate).domains.sort()).toEqual(["*.checked.example.net", "checked.example.net"]);
		expect(new Set(looked)).toEqual(new Set(["_acme-challenge.checked.example.net"]));
	}, 60_000);

	const managed = (store: MemoryStore, extra: Partial<ConstructorParameters<typeof CertificateManager>[0]> = {}) => {
		const activated: string[] = [];
		const manager = new CertificateManager({
			identifiers: ["managed.example.net"],
			directoryUrl: "https://127.0.0.1:14000/dir",
			termsOfServiceAgreed: true,
			store,
			fetch: pebbleFetch,
			...callbacks,
			retryDelays: [60_000],
			onCertificate: ({ certificate }) => {
				activated.push(certificate);
			},
			...extra,
		});
		return { manager, activated };
	};

	const settled = async (manager: CertificateManager) => {
		const busy = () => {
			const { state, nextCheckAt } = manager.status;
			return state === "starting" || state === "renewing" || nextCheckAt === null || nextCheckAt.valueOf() < Date.now() + 30_000;
		};
		for (let i = 0; i < 300 && busy(); i++) await Bun.sleep(50);
		expect(busy()).toBe(false);
	};

	test("the manager issues on start, keeps the certificate after a restart and renews on demand", async () => {
		const store = new MemoryStore();
		const first = managed(store);
		await first.manager.start();
		await settled(first.manager);

		expect(first.manager.status.state).toBe("ready");
		expect(first.activated).toHaveLength(1);
		expect(store.account?.url).toStartWith("https://127.0.0.1:14000/");
		expect(store.certificate?.certificate).toBe(first.activated[0] as string);
		const info = certificateInfo(store.certificate?.certificate as string);
		const renewAt = first.manager.status.renewAt as Date;
		expect(renewAt.valueOf()).toBeGreaterThan(Date.now());
		expect(renewAt.valueOf()).toBeLessThan(info.notAfter.valueOf());
		first.manager.stop();

		let attempts = 0;
		let created = 0;
		const second = managed(store, {
			fetch: async (input, init) => {
				if (input.includes("order-plz")) attempts++;
				const response = await pebbleFetch(input, init);
				if (input.includes("order-plz") && response.status === 201) created++;
				return response;
			},
		});
		await second.manager.start();
		expect(second.activated).toEqual(first.activated);
		await settled(second.manager);
		expect(attempts).toBe(0);

		await second.manager.renewNow();
		expect(created).toBe(1);
		expect(second.activated).toHaveLength(2);
		expect(certificateInfo(second.activated[1] as string).serialNumber).not.toBe(info.serialNumber);
		second.manager.stop();
	}, 60_000);

	test("the manager replaces a certificate with the wrong names and keeps the key when asked", async () => {
		const store = new MemoryStore();
		const key = await generateKey();
		store.certificate = { certificate: await selfSigned({ key, subject: "CN = old.example.net", altNames: "DNS:old.example.net" }), privateKey: key };
		const valid = managed(store);
		await valid.manager.start();
		expect(valid.activated).toHaveLength(0);
		await settled(valid.manager);
		expect(certificateInfo(store.certificate.certificate).domains).toEqual(["managed.example.net"]);
		valid.manager.stop();

		const reused = managed(store, { reuseKey: true });
		await reused.manager.start();
		await settled(reused.manager);
		const before = store.certificate;
		await reused.manager.renewNow();
		expect(store.certificate.privateKey).toBe(before.privateKey);
		expect(store.certificate.certificate).not.toBe(before.certificate);
		reused.manager.stop();
	}, 60_000);

	test("the manager keeps the key of an expired certificate when asked", async () => {
		const store = new MemoryStore();
		const key = await generateKey();
		const expired = await selfSigned({ key, subject: "CN = managed.example.net", altNames: "DNS:managed.example.net", days: 1 });
		store.certificate = { certificate: expired, privateKey: key };
		setSystemTime(new Date(Date.now() + 3 * 86_400_000));
		try {
			const reused = managed(store, { reuseKey: true });
			await reused.manager.start();
			expect(reused.activated).toHaveLength(0);
			await settled(reused.manager);
			reused.manager.stop();
		} finally {
			setSystemTime();
		}

		expect(store.certificate.certificate).not.toBe(expired);
		expect(store.certificate.privateKey).toBe(key);
		expect(await certificateMatchesKey(store.certificate.certificate, key)).toBe(true);
	}, 60_000);

	test("the manager keeps the old certificate when beforeActivate fails and finishes it after a restart", async () => {
		const store = new MemoryStore();
		const initial = managed(store);
		await initial.manager.start();
		await settled(initial.manager);
		initial.manager.stop();
		const original = store.certificate?.certificate;

		const errors: Date[] = [];
		const failing = managed(store, {
			beforeActivate: async () => {
				throw new Error("DNS provider is down");
			},
			onError: (_error, retryAt) => errors.push(retryAt),
		});
		await failing.manager.start();
		await settled(failing.manager);
		await expect(failing.manager.renewNow()).rejects.toThrow("DNS provider is down");
		expect(failing.manager.status.state).toBe("failed");
		expect(failing.manager.status.error).toBe("DNS provider is down");
		expect(errors.at(-1)?.valueOf()).toBeGreaterThan(Date.now() + 50_000);
		expect(store.certificate?.certificate).toBe(original);
		expect(store.pending).not.toBeNull();
		failing.manager.stop();

		let orders = 0;
		const seen: [string, string | null][] = [];
		const resumed = managed(store, {
			beforeActivate: async (next, current) => {
				seen.push([next.certificate, current?.certificate ?? null]);
			},
			fetch: (input, init) => {
				if (input.includes("order-plz")) orders++;
				return pebbleFetch(input, init);
			},
		});
		const pending = store.pending?.certificate;
		await resumed.manager.start();
		await settled(resumed.manager);
		expect(orders).toBe(0);
		expect(store.certificate?.certificate).toBe(pending);
		expect(store.pending).toBeNull();
		expect(seen).toEqual([[pending as string, original as string]]);
		expect(resumed.activated.at(-1)).toBe(pending);
		resumed.manager.stop();
	}, 60_000);

	test("binds an external account where the certificate authority needs it", async () => {
		const acme = await client(14001);
		await expect(acme.createAccount({ termsOfServiceAgreed: true })).rejects.toThrow("External Account Binding");
		const account = await acme.createAccount({ termsOfServiceAgreed: true, externalAccountBinding: { keyId: "kid-1", hmacKey: EAB_KEY } });
		expect(account.url).toStartWith("https://127.0.0.1:14001/");
		const issued = await acme.issue({ identifiers: ["eab.example.net"], ...callbacks, pollInterval: 100 });
		expect(certificateInfo(issued.certificate).domains).toEqual(["eab.example.net"]);
	}, 60_000);
});
