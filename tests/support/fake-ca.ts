import { fromBase64Url, toBase64Url } from "../../src/encoding.ts";
import { jwkThumbprint } from "../../src/keys.ts";

interface Jws {
	protected: string;
	payload: string;
	signature: string;
}

interface Verified {
	header: Record<string, any>;
	payload: any;
	jwk: JsonWebKey;
	account?: string;
}

interface Injected {
	status: number;
	problem: Record<string, unknown>;
	headers?: Record<string, string>;
}

const PROBLEM = "urn:ietf:params:acme:error:";

async function verifySignature(jwk: JsonWebKey, alg: string, data: string, signature: Uint8Array): Promise<boolean> {
	const algorithm =
		alg === "RS256"
			? { import: { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, verify: { name: "RSASSA-PKCS1-v1_5" } }
			: {
					import: { name: "ECDSA", namedCurve: alg === "ES384" ? "P-384" : "P-256" },
					verify: { name: "ECDSA", hash: alg === "ES384" ? "SHA-384" : "SHA-256" },
				};
	try {
		const key = await crypto.subtle.importKey("jwk", jwk, algorithm.import, false, ["verify"]);
		return await crypto.subtle.verify(algorithm.verify, key, new Uint8Array(signature), new TextEncoder().encode(data));
	} catch {
		return false;
	}
}

function decodeJson(part: string): any {
	return part === "" ? undefined : JSON.parse(new TextDecoder().decode(fromBase64Url(part)));
}

export class FakeCa {
	readonly server: Bun.Server<undefined>;
	readonly accounts = new Map<string, { jwk: JsonWebKey; contact: string[]; status: string }>();
	readonly requests: { path: string; header: Record<string, any>; payload: any }[] = [];
	readonly nonces = new Set<string>();
	rejectNonces = 0;
	externalAccountRequired = false;
	eabKeys: Record<string, string> = {};
	renewalInfo: { status: number; body: unknown; headers?: Record<string, string> } | null = null;
	readonly hits = new Map<string, number>();
	readonly hang = new Set<string>();
	readonly #httpFailures = new Map<string, number[]>();
	readonly #injected = new Map<string, Injected[]>();
	#counter = 0;

	constructor() {
		this.server = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: (request) => this.#handle(request) });
	}

	get url(): string {
		return `http://127.0.0.1:${this.server.port}`;
	}

	get directoryUrl(): string {
		return `${this.url}/dir`;
	}

	stop(): void {
		this.server.stop(true);
	}

	failHttp(path: string, status: number, times = 1): void {
		this.#httpFailures.set(path, [...(this.#httpFailures.get(path) ?? []), ...new Array<number>(times).fill(status)]);
	}

	failNext(path: string, failure: Injected): void {
		this.#injected.set(path, [...(this.#injected.get(path) ?? []), failure]);
	}

	#nonce(): string {
		const nonce = toBase64Url(crypto.getRandomValues(new Uint8Array(16)));
		this.nonces.add(nonce);

		return nonce;
	}

	#json(status: number, body: unknown, headers: Record<string, string> = {}): Response {
		return Response.json(body, { status, headers: { "Replay-Nonce": this.#nonce(), ...headers } });
	}

	#problem(status: number, type: string, detail: string, headers: Record<string, string> = {}): Response {
		return new Response(JSON.stringify({ type: `${PROBLEM}${type}`, detail }), {
			status,
			headers: { "Content-Type": "application/problem+json", "Replay-Nonce": this.#nonce(), ...headers },
		});
	}

	async #verify(request: Request, jws: Jws): Promise<Verified | Response> {
		const header = decodeJson(jws.protected);
		if (!this.nonces.delete(header.nonce)) return this.#problem(400, "badNonce", "Unknown nonce");
		if (this.rejectNonces > 0) {
			this.rejectNonces--;
			return this.#problem(400, "badNonce", "Nonce rejected for the test");
		}
		if (header.url !== request.url) return this.#problem(401, "unauthorized", "URL mismatch");
		if (request.headers.get("content-type") !== "application/jose+json") return this.#problem(415, "malformed", "Wrong content type");
		if (Boolean(header.jwk) === Boolean(header.kid)) return this.#problem(400, "malformed", "Exactly one of jwk and kid");

		const account = header.kid ? this.accounts.get(header.kid) : undefined;
		if (header.kid && !account) return this.#problem(400, "accountDoesNotExist", "No such account");

		const jwk = header.jwk ?? account?.jwk;
		if (!(await verifySignature(jwk, header.alg, `${jws.protected}.${jws.payload}`, fromBase64Url(jws.signature)))) {
			return this.#problem(400, "malformed", "Bad signature");
		}

		return { header, payload: decodeJson(jws.payload), jwk, ...(header.kid && { account: header.kid }) };
	}

	async #findAccount(jwk: JsonWebKey): Promise<string | undefined> {
		const thumbprint = await jwkThumbprint(jwk);
		for (const [url, account] of this.accounts) if ((await jwkThumbprint(account.jwk)) === thumbprint) return url;

		return undefined;
	}

	async #handle(request: Request): Promise<Response> {
		const path = new URL(request.url).pathname;
		const base = this.url;
		this.hits.set(path, (this.hits.get(path) ?? 0) + 1);
		if (this.hang.has(path)) return new Promise<Response>(() => undefined);
		const status = this.#httpFailures.get(path)?.shift();
		if (status !== undefined) return new Response("Temporarily unavailable", { status, headers: { "Replay-Nonce": this.#nonce() } });

		if (path === "/dir") {
			return Response.json({
				newNonce: `${base}/nonce`,
				newAccount: `${base}/new-account`,
				newOrder: `${base}/new-order`,
				revokeCert: `${base}/revoke`,
				keyChange: `${base}/key-change`,
				renewalInfo: `${base}/renewal-info`,
				meta: { termsOfService: `${base}/terms`, externalAccountRequired: this.externalAccountRequired, profiles: { classic: "Classic", shortlived: "Short" } },
			});
		}
		if (path === "/nonce") return new Response(null, { status: 200, headers: { "Replay-Nonce": this.#nonce() } });
		if (path.startsWith("/renewal-info/")) {
			const info = this.renewalInfo ?? { status: 404, body: { type: `${PROBLEM}malformed`, detail: "Unknown certificate" } };
			return Response.json(info.body, { status: info.status, headers: info.headers ?? {} });
		}
		if (request.method !== "POST") return new Response("Not found", { status: 404 });

		const jws = (await request.json()) as Jws;
		const verified = await this.#verify(request, jws);
		if (verified instanceof Response) return verified;

		this.requests.push({ path, header: verified.header, payload: verified.payload });
		const injected = this.#injected.get(path)?.shift();
		if (injected) return this.#json(injected.status, injected.problem, { "Content-Type": "application/problem+json", ...injected.headers });

		if (path === "/new-account") return this.#newAccount(verified);
		if (path.startsWith("/acct/")) return this.#account(verified, `${base}${path}`);
		if (path === "/key-change") return this.#keyChange(verified, `${base}/key-change`);
		if (path === "/revoke") return this.#json(200, {});

		return this.#problem(404, "malformed", "Unknown path");
	}

	async #newAccount(verified: Verified): Promise<Response> {
		if (verified.account) return this.#problem(400, "malformed", "newAccount must use jwk");

		const existing = await this.#findAccount(verified.jwk);
		if (verified.payload.onlyReturnExisting) {
			return existing
				? this.#json(200, { status: "valid", contact: this.accounts.get(existing)?.contact ?? [] }, { Location: existing })
				: this.#problem(400, "accountDoesNotExist", "No account for this key");
		}
		if (existing) return this.#json(200, { status: "valid", contact: this.accounts.get(existing)?.contact ?? [] }, { Location: existing });
		if (verified.payload.termsOfServiceAgreed !== true) return this.#problem(403, "userActionRequired", "Agree to the terms");

		const binding = verified.payload.externalAccountBinding as Jws | undefined;
		if (this.externalAccountRequired && !binding) return this.#problem(400, "externalAccountRequired", "Binding required");
		if (binding) {
			const header = decodeJson(binding.protected);
			const secret = this.eabKeys[header.kid];
			if (!secret || header.alg !== "HS256" || header.url !== `${this.url}/new-account` || header.nonce !== undefined) {
				return this.#problem(400, "unauthorized", "Bad binding header");
			}
			const key = await crypto.subtle.importKey("raw", new Uint8Array(fromBase64Url(secret)), { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
			const valid = await crypto.subtle.verify(
				"HMAC",
				key,
				new Uint8Array(fromBase64Url(binding.signature)),
				new TextEncoder().encode(`${binding.protected}.${binding.payload}`),
			);
			if (!valid || JSON.stringify(decodeJson(binding.payload)) !== JSON.stringify(verified.header.jwk))
				return this.#problem(400, "unauthorized", "Bad binding");
		}

		const url = `${this.url}/acct/${++this.#counter}`;
		this.accounts.set(url, { jwk: verified.jwk, contact: verified.payload.contact ?? [], status: "valid" });

		return this.#json(201, { status: "valid", contact: verified.payload.contact ?? [] }, { Location: url });
	}

	#account(verified: Verified, url: string): Response {
		const account = this.accounts.get(url);
		if (!account || verified.account !== url) return this.#problem(403, "unauthorized", "Not your account");
		if (verified.payload?.contact) account.contact = verified.payload.contact;
		if (verified.payload?.status === "deactivated") account.status = "deactivated";

		return this.#json(200, { status: account.status, contact: account.contact });
	}

	async #keyChange(verified: Verified, url: string): Promise<Response> {
		const inner = verified.payload as Jws;
		const header = decodeJson(inner.protected);
		const payload = decodeJson(inner.payload);
		if (!header.jwk || header.kid || header.nonce !== undefined || header.url !== url) return this.#problem(400, "malformed", "Bad inner header");
		if (!(await verifySignature(header.jwk, header.alg, `${inner.protected}.${inner.payload}`, fromBase64Url(inner.signature)))) {
			return this.#problem(400, "malformed", "Bad inner signature");
		}

		const account = this.accounts.get(verified.account ?? "");
		if (!account || payload.account !== verified.account || JSON.stringify(payload.oldKey) !== JSON.stringify(account.jwk)) {
			return this.#problem(400, "malformed", "Bad key change payload");
		}

		account.jwk = header.jwk;

		return this.#json(200, {});
	}
}
