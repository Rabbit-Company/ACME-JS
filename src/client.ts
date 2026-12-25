import { certificateCovers, certificateDer, certificateInfo, certificatePublicKey } from "./certificate.ts";
import { createCsrDer } from "./csr.ts";
import { directories } from "./directories.ts";
import { waitForTxtRecord, type DnsCheckOptions } from "./dns.ts";
import { equalBytes, fromBase64Url, plain, sha256, toBase64Url, utf8 } from "./encoding.ts";
import { AcmeError, type AcmeSubproblem } from "./errors.ts";
import { toIdentifiers, type Identifier } from "./identifiers.ts";
import { exportPrivateKey, generateKey, importPrivateKey, jwkThumbprint, sign, type ImportedKey, type KeyInput, type KeyType } from "./keys.ts";
import { requireSecureUrl } from "./urls.ts";

/** Fetch function used for every request to the certificate authority. */
export type AcmeFetch = (input: string, init: RequestInit) => Promise<Response>;

/** Options for {@link AcmeClient}. */
export interface AcmeClientOptions {
	/** Directory URL of the certificate authority. Defaults to Let's Encrypt production. */
	directoryUrl?: string;
	/** Account private key in PEM form or as a private JSON Web Key. Create one with {@link generateKey}. */
	accountKey: KeyInput;
	/** URL of an existing account. Without it, call {@link AcmeClient.createAccount} or {@link AcmeClient.findAccount} first. */
	accountUrl?: string;
	/** Fetch function, for example to trust a test certificate authority. Defaults to the global fetch. */
	fetch?: AcmeFetch;
	/** Product name sent before this library in the User-Agent header. */
	userAgent?: string;
	/** Milliseconds to wait for each answer from the certificate authority. Defaults to 30000. */
	requestTimeout?: number;
}

/** The directory of a certificate authority. */
export interface AcmeDirectory {
	/** URL that hands out nonces. */
	newNonce: string;
	/** URL that creates and finds accounts. */
	newAccount: string;
	/** URL that creates orders. */
	newOrder: string;
	/** URL that revokes certificates. */
	revokeCert: string;
	/** URL that changes account keys. */
	keyChange: string;
	/** URL of ACME Renewal Information, when supported. */
	renewalInfo?: string;
	/** Details about the certificate authority. */
	meta?: {
		/** URL of the current terms of service. */
		termsOfService?: string;
		/** Website of the certificate authority. */
		website?: string;
		/** Names to use in CAA records. */
		caaIdentities?: string[];
		/** Whether new accounts need External Account Binding. */
		externalAccountRequired?: boolean;
		/** Certificate profiles by name, with their descriptions. */
		profiles?: Record<string, string>;
	};
}

/** An ACME account. */
export interface AcmeAccount {
	/** Account URL. Store it next to the account key. */
	url: string;
	/** Account status. */
	status: "valid" | "deactivated" | "revoked";
	/** Contact URLs, such as mailto:admin@example.com. */
	contact: string[];
}

/** External Account Binding credentials from a certificate authority such as ZeroSSL or Google Trust Services. */
export interface ExternalAccountBinding {
	/** Key identifier, often called EAB KID. */
	keyId: string;
	/** Base64url encoded HMAC key, often called EAB HMAC key. */
	hmacKey: string;
}

/** Options for {@link AcmeClient.createAccount}. */
export interface CreateAccountOptions {
	/** Agreement to the terms of service of the certificate authority. Must be true. */
	termsOfServiceAgreed: boolean;
	/** Email addresses or mailto: URLs. Let's Encrypt no longer sends expiry emails, so this is optional. */
	contact?: string[];
	/** Credentials for certificate authorities that need External Account Binding. */
	externalAccountBinding?: ExternalAccountBinding;
}

/** Challenge types this library can complete. */
export type ChallengeType = "http-01" | "dns-01";

/** An HTTP challenge. Serve `keyAuthorization` as plain text at `http://<identifier><path>` on port 80. */
export interface Http01Challenge {
	/** Challenge type. */
	type: "http-01";
	/** Host name or IP address being validated. */
	identifier: string;
	/** Challenge token, the last part of the path. */
	token: string;
	/** Exact response body to serve. */
	keyAuthorization: string;
	/** Path to answer, `/.well-known/acme-challenge/<token>`. */
	path: string;
}

/** A DNS challenge. Publish a TXT record called `name` with the text `value`. */
export interface Dns01Challenge {
	/** Challenge type. */
	type: "dns-01";
	/** Host name being validated, without the wildcard prefix. */
	identifier: string;
	/** Whether the certificate asks for the wildcard of this host name. */
	wildcard: boolean;
	/** Challenge token. */
	token: string;
	/** Key authorization the TXT value is made from. */
	keyAuthorization: string;
	/** TXT record name, `_acme-challenge.<identifier>`. */
	name: string;
	/** TXT record value. */
	value: string;
}

/** A challenge to publish before the certificate authority checks it. */
export type Challenge = Http01Challenge | Dns01Challenge;

/** Options for {@link AcmeClient.issue}. */
export interface IssueOptions {
	/** Host names, wildcards such as `*.example.com`, or IP addresses. The first host name becomes the common name. */
	identifiers: string[];
	/**
	 * Challenge types to use, in order of preference. Defaults to `["http-01"]`.
	 * Wildcards always need `dns-01` and IP addresses always need `http-01`.
	 */
	challengeTypes?: ChallengeType[];
	/** Publish a challenge. Resolve only once it can be reached, for example after DNS has propagated. */
	setChallenge: (challenge: Challenge) => void | Promise<void>;
	/** Remove a published challenge. Called for every challenge that was set, whether validation worked or not. Errors are ignored. */
	clearChallenge?: (challenge: Challenge) => void | Promise<void>;
	/**
	 * Wait until every DNS challenge can be seen before asking the certificate authority to check it.
	 * `true` asks Cloudflare and Google over DNS-over-HTTPS. Pass options for other resolvers or a custom lookup.
	 */
	checkDns?: boolean | DnsCheckOptions;
	/** Existing private key to reuse, for example to keep a DANE TLSA record valid. */
	privateKey?: KeyInput;
	/** Type of a new certificate key when `privateKey` is not given. Defaults to P-256. Let's Encrypt's `mtcshortlived` profile needs `ML-DSA-44`. */
	keyType?: KeyType;
	/** Certificate profile, such as `tlsserver`, `shortlived` or `mtcshortlived` at Let's Encrypt. Must be listed in the directory. */
	profile?: string;
	/** The certificate this one replaces, in PEM form. Lets the certificate authority link the renewal through ACME Renewal Information. */
	replaces?: string;
	/** Milliseconds between status checks when the certificate authority does not say. Defaults to 2000. */
	pollInterval?: number;
	/** Milliseconds to wait for validation and issuance after the challenges are set. Defaults to 300000. */
	timeout?: number;
	/** Stops issuance between steps. */
	signal?: AbortSignal;
}

/** A newly issued certificate. */
export interface IssuedCertificate {
	/** PEM chain, leaf first. */
	certificate: string;
	/** PEM private key of the certificate. The `privateKey` option is returned as it was given. */
	privateKey: KeyInput;
	/** URL of the order. */
	orderUrl: string;
}

/** Suggested renewal time from ACME Renewal Information. */
export interface RenewalInfo {
	/** Start of the suggested renewal window. */
	start: Date;
	/** End of the suggested renewal window. */
	end: Date;
	/** A random time inside the window, or now when the window has passed. Renew at this time. */
	renewAt: Date;
	/** Page that explains why the window moved, for example after a mass revocation. */
	explanationUrl?: string;
	/** When to ask again. */
	retryAfter: Date;
}

/** Reasons for revoking a certificate, as RFC 5280 numbers them. */
export type RevocationReason = 0 | 1 | 3 | 4 | 5;

/** Options for {@link AcmeClient.revokeCertificate}. */
export interface RevokeOptions {
	/** 0 unspecified, 1 key compromise, 3 affiliation changed, 4 superseded, 5 cessation of operation. */
	reason?: RevocationReason;
	/** Sign with the certificate's private key instead of the account key. Works without an account. */
	privateKey?: KeyInput;
}

interface Problem {
	type?: string;
	detail?: string;
	subproblems?: AcmeSubproblem[];
}

interface Order {
	status: "pending" | "ready" | "processing" | "valid" | "invalid";
	authorizations: string[];
	finalize: string;
	certificate?: string;
	error?: Problem;
}

interface Authorization {
	status: "pending" | "valid" | "invalid" | "deactivated" | "expired" | "revoked";
	identifier: Identifier;
	wildcard?: boolean;
	challenges: { type: string; url: string; token: string; status: string; error?: Problem }[];
}

interface RequestOptions {
	key?: ImportedKey;
	accept?: string;
	signal?: AbortSignal;
}

interface SetChallenge {
	challenge: Challenge;
	url: string;
	authorization: string;
}

const MAX_NONCE_RETRIES = 5;
const TOKEN = /^[A-Za-z0-9_-]{22,}$/;
const MAX_WAIT = 60_000;
const RETRY_DELAYS = [1_000, 2_000, 4_000];
const MAX_RETRY_WAIT = 30_000;
const DIRECTORY_MAX_AGE = 24 * 3_600_000;

/** Refuse keys that certificate authorities do not accept for signing ACME requests. */
function requestKey(key: ImportedKey): ImportedKey {
	if (key.alg === "ML-DSA-44") throw new TypeError("ML-DSA-44 keys are for certificates only. Sign ACME requests with a P-256, P-384 or RSA key.");

	return key;
}

/** Whether a failed request may work when repeated: no answer, a timeout or a server error. */
function transient(error: unknown): boolean {
	return error instanceof AcmeError && (error.code === "network" || error.code === "requestTimeout" || (error.status >= 500 && error.status <= 599));
}

/** Wait for a time or until the signal aborts. */
function sleep(milliseconds: number, signal?: AbortSignal): Promise<void> {
	return new Promise((resolve, reject) => {
		if (signal?.aborted) return reject(signal.reason);

		const timer = setTimeout(() => {
			signal?.removeEventListener("abort", abort);
			resolve();
		}, milliseconds);
		const abort = () => {
			clearTimeout(timer);
			reject(signal?.reason);
		};
		signal?.addEventListener("abort", abort, { once: true });
	});
}

/** Read a Retry-After header in seconds or as an HTTP date. */
function retryAfter(response: Response): Date | undefined {
	const header = response.headers.get("retry-after");
	if (!header) return undefined;
	if (/^\d+$/.test(header.trim())) return new Date(Date.now() + Number(header) * 1000);

	const date = new Date(header);

	return Number.isNaN(date.valueOf()) ? undefined : date;
}

/** Turn plain email addresses into mailto: URLs. */
function contactUrls(contact: string[]): string[] {
	return contact.map((entry) => (/^[a-z][a-z0-9+.-]*:/i.test(entry) ? entry : `mailto:${entry}`));
}

/** Create an error from a problem document. */
function problemError(problem: Problem | undefined, fallback: string, status: number, retry?: Date): AcmeError {
	return new AcmeError(problem?.detail || fallback, {
		status,
		...(problem?.type && { type: problem.type }),
		...(problem?.subproblems && { subproblems: problem.subproblems }),
		...(retry && { retryAfter: retry }),
	});
}

/**
 * Client for one account at one ACME certificate authority, such as Let's Encrypt.
 *
 * @example
 * ```ts
 * import { AcmeClient, directories, generateKey } from "@rabbit-company/acme";
 *
 * const accountKey = await generateKey();
 * const client = new AcmeClient({ directoryUrl: directories.letsEncrypt.staging, accountKey });
 * const account = await client.createAccount({ termsOfServiceAgreed: true });
 * // Store accountKey and account.url.
 *
 * const { certificate, privateKey } = await client.issue({
 *   identifiers: ["example.com", "www.example.com"],
 *   setChallenge: (challenge) => {
 *     if (challenge.type === "http-01") challenges.set(challenge.token, challenge.keyAuthorization);
 *   },
 *   clearChallenge: (challenge) => {
 *     if (challenge.type === "http-01") challenges.delete(challenge.token);
 *   },
 * });
 * ```
 */
export class AcmeClient {
	readonly #directoryUrl: string;
	readonly #fetch: AcmeFetch;
	readonly #userAgent: string;
	readonly #keyInput: Promise<ImportedKey>;
	#key: ImportedKey | null = null;
	#accountUrl: string | undefined;
	readonly #requestTimeout: number;
	#directory: { value: Promise<AcmeDirectory>; loadedAt: number } | null = null;
	#nonce: string | null = null;

	/**
	 * Create a client. No request is made until a method needs one.
	 *
	 * @param options Directory, account key, account URL and fetch function.
	 */
	constructor(options: AcmeClientOptions) {
		this.#directoryUrl = requireSecureUrl(options.directoryUrl ?? directories.letsEncrypt.production, "directory URL").href;
		this.#fetch = options.fetch ?? ((input, init) => fetch(input, init));
		this.#requestTimeout = Math.max(options.requestTimeout ?? 30_000, 1);
		this.#userAgent = options.userAgent ? `${options.userAgent} rabbit-company-acme` : "rabbit-company-acme";
		this.#accountUrl = options.accountUrl;
		this.#keyInput = importPrivateKey(options.accountKey);
		this.#keyInput.catch(() => undefined);
	}

	/** URL of the account in use, once it is known. Store it next to the account key. */
	get accountUrl(): string | undefined {
		return this.#accountUrl;
	}

	/**
	 * Fetch the directory of the certificate authority. It is reused for a day, then loaded again,
	 * keeping the old copy when the new one cannot be loaded.
	 */
	directory(): Promise<AcmeDirectory> {
		const cached = this.#directory;
		if (cached && Date.now() - cached.loadedAt < DIRECTORY_MAX_AGE) return cached.value;

		const entry = { loadedAt: Date.now(), value: this.#retry(() => this.#loadDirectory()) };
		entry.value = entry.value.catch((error: unknown) => {
			if (this.#directory === entry) this.#directory = cached;
			if (cached) return cached.value;
			throw error;
		});
		this.#directory = entry;

		return entry.value;
	}

	async #loadDirectory(): Promise<AcmeDirectory> {
		const response = await this.#send(this.#directoryUrl, {});
		if (!response.ok)
			throw new AcmeError(`The directory answered ${response.status}.`, {
				status: response.status,
				...(retryAfter(response) && { retryAfter: retryAfter(response) }),
			});

		const directory = (await response.json().catch(() => null)) as AcmeDirectory | null;
		for (const field of ["newNonce", "newAccount", "newOrder", "revokeCert", "keyChange"] as const) {
			if (typeof directory?.[field] !== "string") throw new AcmeError(`The directory has no ${field} URL.`, { status: response.status });
		}

		return directory as AcmeDirectory;
	}

	/** Send one request with the User-Agent and the request timeout, turning network failures into an {@link AcmeError}. */
	async #send(url: string, init: RequestInit, signal?: AbortSignal): Promise<Response> {
		const timeout = AbortSignal.timeout(this.#requestTimeout);
		const host = new URL(url).host;

		try {
			return await this.#fetch(url, {
				...init,
				redirect: "manual",
				headers: { "User-Agent": this.#userAgent, ...(init.headers as Record<string, string> | undefined) },
				signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
			});
		} catch (error) {
			if (signal?.aborted) throw signal.reason;
			if (timeout.aborted) throw new AcmeError(`${host} did not answer within ${Math.round(this.#requestTimeout / 1000)} seconds.`, { type: "requestTimeout" });

			throw new AcmeError(`Could not reach ${host}: ${error instanceof Error ? error.message : String(error)}`, { type: "network" });
		}
	}

	/** Repeat a request that is safe to repeat after a network failure, a timeout or a server error. */
	async #retry<T>(work: () => Promise<T>, signal?: AbortSignal): Promise<T> {
		for (let attempt = 0; ; attempt++) {
			try {
				return await work();
			} catch (error) {
				if (attempt >= RETRY_DELAYS.length || !transient(error) || signal?.aborted) throw error;

				const suggested = (error as AcmeError).retryAfter ? ((error as AcmeError).retryAfter as Date).valueOf() - Date.now() : 0;
				await sleep(Math.min(Math.max(RETRY_DELAYS[attempt] as number, suggested), MAX_RETRY_WAIT), signal);
			}
		}
	}

	/** The imported account key. */
	async #accountKey(): Promise<ImportedKey> {
		this.#key ??= requestKey(await this.#keyInput);

		return this.#key;
	}

	/** Get a nonce from the last answer or ask for a new one. */
	async #takeNonce(signal?: AbortSignal): Promise<string> {
		const saved = this.#nonce;
		this.#nonce = null;
		if (saved) return saved;

		const newNonce = (await this.directory()).newNonce;

		return this.#retry(async () => {
			const response = await this.#send(newNonce, { method: "HEAD" }, signal);
			const nonce = response.headers.get("replay-nonce");
			if (!nonce) throw new AcmeError("The certificate authority did not hand out a nonce.", { status: response.status });

			return nonce;
		}, signal);
	}

	/** Build a flattened JWS. */
	async #jws(key: ImportedKey, header: Record<string, unknown>, payload: unknown): Promise<{ protected: string; payload: string; signature: string }> {
		const protectedHeader = toBase64Url(JSON.stringify({ alg: key.alg, ...header }));
		const encodedPayload = payload === undefined ? "" : toBase64Url(JSON.stringify(payload));
		const signature = await sign(key, utf8(`${protectedHeader}.${encodedPayload}`));

		return { protected: protectedHeader, payload: encodedPayload, signature: toBase64Url(signature) };
	}

	/**
	 * Send a signed request. A payload of undefined makes a POST-as-GET request.
	 * Requests are signed with the account URL, or with the public key when `key` is given.
	 */
	async #post(url: string, payload: unknown, options: RequestOptions = {}): Promise<Response> {
		const key = options.key ?? (await this.#accountKey());
		const identity = options.key ? { jwk: options.key.jwk } : { kid: this.#requireAccount() };

		for (let attempt = 0; ; attempt++) {
			options.signal?.throwIfAborted();
			const body = await this.#jws(key, { nonce: await this.#takeNonce(options.signal), url, ...identity }, payload);
			const response = await this.#send(
				url,
				{
					method: "POST",
					headers: { "Content-Type": "application/jose+json", ...(options.accept && { Accept: options.accept }) },
					body: JSON.stringify(body),
				},
				options.signal,
			);
			this.#nonce = response.headers.get("replay-nonce") ?? this.#nonce;
			if (response.ok) return response;

			const problem = (await response.json().catch(() => ({}))) as Problem;
			if (problem.type === "urn:ietf:params:acme:error:badNonce" && attempt < MAX_NONCE_RETRIES) continue;

			throw problemError(problem, `The certificate authority answered ${response.status}.`, response.status, retryAfter(response));
		}
	}

	/** Return the account URL or throw when there is none yet. */
	#requireAccount(): string {
		if (!this.#accountUrl) throw new TypeError("No account yet. Pass accountUrl, or call createAccount or findAccount first.");

		return this.#accountUrl;
	}

	/** Read an account from an answer. */
	async #readAccount(response: Response, url: string): Promise<AcmeAccount> {
		const body = (await response.json().catch(() => ({}))) as Partial<AcmeAccount>;

		return { url, status: body.status ?? "valid", contact: body.contact ?? [] };
	}

	/**
	 * Create an account for the account key, or return the existing one if the key already has an account.
	 *
	 * @param options Agreement to the terms of service, contacts and External Account Binding.
	 */
	async createAccount(options: CreateAccountOptions): Promise<AcmeAccount> {
		if (options?.termsOfServiceAgreed !== true) throw new TypeError("Creating an account needs termsOfServiceAgreed: true.");

		const key = await this.#accountKey();
		const directory = await this.directory();
		if (directory.meta?.externalAccountRequired && !options.externalAccountBinding) {
			throw new TypeError("This certificate authority needs External Account Binding credentials.");
		}

		let binding: Record<string, string> | undefined;
		if (options.externalAccountBinding) {
			const { keyId, hmacKey } = options.externalAccountBinding;
			const protectedHeader = toBase64Url(JSON.stringify({ alg: "HS256", kid: keyId, url: directory.newAccount }));
			const payload = toBase64Url(JSON.stringify(key.jwk));
			const hmac = await crypto.subtle.importKey("raw", plain(fromBase64Url(hmacKey)), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
			const signature = new Uint8Array(await crypto.subtle.sign("HMAC", hmac, plain(utf8(`${protectedHeader}.${payload}`))));
			binding = { protected: protectedHeader, payload, signature: toBase64Url(signature) };
		}

		const response = await this.#post(
			directory.newAccount,
			{
				termsOfServiceAgreed: true,
				...(options.contact?.length && { contact: contactUrls(options.contact) }),
				...(binding && { externalAccountBinding: binding }),
			},
			{ key },
		);
		const url = response.headers.get("location");
		if (!url) throw new AcmeError("The certificate authority did not return the account URL.", { status: response.status });

		this.#accountUrl = url;

		return this.#readAccount(response, url);
	}

	/** Find the existing account of the account key. Throws an {@link AcmeError} with code `accountDoesNotExist` when there is none. */
	async findAccount(): Promise<AcmeAccount> {
		const key = await this.#accountKey();
		const response = await this.#post((await this.directory()).newAccount, { onlyReturnExisting: true }, { key });
		const url = response.headers.get("location");
		if (!url) throw new AcmeError("The certificate authority did not return the account URL.", { status: response.status });

		this.#accountUrl = url;

		return this.#readAccount(response, url);
	}

	/**
	 * Replace the contacts of the account.
	 *
	 * @param contact Email addresses or mailto: URLs. An empty list removes every contact.
	 */
	async updateAccount(contact: string[]): Promise<AcmeAccount> {
		const url = this.#requireAccount();

		return this.#readAccount(await this.#post(url, { contact: contactUrls(contact) }), url);
	}

	/** Deactivate the account for good. It can no longer order or revoke certificates. */
	async deactivateAccount(): Promise<AcmeAccount> {
		const url = this.#requireAccount();

		return this.#readAccount(await this.#post(url, { status: "deactivated" }), url);
	}

	/**
	 * Move the account to a new key. The client uses the new key afterwards.
	 *
	 * @param newKey New account private key in PEM form or as a private JSON Web Key.
	 */
	async changeAccountKey(newKey: KeyInput): Promise<void> {
		const url = this.#requireAccount();
		const oldKey = await this.#accountKey();
		const next = requestKey(await importPrivateKey(newKey));
		const directory = await this.directory();
		const inner = await this.#jws(next, { jwk: next.jwk, url: directory.keyChange }, { account: url, oldKey: oldKey.jwk });

		await this.#post(directory.keyChange, inner);
		this.#key = next;
	}

	/**
	 * Get the suggested renewal window of a certificate through ACME Renewal Information.
	 *
	 * Returns null when the certificate authority does not support it or the certificate has no authority key identifier.
	 *
	 * @param certificate Certificate in PEM form.
	 */
	async renewalInfo(certificate: string): Promise<RenewalInfo | null> {
		const directory = await this.directory();
		const id = certificateInfo(certificate).renewalId;
		if (!directory.renewalInfo || !id) return null;

		const url = `${directory.renewalInfo.replace(/\/$/, "")}/${id}`;
		const { response, body } = await this.#retry(async () => {
			const response = await this.#send(url, {});
			if (!response.ok) {
				const problem = (await response.json().catch(() => ({}))) as Problem;
				throw problemError(problem, `Renewal information answered ${response.status}.`, response.status, retryAfter(response));
			}

			return { response, body: (await response.json().catch(() => ({}))) as { suggestedWindow?: { start?: string; end?: string }; explanationURL?: string } };
		});
		const start = new Date(body.suggestedWindow?.start ?? "");
		const end = new Date(body.suggestedWindow?.end ?? "");
		if (Number.isNaN(start.valueOf()) || Number.isNaN(end.valueOf()) || end < start) {
			throw new AcmeError("Renewal information has no valid window.", { status: response.status });
		}

		const now = Date.now();
		const random = crypto.getRandomValues(new Uint32Array(1))[0] as number;
		const pick = start.valueOf() + Math.floor((random / 2 ** 32) * (end.valueOf() - start.valueOf()));

		return {
			start,
			end,
			renewAt: new Date(end.valueOf() <= now ? now : Math.max(pick, now)),
			...(body.explanationURL && { explanationUrl: body.explanationURL }),
			retryAfter: retryAfter(response) ?? new Date(now + 6 * 3_600_000),
		};
	}

	/**
	 * Revoke a certificate.
	 *
	 * @param certificate Certificate in PEM form. The first certificate of a chain is revoked.
	 * @param options Reason and, to revoke without the account, the certificate's private key.
	 */
	async revokeCertificate(certificate: string, options: RevokeOptions = {}): Promise<void> {
		const key = options.privateKey ? requestKey(await importPrivateKey(options.privateKey)) : undefined;
		const directory = await this.directory();
		const payload = { certificate: toBase64Url(certificateDer(certificate)), ...(options.reason !== undefined && { reason: options.reason }) };

		await this.#post(directory.revokeCert, payload, key ? { key } : {});
	}

	/** Read an order or authorization with POST-as-GET. */
	async #read<T>(url: string, signal?: AbortSignal): Promise<{ body: T; response: Response }> {
		return this.#retry(async () => {
			const response = await this.#post(url, undefined, signal ? { signal } : {});

			return { body: (await response.json()) as T, response };
		}, signal);
	}

	/** Check a resource until it leaves the waiting states or the deadline passes. */
	async #poll<T extends { status: string }>(url: string, waiting: string[], interval: number, deadline: number, signal?: AbortSignal): Promise<T> {
		for (;;) {
			const { body, response } = await this.#read<T>(url, signal);
			if (!waiting.includes(body.status)) return body;

			const now = Date.now();
			if (now >= deadline) throw new AcmeError(`The certificate authority still reports ${body.status}.`, { type: "timeout" });

			const suggested = retryAfter(response);
			const wait = suggested ? Math.min(Math.max(suggested.valueOf() - now, 0), MAX_WAIT) : interval;
			await sleep(Math.min(Math.max(wait, 100), deadline - now), signal);
		}
	}

	/** Build the challenge to publish for an authorization. */
	async #challengeFor(authorization: Authorization, types: ChallengeType[], thumbprint: string): Promise<{ challenge: Challenge; url: string }> {
		const identifier = authorization.identifier.value;
		const usable = types.filter((type) => (authorization.wildcard ? type === "dns-01" : authorization.identifier.type === "ip" ? type !== "dns-01" : true));

		for (const type of usable) {
			const offered = authorization.challenges.find((candidate) => candidate.type === type);
			if (!offered) continue;
			if (typeof offered.token !== "string" || !TOKEN.test(offered.token)) {
				throw new AcmeError(`The certificate authority sent an invalid ${type} token for ${identifier}.`, { type: "invalidChallenge" });
			}

			const keyAuthorization = `${offered.token}.${thumbprint}`;
			if (type === "http-01") {
				return {
					url: offered.url,
					challenge: { type, identifier, token: offered.token, keyAuthorization, path: `/.well-known/acme-challenge/${offered.token}` },
				};
			}

			return {
				url: offered.url,
				challenge: {
					type,
					identifier,
					wildcard: authorization.wildcard === true,
					token: offered.token,
					keyAuthorization,
					name: `_acme-challenge.${identifier}`,
					value: toBase64Url(await sha256(keyAuthorization)),
				},
			};
		}

		const offered = authorization.challenges.map((candidate) => candidate.type).join(", ") || "none";
		throw new AcmeError(`No usable challenge for ${authorization.wildcard ? "*." : ""}${identifier}. Offered: ${offered}.`, { type: "noUsableChallenge" });
	}

	/**
	 * Create an order, and try again without `replaces` when the certificate authority refuses it, for
	 * example because the old certificate was already replaced, came from another account or another
	 * certificate authority. Rate limits and lost connections are not retried.
	 */
	async #createOrder(identifiers: Identifier[], profile: string | undefined, replaces: string | undefined, signal?: AbortSignal): Promise<Response> {
		const payload = { identifiers, ...(profile && { profile }), ...(replaces && { replaces }) };
		const newOrder = (await this.directory()).newOrder;

		try {
			return await this.#post(newOrder, payload, signal ? { signal } : {});
		} catch (error) {
			if (!replaces || !(error instanceof AcmeError) || ["rateLimited", "network", "requestTimeout", "badNonce"].includes(error.code)) throw error;

			return this.#post(newOrder, { identifiers, ...(profile && { profile }) }, signal ? { signal } : {});
		}
	}

	/**
	 * Order a certificate, complete its challenges and download it.
	 *
	 * Every challenge is set before the certificate authority is asked to check any of them, so a
	 * wildcard and its base name can share one TXT record name. Challenges are cleared after validation,
	 * whether it worked or not.
	 *
	 * @param options Identifiers, challenge callbacks, key, profile and timing.
	 */
	async issue(options: IssueOptions): Promise<IssuedCertificate> {
		const { signal } = options;
		const identifiers = toIdentifiers(options.identifiers);
		const types = options.challengeTypes?.length ? options.challengeTypes : (["http-01"] as ChallengeType[]);
		const interval = Math.max(options.pollInterval ?? 2000, 100);
		const timeout = options.timeout ?? 300_000;

		if (identifiers.some((identifier) => identifier.value.startsWith("*.")) && !types.includes("dns-01")) {
			throw new TypeError("Wildcard certificates need the dns-01 challenge type.");
		}
		if (identifiers.some((identifier) => identifier.type === "ip") && !types.includes("http-01")) {
			throw new TypeError("IP address certificates need the http-01 challenge type.");
		}

		this.#requireAccount();
		const directory = await this.directory();
		if (options.profile && directory.meta?.profiles && !(options.profile in directory.meta.profiles)) {
			throw new TypeError(`Unknown profile ${options.profile}. Available: ${Object.keys(directory.meta.profiles).join(", ")}.`);
		}

		const replaces = options.replaces && directory.renewalInfo ? (certificateInfo(options.replaces).renewalId ?? undefined) : undefined;
		const certificateKey = await importPrivateKey(options.privateKey ?? (await generateKey(options.keyType)));
		if (equalBytes(certificateKey.spki, (await this.#accountKey()).spki)) throw new TypeError("The certificate key must not be the account key.");
		const orderResponse = await this.#createOrder(identifiers, options.profile, replaces, signal);
		const orderUrl = orderResponse.headers.get("location");
		if (!orderUrl) throw new AcmeError("The certificate authority did not return the order URL.", { status: orderResponse.status });

		let order = (await orderResponse.json()) as Order;
		const thumbprint = await jwkThumbprint((await this.#accountKey()).jwk as JsonWebKey);
		const published: SetChallenge[] = [];
		const requested = new Set(identifiers.map((identifier) => `${identifier.type}:${identifier.value}`));

		try {
			for (const authorizationUrl of order.authorizations) {
				const { body: authorization } = await this.#read<Authorization>(authorizationUrl, signal);
				const name = `${authorization.wildcard ? "*." : ""}${authorization.identifier?.value}`;
				if (!requested.has(`${authorization.identifier?.type}:${name}`)) {
					throw new AcmeError(`The certificate authority asked to validate ${name}, which was not requested.`, { type: "unexpectedIdentifier" });
				}
				if (authorization.status === "valid") continue;
				if (authorization.status !== "pending") {
					throw new AcmeError(`The authorization for ${authorization.identifier.value} is ${authorization.status}.`, { type: "authorizationNotPending" });
				}

				const { challenge, url } = await this.#challengeFor(authorization, types, thumbprint);
				signal?.throwIfAborted();
				await options.setChallenge(challenge);
				published.push({ challenge, url, authorization: authorizationUrl });
			}

			if (options.checkDns) {
				const check = options.checkDns === true ? {} : options.checkDns;
				await Promise.all(
					published.flatMap(({ challenge }) =>
						challenge.type === "dns-01" ? [waitForTxtRecord(challenge.name, challenge.value, { ...(signal && { signal }), ...check })] : [],
					),
				);
			}

			const validationDeadline = Date.now() + timeout;
			for (const entry of published) await this.#post(entry.url, {}, signal ? { signal } : {});

			const results = await Promise.allSettled(
				published.map(async (entry) => {
					const result = await this.#poll<Authorization>(entry.authorization, ["pending"], interval, validationDeadline, signal);
					if (result.status === "valid") return;

					const failed = result.challenges.find((candidate) => candidate.type === entry.challenge.type)?.error;
					const message = `Validation of ${result.wildcard ? "*." : ""}${entry.challenge.identifier} failed`;
					throw problemError(failed && { ...failed, detail: failed.detail ? `${message}: ${failed.detail}` : `${message}.` }, `${message}.`, 403);
				}),
			);
			const failure = results.find((result): result is PromiseRejectedResult => result.status === "rejected");
			if (failure) throw failure.reason;

			order = await this.#poll<Order>(orderUrl, ["pending"], interval, validationDeadline, signal);
		} finally {
			for (const entry of published) {
				try {
					await options.clearChallenge?.(entry.challenge);
				} catch {}
			}
		}

		const issuanceDeadline = Date.now() + timeout;
		if (order.status === "ready") {
			const csr = await createCsrDer(identifiers, certificateKey);
			const finalized = await this.#post(order.finalize, { csr: toBase64Url(csr) }, signal ? { signal } : {});
			order = (await finalized.json()) as Order;
			if (order.status === "processing" || order.status === "ready") {
				order = await this.#poll<Order>(orderUrl, ["processing", "ready"], interval, issuanceDeadline, signal);
			}
		}

		if (order.status !== "valid" || !order.certificate) throw problemError(order.error, `The order is ${order.status}.`, 403);

		const certificateUrl = order.certificate;
		const chain = await this.#retry(
			async () => (await this.#post(certificateUrl, undefined, { accept: "application/pem-certificate-chain", ...(signal && { signal }) })).text(),
			signal,
		);
		if (!certificateCovers(certificateInfo(chain), options.identifiers) || !equalBytes(certificatePublicKey(chain), certificateKey.spki)) {
			throw new AcmeError("The issued certificate does not match the requested identifiers and key.", { type: "certificateMismatch" });
		}

		return { certificate: chain, privateKey: options.privateKey ?? (await exportPrivateKey(certificateKey)), orderUrl };
	}
}
