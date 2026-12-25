import { certificateCovers, certificateInfo, certificateMatchesKey, type CertificateInfo } from "./certificate.ts";
import { AcmeClient, type AcmeFetch, type Challenge, type ChallengeType, type ExternalAccountBinding } from "./client.ts";
import { directories } from "./directories.ts";
import { AcmeError } from "./errors.ts";
import type { DnsCheckOptions } from "./dns.ts";
import { toIdentifiers } from "./identifiers.ts";
import { generateKey, type KeyInput, type KeyType } from "./keys.ts";
import { requireSecureUrl } from "./urls.ts";

/** A certificate chain with its private key. */
export interface StoredCertificate {
	/** PEM chain, leaf first. */
	certificate: string;
	/** Private key in PEM form or as a JSON Web Key. */
	privateKey: KeyInput;
}

/** An account saved by {@link CertificateManager}. */
export interface StoredAccount {
	/** Directory the account belongs to. A different directory gets a new account. */
	directoryUrl: string;
	/** Account private key. */
	key: KeyInput;
	/** Account URL. */
	url: string;
}

/** Where {@link CertificateManager} keeps its account and certificate. Keep private keys out of logs and backups others can read. */
export interface CertificateStore {
	/** Load the active certificate, or null when there is none. */
	loadCertificate(): Promise<StoredCertificate | null>;
	/** Save a certificate that is about to become active. */
	saveCertificate(certificate: StoredCertificate): Promise<void>;
	/** Load the account, or null when there is none. */
	loadAccount(): Promise<StoredAccount | null>;
	/** Save a newly created account. */
	saveAccount(account: StoredAccount): Promise<void>;
	/** Load a certificate that was issued but not activated yet. Used with `beforeActivate` to finish after a restart. */
	loadPendingCertificate?(): Promise<StoredCertificate | null>;
	/** Save a certificate before `beforeActivate` runs. */
	savePendingCertificate?(certificate: StoredCertificate): Promise<void>;
	/** Remove the pending certificate once it is active. */
	clearPendingCertificate?(): Promise<void>;
}

/** Options for {@link CertificateManager}. */
export interface CertificateManagerOptions {
	/** Host names, wildcards or IP addresses the certificate must cover. */
	identifiers: string[];
	/** Storage for the account and the certificate. */
	store: CertificateStore;
	/** Directory URL of the certificate authority. Defaults to Let's Encrypt production. */
	directoryUrl?: string;
	/** Agreement to the terms of service, needed to create the account. Must be true. */
	termsOfServiceAgreed: boolean;
	/** Email addresses or mailto: URLs for the account. */
	contact?: string[];
	/** Credentials for certificate authorities that need External Account Binding. */
	externalAccountBinding?: ExternalAccountBinding;
	/** Challenge types in order of preference. Defaults to `["http-01"]`. */
	challengeTypes?: ChallengeType[];
	/** Publish a challenge. */
	setChallenge: (challenge: Challenge) => void | Promise<void>;
	/** Remove a published challenge. */
	clearChallenge?: (challenge: Challenge) => void | Promise<void>;
	/** Wait for DNS challenges to be visible before validation, like `checkDns` of {@link AcmeClient.issue}. */
	checkDns?: boolean | DnsCheckOptions;
	/** Type of new certificate keys. Defaults to P-256. Let's Encrypt's `mtcshortlived` profile needs `ML-DSA-44`. */
	keyType?: KeyType;
	/**
	 * Keep the private key of the stored certificate on renewal, for example for DANE TLSA records. The key is kept
	 * even after the certificate expired or when the identifiers changed. Issuance stops with an error when the stored
	 * key does not belong to the stored certificate, instead of switching to a new key.
	 */
	reuseKey?: boolean;
	/** Certificate profile. */
	profile?: string;
	/** Ask the certificate authority when to renew through ACME Renewal Information. Defaults to true. */
	useRenewalInfo?: boolean;
	/** Most days before expiry to renew without renewal information. Defaults to 30. */
	renewBeforeDays?: number;
	/** Milliseconds between checks. Defaults to 6 hours, which Let's Encrypt suggests for renewal information. */
	checkInterval?: number;
	/**
	 * Milliseconds to wait after each failure in a row. Defaults to 5 minutes, 15 minutes, 1 hour, 3 hours, then 6 hours.
	 * When the certificate authority names a later time, for example after a rate limit, the manager waits until then.
	 */
	retryDelays?: number[];
	/** Fetch function for the certificate authority. */
	fetch?: AcmeFetch;
	/** Milliseconds to wait for each answer from the certificate authority. Defaults to 30000. */
	requestTimeout?: number;
	/** Product name sent in the User-Agent header. */
	userAgent?: string;
	/** Start using a certificate, for example by loading it into the TLS server. Called once per certificate. */
	onCertificate: (certificate: StoredCertificate) => void | Promise<void>;
	/** Runs before a new certificate becomes active, for example to publish a DANE TLSA record. Throw to keep the old certificate. */
	beforeActivate?: (next: StoredCertificate, current: StoredCertificate | null) => Promise<void>;
	/** Runs after a new certificate became active, for example to remove an old TLSA record. Errors are logged and ignored. */
	afterActivate?: (next: StoredCertificate, previous: StoredCertificate | null) => Promise<void>;
	/** Runs on every check that keeps the current certificate, for example to make sure records that depend on it still exist. */
	reconcile?: (current: StoredCertificate) => Promise<void>;
	/** Called after a failed check with the time of the next attempt. */
	onError?: (error: unknown, retryAt: Date) => void;
	/** Receives progress messages. */
	log?: (message: string) => void;
}

/** What {@link CertificateManager} is doing. */
export interface CertificateStatus {
	/** `starting` before the first certificate, `ready` with a valid certificate, `renewing` during issuance and `failed` after an error. */
	state: "starting" | "ready" | "renewing" | "failed";
	/** Expiry of the active certificate. */
	notAfter: Date | null;
	/** When the active certificate will be renewed. */
	renewAt: Date | null;
	/** Message of the last error, cleared by the next success. */
	error: string | null;
	/** Time of the next check. */
	nextCheckAt: Date | null;
}

interface ValidCertificate {
	stored: StoredCertificate;
	info: CertificateInfo;
}

const DAY = 86_400_000;
const DEFAULT_RETRY_DELAYS = [5 * 60_000, 15 * 60_000, 60 * 60_000, 3 * 60 * 60_000, 6 * 60 * 60_000];
const MAX_TIMER = 2 ** 31 - 1;

/** Describe an error for logs. */
function describe(error: unknown): string {
	return error instanceof Error ? error.message : String(error);
}

/**
 * Keeps one certificate valid: issues it when missing, renews it at the time the certificate authority
 * suggests and retries with backoff after failures.
 *
 * @example
 * ```ts
 * import { CertificateManager, directories } from "@rabbit-company/acme";
 *
 * const manager = new CertificateManager({
 *   identifiers: ["mail.example.com"],
 *   directoryUrl: directories.letsEncrypt.production,
 *   termsOfServiceAgreed: true,
 *   store,
 *   setChallenge: (challenge) => {
 *     if (challenge.type === "http-01") challenges.set(challenge.token, challenge.keyAuthorization);
 *   },
 *   clearChallenge: (challenge) => {
 *     if (challenge.type === "http-01") challenges.delete(challenge.token);
 *   },
 *   onCertificate: ({ certificate, privateKey }) => server.setCertificate(certificate, privateKey),
 *   log: console.log,
 * });
 *
 * await manager.start();
 * ```
 */
export class CertificateManager {
	readonly #options: CertificateManagerOptions;
	readonly #directoryUrl: string;
	readonly #abort = new AbortController();
	#client: AcmeClient | null = null;
	#accountKey: KeyInput | null = null;
	#forgetAccount = false;
	#timer: ReturnType<typeof setTimeout> | null = null;
	#running: Promise<void> | null = null;
	#started = false;
	#stopped = false;
	#renewing = false;
	#failures = 0;
	#applied: string | null = null;
	#notAfter: Date | null = null;
	#renewAt: Date | null = null;
	#window: { start: number; end: number; renewAt: Date } | null = null;
	#error: string | null = null;
	#nextCheckAt: Date | null = null;

	/**
	 * Create a manager. Nothing happens until {@link CertificateManager.start} is called.
	 *
	 * @param options Identifiers, storage, challenge callbacks and hooks.
	 */
	constructor(options: CertificateManagerOptions) {
		toIdentifiers(options.identifiers);
		this.#options = options;
		this.#directoryUrl = requireSecureUrl(options.directoryUrl ?? directories.letsEncrypt.production, "directory URL").href;
	}

	/** What the manager is doing now. */
	get status(): CertificateStatus {
		return {
			state: this.#renewing ? "renewing" : this.#error !== null ? "failed" : this.#notAfter ? "ready" : "starting",
			notAfter: this.#notAfter,
			renewAt: this.#renewAt,
			error: this.#error,
			nextCheckAt: this.#nextCheckAt,
		};
	}

	/** Activate the stored certificate if it is still valid, then check in the background whether a new one is needed. */
	async start(): Promise<void> {
		if (this.#started || this.#stopped) return;
		this.#started = true;

		try {
			const current = await this.#current();
			if (current) await this.#apply(current);
		} catch (error) {
			this.#options.log?.(`Could not load the stored certificate: ${describe(error)}`);
		}

		this.#schedule(0);
	}

	/** Stop checking and cancel an issuance that is running. A stopped manager cannot be started again. */
	stop(): void {
		this.#stopped = true;
		this.#clearTimer();
		this.#abort.abort(new Error("The certificate manager was stopped."));
	}

	/** Get a new certificate now, even if the current one is still fine. Rejects when issuance fails. */
	renewNow(): Promise<void> {
		return this.#queue(true);
	}

	/** Check again now, for example after fixing the cause of a failure, without waiting for the retry delay. */
	retry(): void {
		if (this.#stopped) return;
		this.#failures = 0;
		this.#queue(false).catch(() => undefined);
	}

	/** Run one check after the one in progress, or join it when nothing is forced. */
	#queue(force: boolean): Promise<void> {
		const previous = this.#running;
		if (previous && !force) return previous;

		const tracked: Promise<void> = (previous ? previous.catch(() => undefined) : Promise.resolve())
			.then(() => this.#check(force))
			.finally(() => {
				if (this.#running === tracked) this.#running = null;
			});
		this.#running = tracked;

		return tracked;
	}

	#clearTimer(): void {
		if (this.#timer !== null) clearTimeout(this.#timer);
		this.#timer = null;
		this.#nextCheckAt = null;
	}

	#schedule(delay: number): void {
		this.#clearTimer();
		if (this.#stopped) return;

		const wait = Math.max(0, Math.min(delay, MAX_TIMER));
		this.#nextCheckAt = new Date(Date.now() + wait);
		const timer = setTimeout(() => {
			this.#timer = null;
			this.#queue(false).catch(() => undefined);
		}, wait);
		if (typeof timer === "number") (globalThis as { Deno?: { unrefTimer?: (id: number) => void } }).Deno?.unrefTimer?.(timer);
		else (timer as { unref?: () => void }).unref?.();
		this.#timer = timer;
	}

	/** Check a stored certificate and return it with its details when it is usable for the identifiers. */
	async #validate(stored: StoredCertificate | null | undefined): Promise<ValidCertificate | null> {
		if (!stored) return null;

		try {
			const info = certificateInfo(stored.certificate);
			if (info.notAfter.valueOf() <= Date.now() || !certificateCovers(info, this.#options.identifiers)) return null;
			if (!(await certificateMatchesKey(stored.certificate, stored.privateKey))) return null;

			return { stored, info };
		} catch {
			return null;
		}
	}

	async #current(): Promise<ValidCertificate | null> {
		return this.#validate(await this.#options.store.loadCertificate());
	}

	async #check(force: boolean): Promise<void> {
		if (this.#stopped) return;
		this.#clearTimer();
		const interval = this.#options.checkInterval ?? 6 * 3_600_000;

		try {
			const current = await this.#current();
			if (current) await this.#apply(current);

			if (await this.#resumePending(current)) {
				this.#succeeded(interval);
				return;
			}

			if (current && !force) {
				const renewAt = await this.#renewalTime(current);
				this.#renewAt = renewAt;
				const wait = renewAt.valueOf() - Date.now();
				if (wait > 0) {
					await this.#options.reconcile?.(current.stored);
					this.#succeeded(Math.min(wait, interval));
					return;
				}
			}

			await this.#issue(current);
			const fresh = await this.#current();
			this.#renewAt = fresh ? await this.#renewalTime(fresh) : null;
			this.#succeeded(this.#renewAt ? Math.min(Math.max(this.#renewAt.valueOf() - Date.now(), 60_000), interval) : interval);
		} catch (error) {
			if (this.#stopped) return;

			const delays = this.#options.retryDelays?.length ? this.#options.retryDelays : DEFAULT_RETRY_DELAYS;
			let delay = delays[Math.min(this.#failures, delays.length - 1)] as number;
			if (error instanceof AcmeError) {
				if (error.retryAfter) delay = Math.max(delay, error.retryAfter.valueOf() - Date.now());
				if (error.code === "accountDoesNotExist") {
					this.#client = null;
					this.#forgetAccount = true;
					this.#options.log?.("The stored account no longer exists at the certificate authority. A new account will be created");
				}
			}
			this.#failures++;
			this.#error = describe(error);
			this.#schedule(delay);
			const retryAt = new Date(Date.now() + delay);
			this.#options.log?.(`Could not get a certificate for ${this.#options.identifiers.join(", ")}: ${this.#error}. Trying again at ${retryAt.toISOString()}`);
			this.#options.onError?.(error, retryAt);
			throw error;
		}
	}

	#succeeded(nextCheck: number): void {
		this.#failures = 0;
		this.#error = null;
		this.#schedule(nextCheck);
	}

	/** Renewal time from the certificate authority, or a third of the lifetime before expiry. */
	async #renewalTime(current: ValidCertificate): Promise<Date> {
		const { notBefore, notAfter } = current.info;
		const margin = Math.min((this.#options.renewBeforeDays ?? 30) * DAY, (notAfter.valueOf() - notBefore.valueOf()) / 3);
		const fallback = new Date(notAfter.valueOf() - margin);
		if (this.#options.useRenewalInfo === false) return fallback;

		try {
			const window = await (await this.#baseClient()).renewalInfo(current.stored.certificate);
			if (!window) return fallback;

			if (this.#window && this.#window.start === window.start.valueOf() && this.#window.end === window.end.valueOf()) return this.#window.renewAt;
			this.#window = { start: window.start.valueOf(), end: window.end.valueOf(), renewAt: window.renewAt };
			if (window.explanationUrl) this.#options.log?.(`The renewal window moved: ${window.explanationUrl}`);

			return window.renewAt;
		} catch (error) {
			this.#options.log?.(`Could not read renewal information, using the expiry date instead: ${describe(error)}`);
			return fallback;
		}
	}

	/** A client with the stored account key, or a new key that is saved once the account exists. */
	async #baseClient(): Promise<AcmeClient> {
		if (this.#client) return this.#client;

		const stored = this.#forgetAccount ? null : await this.#options.store.loadAccount();
		const usable = stored && stored.url && stored.key && this.#sameDirectory(stored.directoryUrl) ? stored : null;
		this.#accountKey = usable ? usable.key : await generateKey();
		this.#client = new AcmeClient({
			directoryUrl: this.#directoryUrl,
			accountKey: this.#accountKey,
			...(usable && { accountUrl: usable.url }),
			...(this.#options.fetch && { fetch: this.#options.fetch }),
			...(this.#options.userAgent && { userAgent: this.#options.userAgent }),
			...(this.#options.requestTimeout && { requestTimeout: this.#options.requestTimeout }),
		});

		return this.#client;
	}

	#sameDirectory(url: string): boolean {
		try {
			return new URL(url).href === this.#directoryUrl;
		} catch {
			return false;
		}
	}

	async #accountClient(): Promise<AcmeClient> {
		const client = await this.#baseClient();
		if (client.accountUrl) return client;

		const account = await client.createAccount({
			termsOfServiceAgreed: this.#options.termsOfServiceAgreed,
			...(this.#options.contact && { contact: this.#options.contact }),
			...(this.#options.externalAccountBinding && { externalAccountBinding: this.#options.externalAccountBinding }),
		});
		await this.#options.store.saveAccount({ directoryUrl: this.#directoryUrl, key: this.#accountKey as KeyInput, url: account.url });
		this.#forgetAccount = false;

		return client;
	}

	async #issue(current: ValidCertificate | null): Promise<void> {
		const options = this.#options;
		this.#renewing = true;

		try {
			const privateKey = await this.#reusableKey(current);
			const client = await this.#accountClient();
			options.log?.(`Requesting a certificate for ${options.identifiers.join(", ")}`);
			const issued = await client.issue({
				identifiers: options.identifiers,
				setChallenge: options.setChallenge,
				signal: this.#abort.signal,
				...(options.clearChallenge && { clearChallenge: options.clearChallenge }),
				...(options.challengeTypes && { challengeTypes: options.challengeTypes }),
				...(options.checkDns && { checkDns: options.checkDns }),
				...(options.keyType && { keyType: options.keyType }),
				...(options.profile && { profile: options.profile }),
				...(privateKey && { privateKey }),
				...(current && { replaces: current.stored.certificate }),
			});
			if (this.#stopped) return;

			await this.#activate({ certificate: issued.certificate, privateKey: issued.privateKey }, current?.stored ?? null);
			options.log?.(`Got a certificate for ${options.identifiers.join(", ")}, valid until ${this.#notAfter?.toISOString().slice(0, 10)}`);
		} finally {
			this.#renewing = false;
		}
	}

	/** The key to keep when `reuseKey` is on: the key of the stored certificate, even when it expired or covers other names. */
	async #reusableKey(current: ValidCertificate | null): Promise<KeyInput | undefined> {
		if (!this.#options.reuseKey) return undefined;
		if (current) return current.stored.privateKey;

		const stored = await this.#options.store.loadCertificate();
		if (!stored) return undefined;

		const matches = await certificateMatchesKey(stored.certificate, stored.privateKey).catch(() => false);
		if (!matches)
			throw new Error("The stored private key does not belong to the stored certificate, so reuseKey cannot keep it. Fix or remove the stored certificate.");
		this.#options.log?.("Keeping the private key of the stored certificate, which is expired or covers other names");

		return stored.privateKey;
	}

	/** Activate a certificate left pending by a restart between `beforeActivate` and saving it. */
	async #resumePending(current: ValidCertificate | null): Promise<boolean> {
		const { store, beforeActivate } = this.#options;
		if (!beforeActivate || !store.loadPendingCertificate) return false;

		const pending = await store.loadPendingCertificate();
		if (!pending) return false;

		const valid = await this.#validate(pending);
		if (!valid || valid.stored.certificate === current?.stored.certificate) {
			await store.clearPendingCertificate?.();
			return false;
		}

		this.#options.log?.("Finishing the activation of a certificate issued before a restart");
		await this.#activate(valid.stored, current?.stored ?? null);

		return true;
	}

	async #activate(next: StoredCertificate, current: StoredCertificate | null): Promise<void> {
		const { store, beforeActivate, afterActivate } = this.#options;
		if (beforeActivate) {
			await store.savePendingCertificate?.(next);
			await beforeActivate(next, current);
		}
		if (this.#stopped) return;

		await store.saveCertificate(next);
		await store.clearPendingCertificate?.();
		this.#window = null;
		this.#renewAt = null;
		await this.#apply({ stored: next, info: certificateInfo(next.certificate) });

		if (afterActivate) {
			try {
				await afterActivate(next, current);
			} catch (error) {
				this.#options.log?.(`afterActivate failed: ${describe(error)}`);
			}
		}
	}

	async #apply(valid: ValidCertificate): Promise<void> {
		this.#notAfter = valid.info.notAfter;
		if (this.#stopped || this.#applied === valid.stored.certificate) return;

		await this.#options.onCertificate(valid.stored);
		this.#applied = valid.stored.certificate;
	}
}
