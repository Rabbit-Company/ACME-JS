import type { AcmeFetch } from "./client.ts";
import { AcmeError } from "./errors.ts";
import { requireSecureUrl } from "./urls.ts";

/** Public DNS-over-HTTPS resolvers with a JSON API, used when no other resolver is given. */
export const DOH_RESOLVERS: readonly string[] = ["https://cloudflare-dns.com/dns-query", "https://dns.google/resolve"];

/** Options for {@link waitForTxtRecord}. */
export interface DnsCheckOptions {
	/** DNS-over-HTTPS JSON endpoints that must all see the record. Defaults to Cloudflare and Google. */
	resolvers?: readonly string[];
	/**
	 * Custom lookup that returns every TXT value of a name, for example from the authoritative name
	 * servers through `node:dns`. Replaces `resolvers` when given.
	 */
	resolveTxt?: (name: string) => Promise<string[]>;
	/** Milliseconds to wait before giving up. Defaults to 120000. */
	timeout?: number;
	/** Milliseconds between lookups. Defaults to 5000. */
	interval?: number;
	/** Fetch function for DNS-over-HTTPS. Defaults to the global fetch. */
	fetch?: AcmeFetch;
	/** Milliseconds to wait for each DNS-over-HTTPS answer. Defaults to 10000. */
	requestTimeout?: number;
	/** Stops waiting. */
	signal?: AbortSignal;
}

/** Options for {@link resolveTxtOverHttps}. */
export interface DohLookupOptions {
	/** Fetch function. Defaults to the global fetch. */
	fetch?: AcmeFetch;
	/** Milliseconds to wait for the answer. Defaults to 10000. */
	requestTimeout?: number;
	/** Stops the request. */
	signal?: AbortSignal;
}

interface DohAnswer {
	type: number;
	data: string;
}

/** Read the text of a TXT record from its presentation form, joining quoted parts. */
export function parseTxtData(data: string): string {
	if (!data.startsWith('"')) return data;

	let text = "";
	for (const match of data.matchAll(/"((?:[^"\\]|\\.)*)"/g)) {
		text += (match[1] ?? "").replace(/\\(\d{3}|.)/g, (_, escaped: string) => (escaped.length === 3 ? String.fromCharCode(Number(escaped)) : escaped));
	}

	return text;
}

/**
 * Look up the TXT values of a name through a DNS-over-HTTPS JSON endpoint.
 *
 * Returns an empty list when the name or the record does not exist.
 *
 * @param name Record name, such as `_acme-challenge.example.com`.
 * @param resolver Endpoint such as `https://cloudflare-dns.com/dns-query`. Must use https.
 * @param options Fetch function, timeout and signal.
 */
export async function resolveTxtOverHttps(name: string, resolver: string, options: DohLookupOptions = {}): Promise<string[]> {
	const endpoint = requireSecureUrl(resolver, "DNS-over-HTTPS resolver");
	endpoint.searchParams.set("name", name);
	endpoint.searchParams.set("type", "TXT");
	const timeout = AbortSignal.timeout(Math.max(options.requestTimeout ?? 10_000, 1));
	const fetcher = options.fetch ?? ((input, init) => fetch(input, init));

	let response: Response;
	try {
		response = await fetcher(endpoint.href, {
			headers: { Accept: "application/dns-json" },
			redirect: "manual",
			signal: options.signal ? AbortSignal.any([options.signal, timeout]) : timeout,
		});
	} catch (error) {
		if (options.signal?.aborted) throw options.signal.reason;
		throw new Error(
			timeout.aborted
				? `${endpoint.host} did not answer in time.`
				: `Could not reach ${endpoint.host}: ${error instanceof Error ? error.message : String(error)}`,
		);
	}
	if (!response.ok) throw new Error(`${resolver} answered ${response.status}.`);

	const body = (await response.json()) as { Status?: number; Answer?: DohAnswer[] };
	if (body.Status === 3) return [];
	if (body.Status !== 0) throw new Error(`${resolver} answered with DNS status ${body.Status}.`);

	return (body.Answer ?? []).filter((answer) => answer.type === 16).map((answer) => parseTxtData(answer.data));
}

/** Wait for a time or until the signal aborts. */
function pause(milliseconds: number, signal?: AbortSignal): Promise<void> {
	return new Promise((resolve, reject) => {
		if (signal?.aborted) return reject(signal.reason);

		const abort = () => {
			clearTimeout(timer);
			reject(signal?.reason);
		};
		const timer = setTimeout(() => {
			signal?.removeEventListener("abort", abort);
			resolve();
		}, milliseconds);
		signal?.addEventListener("abort", abort, { once: true });
	});
}

/**
 * Wait until a TXT record can be seen with the given value.
 *
 * Use it in `setChallenge` for DNS validation, or pass `checkDns` to {@link AcmeClient.issue}. Public
 * resolvers cache missing records for a while, so create the record before the first lookup.
 *
 * @param name Record name, such as `_acme-challenge.example.com`.
 * @param value Expected TXT value.
 * @param options Resolvers, timing and signal.
 */
export async function waitForTxtRecord(name: string, value: string, options: DnsCheckOptions = {}): Promise<void> {
	const timeout = options.timeout ?? 120_000;
	const interval = Math.max(options.interval ?? 5_000, 100);
	const deadline = Date.now() + timeout;
	const lookups: { label: string; resolve: () => Promise<string[]> }[] = options.resolveTxt
		? [{ label: "the custom resolver", resolve: () => (options.resolveTxt as (name: string) => Promise<string[]>)(name) }]
		: (options.resolvers ?? DOH_RESOLVERS).map((resolver) => {
				requireSecureUrl(resolver, "DNS-over-HTTPS resolver");
				return {
					label: resolver,
					resolve: () =>
						resolveTxtOverHttps(name, resolver, {
							...(options.fetch && { fetch: options.fetch }),
							...(options.requestTimeout && { requestTimeout: options.requestTimeout }),
							...(options.signal && { signal: options.signal }),
						}),
				};
			});
	if (lookups.length === 0) throw new TypeError("At least one resolver is needed.");

	const pending = new Set(lookups);
	let lastProblem = "";

	for (;;) {
		options.signal?.throwIfAborted();
		await Promise.all(
			[...pending].map(async (lookup) => {
				try {
					if ((await lookup.resolve()).includes(value)) pending.delete(lookup);
					else lastProblem = `${lookup.label} does not see it yet`;
				} catch (error) {
					lastProblem = `${lookup.label} failed: ${error instanceof Error ? error.message : String(error)}`;
				}
			}),
		);
		if (pending.size === 0) return;

		const now = Date.now();
		if (now >= deadline) {
			throw new AcmeError(`The TXT record ${name} did not show the challenge within ${Math.round(timeout / 1000)} seconds. ${lastProblem}.`, {
				type: "dnsTimeout",
			});
		}
		await pause(Math.min(interval, deadline - now), options.signal);
	}
}
