/** Whether a host name is this machine. */
function isLoopback(hostname: string): boolean {
	const host = hostname.replace(/^\[|\]$/g, "").toLowerCase();

	return host === "localhost" || host.endsWith(".localhost") || host === "::1" || /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host);
}

/**
 * Parse a URL and require https, allowing plain http only for this machine, such as a local test
 * certificate authority.
 *
 * @param url URL to check.
 * @param purpose What the URL is for, used in the error message.
 */
export function requireSecureUrl(url: string, purpose: string): URL {
	let parsed: URL;
	try {
		parsed = new URL(url);
	} catch {
		throw new TypeError(`The ${purpose} ${String(url)} is not a valid URL.`);
	}

	if (parsed.protocol === "https:" || (parsed.protocol === "http:" && isLoopback(parsed.hostname))) return parsed;

	throw new TypeError(`The ${purpose} must use https: ${url}`);
}
