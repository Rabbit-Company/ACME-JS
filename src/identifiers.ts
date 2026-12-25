/** An identifier in an order: a DNS name or an IP address. */
export interface Identifier {
	/** `dns` for host names, including wildcards, or `ip` for IP addresses. */
	type: "dns" | "ip";
	/** Lowercase host name without a trailing dot, or an IP address in canonical form. */
	value: string;
}

/** Parse an IPv4 address in dotted decimal form. */
function parseIpv4(text: string): Uint8Array | null {
	const parts = text.split(".");
	if (parts.length !== 4) return null;

	const bytes = new Uint8Array(4);
	for (let i = 0; i < 4; i++) {
		const part = parts[i] as string;
		if (!/^(0|[1-9][0-9]{0,2})$/.test(part) || Number(part) > 255) return null;
		bytes[i] = Number(part);
	}

	return bytes;
}

/** Parse an IPv6 address, with or without brackets, zero compression and an embedded IPv4 address. */
function parseIpv6(input: string): Uint8Array | null {
	const text = input.startsWith("[") && input.endsWith("]") ? input.slice(1, -1) : input;
	if (!text.includes(":") || !/^[0-9A-Fa-f:.]+$/.test(text)) return null;

	const halves = text.split("::");
	if (halves.length > 2) return null;

	const groups = (half: string): number[] | null => {
		if (half === "") return [];

		const result: number[] = [];
		const parts = half.split(":");
		for (let i = 0; i < parts.length; i++) {
			const part = parts[i] as string;
			if (i === parts.length - 1 && part.includes(".")) {
				const ipv4 = parseIpv4(part);
				if (!ipv4) return null;
				result.push(((ipv4[0] as number) << 8) | (ipv4[1] as number), ((ipv4[2] as number) << 8) | (ipv4[3] as number));
			} else {
				if (!/^[0-9A-Fa-f]{1,4}$/.test(part)) return null;
				result.push(parseInt(part, 16));
			}
		}

		return result;
	};

	const head = groups(halves[0] as string);
	const tail = halves.length === 2 ? groups(halves[1] as string) : [];
	if (!head || !tail) return null;

	const missing = 8 - head.length - tail.length;
	if (halves.length === 2 ? missing < 1 : missing !== 0) return null;

	const all = [...head, ...new Array<number>(halves.length === 2 ? missing : 0).fill(0), ...tail];
	const bytes = new Uint8Array(16);
	all.forEach((group, i) => {
		bytes[i * 2] = group >> 8;
		bytes[i * 2 + 1] = group & 0xff;
	});

	return bytes;
}

/** Parse an IPv4 or IPv6 address to its 4 or 16 bytes, or return null for anything else. */
export function parseIp(text: string): Uint8Array | null {
	return parseIpv4(text) ?? parseIpv6(text);
}

/** Format 4 or 16 address bytes in canonical form, with IPv6 compressed as RFC 5952 describes. */
export function formatIp(bytes: Uint8Array): string {
	if (bytes.length === 4) return [...bytes].join(".");
	if (bytes.length !== 16) throw new TypeError("An IP address has 4 or 16 bytes.");

	const groups = Array.from({ length: 8 }, (_, i) => ((bytes[i * 2] as number) << 8) | (bytes[i * 2 + 1] as number));
	let bestStart = -1;
	let bestLength = 0;
	for (let i = 0; i < 8;) {
		if (groups[i] !== 0) {
			i++;
			continue;
		}

		let end = i;
		while (end < 8 && groups[end] === 0) end++;
		if (end - i > bestLength) {
			bestStart = i;
			bestLength = end - i;
		}
		i = end;
	}

	const hex = groups.map((group) => group.toString(16));
	if (bestLength < 2) return hex.join(":");

	return `${hex.slice(0, bestStart).join(":")}::${hex.slice(bestStart + bestLength).join(":")}`;
}

/** Convert a host name to lowercase ASCII, using punycode for international names. */
function asciiHost(name: string): string {
	if (/^[\x21-\x7e]*$/.test(name)) return name.toLowerCase();
	if (!/^[\p{L}\p{N}\p{M}.-]+$/u.test(name)) throw new TypeError(`${name} is not a valid host name.`);

	try {
		return new URL(`http://${name}`).hostname;
	} catch {
		throw new TypeError(`${name} is not a valid host name.`);
	}
}

/** Turn a host name, wildcard or IP address into an order identifier, or throw if it cannot be in a certificate. */
export function toIdentifier(input: string): Identifier {
	if (typeof input !== "string") throw new TypeError("Identifiers must be strings.");

	const text = input.trim();
	const ip = parseIp(text);
	if (ip) return { type: "ip", value: formatIp(ip) };

	const wildcard = text.startsWith("*.");
	const name = asciiHost((wildcard ? text.slice(2) : text).replace(/\.$/, ""));
	const labels = name.split(".");
	const valid =
		name.length > 0 &&
		name.length <= (wildcard ? 251 : 253) &&
		labels.length >= 2 &&
		labels.every((label) => /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) &&
		!/^[0-9]+$/.test(labels[labels.length - 1] as string);
	if (!valid) throw new TypeError(`${input} is not a host name or IP address that can be in a certificate.`);

	return { type: "dns", value: wildcard ? `*.${name}` : name };
}

/** Turn a list of names into order identifiers, in order and without duplicates. */
export function toIdentifiers(inputs: string[]): Identifier[] {
	if (!Array.isArray(inputs) || inputs.length === 0) throw new TypeError("A certificate needs at least one identifier.");

	const seen = new Set<string>();
	const result: Identifier[] = [];
	for (const input of inputs) {
		const identifier = toIdentifier(input);
		const key = `${identifier.type}:${identifier.value}`;
		if (!seen.has(key)) {
			seen.add(key);
			result.push(identifier);
		}
	}

	return result;
}
