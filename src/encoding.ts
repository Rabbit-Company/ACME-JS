/** Encode bytes or UTF-8 text as unpadded base64url text. */
export function toBase64Url(value: Uint8Array | string): string {
	return toBase64(value).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** Encode bytes or UTF-8 text as padded base64 text. */
export function toBase64(value: Uint8Array | string): string {
	const bytes = typeof value === "string" ? utf8(value) : value;
	let binary = "";
	for (let i = 0; i < bytes.length; i += 0x8000) binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));

	return btoa(binary);
}

/** Decode base64url or base64 text, with or without padding, and reject malformed input. */
export function fromBase64Url(text: string): Uint8Array {
	const normalized = typeof text === "string" ? text.trim().replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_") : "";
	if (!/^[A-Za-z0-9_-]*$/.test(normalized) || normalized.length % 4 === 1) throw new TypeError("Value is not base64url.");

	const base64 = normalized.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (normalized.length % 4)) % 4);

	return Uint8Array.from(atob(base64), (character) => character.charCodeAt(0));
}

/** Encode text as UTF-8 bytes. */
export function utf8(text: string): Uint8Array {
	return new TextEncoder().encode(text);
}

/** Copy bytes into an array backed by a regular ArrayBuffer. */
export function plain(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
	return new Uint8Array(bytes);
}

/** Join byte arrays in the order supplied. */
export function concatBytes(...parts: Uint8Array[]): Uint8Array {
	const result = new Uint8Array(parts.reduce((length, part) => length + part.length, 0));
	let offset = 0;
	for (const part of parts) {
		result.set(part, offset);
		offset += part.length;
	}

	return result;
}

/** Compare two byte arrays without returning early for different byte values. */
export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
	if (a.length !== b.length) return false;

	let difference = 0;
	for (let i = 0; i < a.length; i++) difference |= (a[i] as number) ^ (b[i] as number);

	return difference === 0;
}

/** Hash bytes or UTF-8 text with SHA-256. */
export async function sha256(value: Uint8Array | string): Promise<Uint8Array> {
	return new Uint8Array(await crypto.subtle.digest("SHA-256", plain(typeof value === "string" ? utf8(value) : value)));
}

/** A PEM block with its label and DER content. */
export interface PemBlock {
	/** Label between BEGIN and END, such as CERTIFICATE or PRIVATE KEY. */
	label: string;
	/** Decoded DER bytes. */
	der: Uint8Array;
}

/** Wrap DER bytes in a PEM block with 64 character lines. */
export function pemEncode(label: string, der: Uint8Array): string {
	const lines = toBase64(der).match(/.{1,64}/g) ?? [];

	return `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----\n`;
}

/** Read every PEM block in the text, in order. */
export function pemDecode(text: string): PemBlock[] {
	if (typeof text !== "string") throw new TypeError("PEM text must be a string.");

	const blocks: PemBlock[] = [];
	for (const match of text.matchAll(/-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/g)) {
		const body = (match[2] ?? "").replace(/\s+/g, "");
		if (!/^[A-Za-z0-9+/]*={0,2}$/.test(body)) throw new TypeError(`The ${match[1]} PEM block is not base64.`);
		blocks.push({ label: match[1] as string, der: fromBase64Url(body) });
	}

	return blocks;
}
