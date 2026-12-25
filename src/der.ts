import { concatBytes, utf8 } from "./encoding.ts";

/** One DER element with its tag, the whole encoding and its content. */
export interface DerNode {
	/** Tag byte, such as 0x30 for SEQUENCE. */
	tag: number;
	/** Tag, length and content together. */
	bytes: Uint8Array;
	/** Content without the tag and length. */
	content: Uint8Array;
}

/** Encode a DER length. */
function encodeLength(size: number): Uint8Array {
	if (size < 0x80) return Uint8Array.of(size);

	const bytes: number[] = [];
	for (let value = size; value > 0; value = Math.floor(value / 256)) bytes.unshift(value & 0xff);

	return Uint8Array.of(0x80 | bytes.length, ...bytes);
}

/** Encode an element with the given tag byte around the joined content. */
export function tag(type: number, ...content: Uint8Array[]): Uint8Array {
	const body = concatBytes(...content);

	return concatBytes(Uint8Array.of(type), encodeLength(body.length), body);
}

/** Encode a SEQUENCE. */
export function sequence(...content: Uint8Array[]): Uint8Array {
	return tag(0x30, ...content);
}

/** Encode a SET. */
export function set(...content: Uint8Array[]): Uint8Array {
	return tag(0x31, ...content);
}

/** Encode an unsigned big-endian value as a minimal INTEGER. */
export function integer(value: Uint8Array): Uint8Array {
	let start = 0;
	while (start < value.length - 1 && value[start] === 0) start++;

	const trimmed = value.subarray(start);

	return (trimmed[0] ?? 0) & 0x80 ? tag(0x02, Uint8Array.of(0), trimmed) : tag(0x02, trimmed.length ? trimmed : Uint8Array.of(0));
}

/** Encode a dotted object identifier. */
export function objectIdentifier(dotted: string): Uint8Array {
	const parts = dotted.split(".").map(Number);
	const bytes = [40 * (parts[0] ?? 0) + (parts[1] ?? 0)];

	for (const part of parts.slice(2)) {
		const encoded = [part & 0x7f];
		for (let value = Math.floor(part / 128); value > 0; value = Math.floor(value / 128)) encoded.unshift((value & 0x7f) | 0x80);
		bytes.push(...encoded);
	}

	return tag(0x06, Uint8Array.from(bytes));
}

/** Encode a UTF8String. */
export function utf8String(value: string): Uint8Array {
	return tag(0x0c, utf8(value));
}

/** Encode an OCTET STRING. */
export function octetString(value: Uint8Array): Uint8Array {
	return tag(0x04, value);
}

/** Encode a BIT STRING with no unused bits. */
export function bitString(value: Uint8Array): Uint8Array {
	return tag(0x03, Uint8Array.of(0), value);
}

/** Encode NULL. */
export function nullValue(): Uint8Array {
	return Uint8Array.of(0x05, 0x00);
}

/** Read one element at the offset and return it with the offset after it. */
export function readNode(data: Uint8Array, offset = 0): { node: DerNode; next: number } {
	const type = data[offset];
	if (type === undefined) throw new TypeError("DER data ended early.");
	if ((type & 0x1f) === 0x1f) throw new TypeError("DER tags above 30 are not supported.");

	const first = data[offset + 1];
	if (first === undefined) throw new TypeError("DER data ended early.");

	let length = first;
	let header = 2;
	if (first & 0x80) {
		const count = first & 0x7f;
		if (count === 0) throw new TypeError("DER does not allow indefinite lengths.");
		if (count > 4) throw new TypeError("DER length is too large.");

		length = 0;
		for (let i = 0; i < count; i++) {
			const byte = data[offset + 2 + i];
			if (byte === undefined) throw new TypeError("DER data ended early.");
			length = length * 256 + byte;
		}
		if (length < 0x80 || (count > 1 && data[offset + 2] === 0)) throw new TypeError("DER length is not minimal.");
		header += count;
	}

	const end = offset + header + length;
	if (end > data.length) throw new TypeError("DER data ended early.");

	return { node: { tag: type, bytes: data.subarray(offset, end), content: data.subarray(offset + header, end) }, next: end };
}

/** Read data that holds exactly one element. */
export function parseDer(data: Uint8Array): DerNode {
	const { node, next } = readNode(data);
	if (next !== data.length) throw new TypeError("DER data has trailing bytes.");

	return node;
}

/** Read the elements inside a constructed element. */
export function children(node: DerNode): DerNode[] {
	if (!(node.tag & 0x20)) throw new TypeError("DER element is not constructed.");

	const result: DerNode[] = [];
	for (let offset = 0; offset < node.content.length;) {
		const { node: child, next } = readNode(node.content, offset);
		result.push(child);
		offset = next;
	}

	return result;
}

/** Decode the content of an OBJECT IDENTIFIER to dotted form. */
export function decodeObjectIdentifier(node: DerNode): string {
	if (node.tag !== 0x06 || node.content.length === 0) throw new TypeError("DER element is not an object identifier.");

	const parts: number[] = [];
	let value = 0;
	for (const byte of node.content) {
		value = value * 128 + (byte & 0x7f);
		if (!(byte & 0x80)) {
			if (parts.length === 0) parts.push(value < 80 ? Math.floor(value / 40) : 2, value < 80 ? value % 40 : value - 80);
			else parts.push(value);
			value = 0;
		}
	}

	return parts.join(".");
}
