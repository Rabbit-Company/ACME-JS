import { children, decodeObjectIdentifier, parseDer, type DerNode } from "./der.ts";
import { equalBytes, pemDecode, pemEncode, toBase64Url } from "./encoding.ts";
import { formatIp, toIdentifiers } from "./identifiers.ts";
import { importPrivateKey, type KeyInput } from "./keys.ts";

/** What a certificate covers and when it is valid. */
export interface CertificateInfo {
	/** DNS names from the subject alternative names, in lowercase. */
	domains: string[];
	/** IP addresses from the subject alternative names, in canonical form. */
	ips: string[];
	/** Start of the validity period. */
	notBefore: Date;
	/** End of the validity period. */
	notAfter: Date;
	/** Serial number as lowercase hexadecimal. */
	serialNumber: string;
	/** Common name of the issuer, or an empty string. */
	issuer: string;
	/** Certificate identifier for ACME Renewal Information, or null without an authority key identifier. */
	renewalId: string | null;
}

const COMMON_NAME = "2.5.4.3";
const SUBJECT_ALT_NAME = "2.5.29.17";
const AUTHORITY_KEY_IDENTIFIER = "2.5.29.35";

/** Return the DER bytes of the first certificate in PEM text or the bytes themselves. */
export function certificateDer(certificate: string | Uint8Array): Uint8Array {
	if (certificate instanceof Uint8Array) return certificate;

	const block = pemDecode(certificate).find((candidate) => candidate.label === "CERTIFICATE");
	if (!block) throw new TypeError("No certificate found in the PEM text.");

	return block.der;
}

/**
 * Split a PEM chain into its certificates, leaf first.
 *
 * @param chain PEM text with one or more certificates.
 */
export function splitCertificates(chain: string): string[] {
	return pemDecode(chain)
		.filter((block) => block.label === "CERTIFICATE")
		.map((block) => pemEncode("CERTIFICATE", block.der));
}

/** Decode an X.509 time. */
function decodeTime(node: DerNode): Date {
	const text = new TextDecoder().decode(node.content);
	const match =
		node.tag === 0x17
			? /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(text)
			: node.tag === 0x18
				? /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.\d+)?Z$/.exec(text)
				: null;
	if (!match) throw new TypeError("Certificate has an invalid validity time.");

	const year = node.tag === 0x17 ? (Number(match[1]) < 50 ? 2000 : 1900) + Number(match[1]) : Number(match[1]);
	const [month, day, hour, minute, second] = match.slice(2).map(Number) as [number, number, number, number, number];

	return new Date(Date.UTC(year, month - 1, day, hour, minute, second));
}

/** Decode a directory string value. */
function decodeString(node: DerNode): string {
	if (node.tag === 0x1e) {
		let text = "";
		for (let i = 0; i + 1 < node.content.length; i += 2) text += String.fromCharCode(((node.content[i] as number) << 8) | (node.content[i + 1] as number));
		return text;
	}
	if (node.tag === 0x14) return String.fromCharCode(...node.content);

	return new TextDecoder().decode(node.content);
}

/** Find the common name in a distinguished name. */
function commonName(name: DerNode): string {
	for (const rdn of children(name)) {
		for (const attribute of children(rdn)) {
			const [type, value] = children(attribute);
			if (type && value && decodeObjectIdentifier(type) === COMMON_NAME) return decodeString(value);
		}
	}

	return "";
}

/** Read the parts of a certificate this library uses. */
function parseCertificate(der: Uint8Array): { tbs: DerNode[]; spki: DerNode; extensions: Map<string, Uint8Array> } {
	const certificate = children(parseDer(der));
	const tbs = children(certificate[0] as DerNode);
	const fields = tbs[0]?.tag === 0xa0 ? tbs.slice(1) : tbs;
	if (fields.length < 6) throw new TypeError("Certificate is incomplete.");

	const extensions = new Map<string, Uint8Array>();
	const wrapper = fields.slice(6).find((field) => field.tag === 0xa3);
	if (wrapper) {
		for (const extension of children(children(wrapper)[0] as DerNode)) {
			const parts = children(extension);
			const value = parts[parts.length - 1] as DerNode;
			extensions.set(decodeObjectIdentifier(parts[0] as DerNode), value.content);
		}
	}

	return { tbs: fields, spki: fields[5] as DerNode, extensions };
}

/**
 * Read the names, validity and identifiers of a certificate.
 *
 * Only the first certificate is read when the text holds a chain.
 *
 * @param certificate Certificate in PEM form or as DER bytes.
 */
export function certificateInfo(certificate: string | Uint8Array): CertificateInfo {
	const { tbs, extensions } = parseCertificate(certificateDer(certificate));
	const serial = tbs[0] as DerNode;
	const [notBefore, notAfter] = children(tbs[3] as DerNode) as [DerNode, DerNode];
	const domains: string[] = [];
	const ips: string[] = [];

	const altNames = extensions.get(SUBJECT_ALT_NAME);
	if (altNames) {
		for (const name of children(parseDer(altNames))) {
			if (name.tag === 0x82) domains.push(new TextDecoder().decode(name.content).toLowerCase());
			else if (name.tag === 0x87 && (name.content.length === 4 || name.content.length === 16)) ips.push(formatIp(name.content));
		}
	}

	let renewalId: string | null = null;
	const authorityKey = extensions.get(AUTHORITY_KEY_IDENTIFIER);
	if (authorityKey) {
		const keyIdentifier = children(parseDer(authorityKey)).find((part) => part.tag === 0x80);
		if (keyIdentifier) renewalId = `${toBase64Url(keyIdentifier.content)}.${toBase64Url(serial.content)}`;
	}

	return {
		domains,
		ips,
		notBefore: decodeTime(notBefore),
		notAfter: decodeTime(notAfter),
		serialNumber: [...(serial.content.length > 1 && serial.content[0] === 0 ? serial.content.subarray(1) : serial.content)]
			.map((byte) => byte.toString(16).padStart(2, "0"))
			.join(""),
		issuer: commonName(tbs[2] as DerNode),
		renewalId,
	};
}

/** Whether a certificate name covers a host name, including a single label wildcard. */
function nameCovers(name: string, host: string): boolean {
	if (name === host) return true;
	if (!name.startsWith("*.") || host.startsWith("*.")) return false;

	const dot = host.indexOf(".");

	return dot > 0 && host.slice(dot + 1) === name.slice(2);
}

/**
 * Whether a certificate covers every identifier.
 *
 * @param info Certificate details from {@link certificateInfo}.
 * @param identifiers Host names, wildcards or IP addresses.
 */
export function certificateCovers(info: CertificateInfo, identifiers: string[]): boolean {
	return toIdentifiers(identifiers).every((identifier) =>
		identifier.type === "ip" ? info.ips.includes(identifier.value) : info.domains.some((name) => nameCovers(name, identifier.value)),
	);
}

/**
 * Whether a certificate should be renewed now.
 *
 * It returns true when the certificate no longer covers every identifier, or when less than a third of
 * its lifetime is left, but at most `renewBeforeDays` before it expires. A 90 day certificate renews
 * 30 days before it expires and a 6 day certificate after 4 days. When the certificate authority
 * supports it, {@link AcmeClient.renewalInfo} gives a better time.
 *
 * @param info Certificate details from {@link certificateInfo}.
 * @param identifiers Host names, wildcards or IP addresses the certificate must cover.
 * @param now Current time.
 * @param renewBeforeDays Most days before expiry to renew. Defaults to 30.
 */
export function needsRenewal(info: CertificateInfo, identifiers: string[], now: Date = new Date(), renewBeforeDays = 30): boolean {
	const lifetime = info.notAfter.valueOf() - info.notBefore.valueOf();
	const margin = Math.min(renewBeforeDays * 86_400_000, lifetime / 3);

	return !certificateCovers(info, identifiers) || info.notAfter.valueOf() - now.valueOf() < margin;
}

/** Return the DER encoded SubjectPublicKeyInfo of a certificate. */
export function certificatePublicKey(certificate: string | Uint8Array): Uint8Array {
	return parseCertificate(certificateDer(certificate)).spki.bytes;
}

/**
 * Whether a private key belongs to a certificate.
 *
 * @param certificate Certificate in PEM form or as DER bytes. The first certificate of a chain is used.
 * @param privateKey Private key in PEM form or as a JSON Web Key.
 */
export async function certificateMatchesKey(certificate: string | Uint8Array, privateKey: KeyInput): Promise<boolean> {
	return equalBytes(certificatePublicKey(certificate), (await importPrivateKey(privateKey)).spki);
}
