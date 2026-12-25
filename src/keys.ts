import { children, decodeObjectIdentifier, integer, nullValue, objectIdentifier, octetString, parseDer, sequence, tag, type DerNode } from "./der.ts";
import { pemDecode, pemEncode, plain, sha256, toBase64Url, utf8 } from "./encoding.ts";

/**
 * Key types for account and certificate keys.
 *
 * `ML-DSA-44` is a post-quantum signature key for certificates only, such as Let's Encrypt's `mtcshortlived`
 * profile. It needs ML-DSA in Web Crypto, which Node.js 24 and later, Deno and Bun have.
 */
export type KeyType = "P-256" | "P-384" | "RSA-2048" | "RSA-3072" | "RSA-4096" | "ML-DSA-44";

/** A private key in PEM form or as a private JSON Web Key. */
export type KeyInput = string | JsonWebKey;

/** A private key imported into Web Crypto with the details needed to sign. */
export interface ImportedKey {
	/** JWS algorithm for this key. */
	alg: "ES256" | "ES384" | "RS256" | "ML-DSA-44";
	/** Private key for signing. */
	privateKey: CryptoKey;
	/** Public JSON Web Key with only the required members, in the order RFC 7638 uses. */
	jwk: Record<string, string>;
	/** DER encoded SubjectPublicKeyInfo. */
	spki: Uint8Array;
	/** Signature parameters for Web Crypto. */
	signing: Algorithm | EcdsaParams;
}

/** Key families this library imports. */
type Family = "EC" | "RSA" | "ML-DSA-44";

const EC_PUBLIC_KEY = "1.2.840.10045.2.1";
const RSA_ENCRYPTION = "1.2.840.113549.1.1.1";
const CURVES: Record<string, "P-256" | "P-384"> = { "1.2.840.10045.3.1.7": "P-256", "1.3.132.0.34": "P-384" };
const CURVE_OIDS: Record<"P-256" | "P-384", string> = { "P-256": "1.2.840.10045.3.1.7", "P-384": "1.3.132.0.34" };
const ML_DSA_44 = "2.16.840.1.101.3.4.3.17";
const ML_DSA_SEED_LENGTH = 32;

/** Web Crypto import parameters for a key family and curve. */
function importParams(family: Family, curve?: string): Algorithm | RsaHashedImportParams | EcKeyImportParams {
	if (family === "ML-DSA-44") return { name: "ML-DSA-44" };
	if (family === "RSA") return { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" };
	if (curve !== "P-256" && curve !== "P-384") throw new TypeError("Only P-256 and P-384 elliptic curve keys are supported.");

	return { name: "ECDSA", namedCurve: curve };
}

/** Find the curve named in the algorithm parameters of a key. */
function curveOf(parameters: DerNode | undefined): "P-256" | "P-384" {
	const curve = parameters && parameters.tag === 0x06 ? CURVES[decodeObjectIdentifier(parameters)] : undefined;
	if (!curve) throw new TypeError("Only P-256 and P-384 elliptic curve keys are supported.");

	return curve;
}

/** Run a Web Crypto ML-DSA call and explain a missing implementation. */
async function withMlDsa<T>(task: () => Promise<T>): Promise<T> {
	try {
		return await task();
	} catch (error) {
		if (error instanceof DOMException && error.name === "NotSupportedError") {
			throw new TypeError("ML-DSA-44 keys need ML-DSA in Web Crypto, which Node.js 24 and later, Deno and Bun have.");
		}
		throw error;
	}
}

/**
 * Rewrite an ML-DSA-44 PKCS#8 private key to the seed only form every runtime imports.
 *
 * The seed form and the form with both the seed and the expanded key are read. Keys without their seed are refused.
 */
function mlDsaPkcs8(algorithm: DerNode[], privateKey: DerNode | undefined): Uint8Array {
	if (algorithm.length !== 1) throw new TypeError("ML-DSA-44 keys must not have algorithm parameters.");
	if (!privateKey || privateKey.tag !== 0x04) throw new TypeError("The ML-DSA-44 private key is malformed.");

	const choice = parseDer(privateKey.content);
	const first = choice.tag === 0x30 ? children(choice)[0] : undefined;
	const seed = choice.tag === 0x80 ? choice.content : first?.tag === 0x04 ? first.content : undefined;
	if (choice.tag === 0x04) throw new TypeError("ML-DSA-44 keys without their seed are not supported. Export the key with its seed.");
	if (!seed || seed.length !== ML_DSA_SEED_LENGTH) throw new TypeError("The ML-DSA-44 private key is malformed.");

	return sequence(integer(Uint8Array.of(0)), sequence(objectIdentifier(ML_DSA_44)), octetString(tag(0x80, seed)));
}

/** Read a PEM private key as PKCS#8, converting SEC1 and PKCS#1 keys. */
function pkcs8FromPem(pem: string): { der: Uint8Array; family: Family; curve?: "P-256" | "P-384" } {
	const block = pemDecode(pem).find((candidate) => candidate.label.endsWith("PRIVATE KEY"));
	if (!block) throw new TypeError("No private key found in the PEM text.");
	if (block.label === "ENCRYPTED PRIVATE KEY") throw new TypeError("Encrypted private keys are not supported. Decrypt the key first.");

	if (block.label === "EC PRIVATE KEY") {
		const parts = children(parseDer(block.der));
		const parameters = parts.find((part) => part.tag === 0xa0);
		const curve = curveOf(parameters ? children(parameters)[0] : undefined);
		const der = sequence(integer(Uint8Array.of(0)), sequence(objectIdentifier(EC_PUBLIC_KEY), objectIdentifier(CURVE_OIDS[curve])), octetString(block.der));

		return { der, family: "EC", curve };
	}

	if (block.label === "RSA PRIVATE KEY") {
		return { der: sequence(integer(Uint8Array.of(0)), sequence(objectIdentifier(RSA_ENCRYPTION), nullValue()), octetString(block.der)), family: "RSA" };
	}

	if (block.label !== "PRIVATE KEY") throw new TypeError(`${block.label} keys are not supported.`);

	const parts = children(parseDer(block.der));
	const algorithm = children(parts[1] as DerNode);
	const oid = decodeObjectIdentifier(algorithm[0] as DerNode);
	if (oid === RSA_ENCRYPTION) return { der: block.der, family: "RSA" };
	if (oid === EC_PUBLIC_KEY) return { der: block.der, family: "EC", curve: curveOf(algorithm[1]) };
	if (oid === ML_DSA_44) return { der: mlDsaPkcs8(algorithm, parts[2]), family: "ML-DSA-44" };

	throw new TypeError("Only ECDSA, RSA and ML-DSA-44 private keys are supported.");
}

/** Keep only the public members of a JSON Web Key, in lexicographic order. */
function publicMembers(jwk: JsonWebKey): Record<string, string> {
	if (jwk.kty === "EC" && jwk.crv && jwk.x && jwk.y) return { crv: jwk.crv, kty: "EC", x: jwk.x, y: jwk.y };
	if (jwk.kty === "RSA" && jwk.e && jwk.n) return { e: jwk.e, kty: "RSA", n: jwk.n };
	const pub = (jwk as { pub?: string }).pub;
	if (jwk.kty === "AKP" && jwk.alg === "ML-DSA-44" && pub) return { alg: "ML-DSA-44", kty: "AKP", pub };

	throw new TypeError("The key is missing its public members.");
}

/**
 * Import a private key in PEM form (PKCS#8, SEC1 or PKCS#1) or as a private JSON Web Key.
 *
 * @param key PEM text or a JSON Web Key with its private member `d`, or `priv` for ML-DSA-44.
 */
export async function importPrivateKey(key: KeyInput): Promise<ImportedKey> {
	let material: { format: "pkcs8"; der: Uint8Array } | { format: "jwk"; jwk: JsonWebKey };
	let family: Family;
	let curve: string | undefined;

	if (typeof key === "string") {
		const parsed = pkcs8FromPem(key);
		family = parsed.family;
		curve = parsed.curve;
		material = { format: "pkcs8", der: parsed.der };
	} else if (key && typeof key === "object" && (key.kty === "EC" || key.kty === "RSA") && key.d) {
		family = key.kty;
		curve = key.crv;
		const { alg: _alg, key_ops: _ops, use: _use, ext: _ext, ...rest } = key;
		material = { format: "jwk", jwk: rest };
	} else if (key && typeof key === "object" && key.kty === "AKP" && key.alg === "ML-DSA-44" && (key as { priv?: string }).priv) {
		family = "ML-DSA-44";
		const { key_ops: _ops, use: _use, ext: _ext, ...rest } = key;
		material = { format: "jwk", jwk: rest };
	} else {
		throw new TypeError("A private key must be PEM text or a private JSON Web Key.");
	}

	const params = importParams(family, curve);
	const load = async () => {
		const privateKey =
			material.format === "pkcs8"
				? await crypto.subtle.importKey("pkcs8", plain(material.der), params, true, ["sign"])
				: await crypto.subtle.importKey("jwk", material.jwk, params, true, ["sign"]);
		const jwk = publicMembers(await crypto.subtle.exportKey("jwk", privateKey));
		const publicKey = await crypto.subtle.importKey("jwk", { ...jwk, ext: true } as JsonWebKey, params, true, ["verify"]);

		return { privateKey, jwk, spki: new Uint8Array(await crypto.subtle.exportKey("spki", publicKey)) };
	};
	const { privateKey, jwk, spki } = family === "ML-DSA-44" ? await withMlDsa(load) : await load();

	if (family === "ML-DSA-44") return { alg: "ML-DSA-44", privateKey, jwk, spki, signing: { name: "ML-DSA-44" } };
	if (family === "RSA") {
		if (bitLength(jwk.n as string) < 2048) throw new TypeError("RSA keys must have at least 2048 bits.");
		return { alg: "RS256", privateKey, jwk, spki, signing: { name: "RSASSA-PKCS1-v1_5" } };
	}

	return curve === "P-384"
		? { alg: "ES384", privateKey, jwk, spki, signing: { name: "ECDSA", hash: "SHA-384" } }
		: { alg: "ES256", privateKey, jwk, spki, signing: { name: "ECDSA", hash: "SHA-256" } };
}

/** Number of bits in a base64url encoded big-endian number. */
function bitLength(value: string): number {
	const padded = value.replace(/-/g, "+").replace(/_/g, "/");
	const bytes = atob(padded + "=".repeat((4 - (padded.length % 4)) % 4));
	let leading = 0;
	while (leading < bytes.length && bytes.charCodeAt(leading) === 0) leading++;
	if (leading === bytes.length) return 0;

	return (bytes.length - leading) * 8 - (Math.clz32(bytes.charCodeAt(leading)) - 24);
}

/**
 * Generate a new private key and return it as PKCS#8 PEM text.
 *
 * P-256 is the default. It is small, fast and accepted by every certificate authority. `ML-DSA-44` keys
 * are for post-quantum certificates and need ML-DSA in Web Crypto.
 *
 * @param type Key type to generate.
 */
export async function generateKey(type: KeyType = "P-256"): Promise<string> {
	if (type === "ML-DSA-44") {
		const pair = (await withMlDsa(() => crypto.subtle.generateKey({ name: "ML-DSA-44" }, true, ["sign", "verify"]))) as CryptoKeyPair;
		const parts = children(parseDer(new Uint8Array(await crypto.subtle.exportKey("pkcs8", pair.privateKey))));

		return pemEncode("PRIVATE KEY", mlDsaPkcs8(children(parts[1] as DerNode), parts[2]));
	}

	let algorithm: EcKeyGenParams | RsaHashedKeyGenParams;
	if (type === "P-256" || type === "P-384") algorithm = { name: "ECDSA", namedCurve: type };
	else if (type === "RSA-2048" || type === "RSA-3072" || type === "RSA-4096")
		algorithm = { name: "RSASSA-PKCS1-v1_5", modulusLength: Number(type.slice(4)), publicExponent: Uint8Array.of(1, 0, 1), hash: "SHA-256" };
	else throw new TypeError(`Unknown key type ${String(type)}.`);

	const pair = (await crypto.subtle.generateKey(algorithm, true, ["sign", "verify"])) as CryptoKeyPair;

	return pemEncode("PRIVATE KEY", new Uint8Array(await crypto.subtle.exportKey("pkcs8", pair.privateKey)));
}

/** Export an imported private key as PKCS#8 PEM text. */
export async function exportPrivateKey(key: ImportedKey): Promise<string> {
	return pemEncode("PRIVATE KEY", new Uint8Array(await crypto.subtle.exportKey("pkcs8", key.privateKey)));
}

/** Sign bytes with an imported key. ECDSA signatures are raw r and s values as JWS uses them. */
export async function sign(key: ImportedKey, data: Uint8Array): Promise<Uint8Array> {
	return new Uint8Array(await crypto.subtle.sign(key.signing, key.privateKey, plain(data)));
}

/**
 * Compute the RFC 7638 thumbprint of a key, as used in key authorizations.
 *
 * @param key Private key in PEM form or as a JSON Web Key. Public JSON Web Keys are accepted too.
 */
export async function jwkThumbprint(key: KeyInput): Promise<string> {
	const jwk = typeof key === "object" && key && !key.d && !(key as { priv?: string }).priv ? publicMembers(key) : (await importPrivateKey(key)).jwk;

	return toBase64Url(await sha256(utf8(JSON.stringify(jwk))));
}
