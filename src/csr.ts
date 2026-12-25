import { bitString, integer, nullValue, objectIdentifier, octetString, sequence, set, tag, utf8String } from "./der.ts";
import { pemEncode, utf8 } from "./encoding.ts";
import { parseIp, toIdentifiers, type Identifier } from "./identifiers.ts";
import { importPrivateKey, sign, type ImportedKey, type KeyInput } from "./keys.ts";

const COMMON_NAME = "2.5.4.3";
const EXTENSION_REQUEST = "1.2.840.113549.1.9.14";
const SUBJECT_ALT_NAME = "2.5.29.17";
const SIGNATURE_ALGORITHMS: Record<ImportedKey["alg"], Uint8Array> = {
	ES256: sequence(objectIdentifier("1.2.840.10045.4.3.2")),
	ES384: sequence(objectIdentifier("1.2.840.10045.4.3.3")),
	RS256: sequence(objectIdentifier("1.2.840.113549.1.1.11"), nullValue()),
	"ML-DSA-44": sequence(objectIdentifier("2.16.840.1.101.3.4.3.17")),
};

/** Convert a raw ECDSA signature of r and s to the DER form X.509 uses. */
export function ecdsaSignatureToDer(signature: Uint8Array): Uint8Array {
	const half = signature.length / 2;

	return sequence(integer(signature.subarray(0, half)), integer(signature.subarray(half)));
}

/** Build a DER certificate request for the identifiers, signed with the key. */
export async function createCsrDer(identifiers: Identifier[], key: ImportedKey): Promise<Uint8Array> {
	const commonName = identifiers.find((identifier) => identifier.type === "dns" && identifier.value.length <= 64);
	const subject = commonName ? sequence(set(sequence(objectIdentifier(COMMON_NAME), utf8String(commonName.value)))) : sequence();
	const altNames = sequence(
		...identifiers.map((identifier) => (identifier.type === "dns" ? tag(0x82, utf8(identifier.value)) : tag(0x87, parseIp(identifier.value) as Uint8Array))),
	);
	const extensions = sequence(sequence(objectIdentifier(SUBJECT_ALT_NAME), octetString(altNames)));
	const attributes = tag(0xa0, sequence(objectIdentifier(EXTENSION_REQUEST), set(extensions)));
	const info = sequence(integer(Uint8Array.of(0)), subject, key.spki, attributes);
	const signature = await sign(key, info);

	return sequence(info, SIGNATURE_ALGORITHMS[key.alg], bitString(key.alg === "ES256" || key.alg === "ES384" ? ecdsaSignatureToDer(signature) : signature));
}

/**
 * Create a PEM certificate request for host names, wildcards and IP addresses.
 *
 * The first host name of at most 64 characters becomes the common name. Every identifier goes in the
 * subject alternative names.
 *
 * @param identifiers Host names, wildcards such as `*.example.com`, or IP addresses.
 * @param privateKey Private key of the certificate in PEM form or as a JSON Web Key.
 */
export async function createCsr(identifiers: string[], privateKey: KeyInput): Promise<string> {
	return pemEncode("CERTIFICATE REQUEST", await createCsrDer(toIdentifiers(identifiers), await importPrivateKey(privateKey)));
}
