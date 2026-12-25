import { describe, expect, test } from "bun:test";

import {
	certificateCovers,
	certificateInfo,
	certificateMatchesKey,
	createCsr,
	generateKey,
	jwkThumbprint,
	needsRenewal,
	splitCertificates,
} from "../src/acme.ts";
import { children, integer, objectIdentifier, octetString, parseDer, sequence, tag, type DerNode } from "../src/der.ts";
import { fromBase64Url, pemDecode, toBase64Url } from "../src/encoding.ts";
import { formatIp, parseIp, toIdentifier, toIdentifiers } from "../src/identifiers.ts";
import { importPrivateKey } from "../src/keys.ts";
import { openssl, opensslAvailable, selfSigned } from "./support/openssl.ts";

describe("encoding", () => {
	test("encodes base64url without padding and decodes base64 and base64url alike", () => {
		expect(toBase64Url(Uint8Array.of(0xfb, 0xff, 0xbf))).toBe("-_-_");
		expect([...fromBase64Url("-_-_")]).toEqual([0xfb, 0xff, 0xbf]);
		expect([...fromBase64Url("+/+/")]).toEqual([0xfb, 0xff, 0xbf]);
		expect([...fromBase64Url("AQ==")]).toEqual([1]);
		expect(() => fromBase64Url("A")).toThrow("base64url");
		expect(() => fromBase64Url("ab$c")).toThrow("base64url");
	});

	test("reads every PEM block in order", () => {
		const text = "-----BEGIN CERTIFICATE-----\nAQI=\n-----END CERTIFICATE-----\nnoise\n-----BEGIN CERTIFICATE-----\nAwQ=\n-----END CERTIFICATE-----\n";
		expect(pemDecode(text).map((block) => [...block.der])).toEqual([
			[1, 2],
			[3, 4],
		]);
		expect(() => pemDecode("-----BEGIN CERTIFICATE-----\n#\n-----END CERTIFICATE-----")).toThrow("not base64");
	});
});

describe("DER", () => {
	test("encodes integers, identifiers and long lengths", () => {
		expect([...integer(Uint8Array.of(0, 0, 0x7f))]).toEqual([0x02, 0x01, 0x7f]);
		expect([...integer(Uint8Array.of(0x80))]).toEqual([0x02, 0x02, 0x00, 0x80]);
		expect([...integer(new Uint8Array(0))]).toEqual([0x02, 0x01, 0x00]);
		expect([...objectIdentifier("1.2.840.10045.4.3.2")]).toEqual([0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]);
		expect([...sequence(new Uint8Array(300)).subarray(0, 4)]).toEqual([0x30, 0x82, 0x01, 0x2c]);
	});

	test("refuses indefinite, non-minimal, truncated and trailing data", () => {
		expect(() => parseDer(Uint8Array.of(0x30, 0x80, 0x00, 0x00))).toThrow("indefinite");
		expect(() => parseDer(Uint8Array.of(0x04, 0x81, 0x01, 0x00))).toThrow("minimal");
		expect(() => parseDer(Uint8Array.of(0x04, 0x05, 0x00))).toThrow("ended early");
		expect(() => parseDer(Uint8Array.of(0x05, 0x00, 0x00))).toThrow("trailing");
		expect(() => parseDer(Uint8Array.of(0x1f, 0x22, 0x00))).toThrow("above 30");
		expect(children(parseDer(sequence(integer(Uint8Array.of(1)), integer(Uint8Array.of(2))))).map((node) => node.content[0])).toEqual([1, 2]);
	});
});

describe("identifiers", () => {
	test("normalizes host names, wildcards and international names", () => {
		expect(toIdentifier(" Example.COM. ")).toEqual({ type: "dns", value: "example.com" });
		expect(toIdentifier("*.Example.com")).toEqual({ type: "dns", value: "*.example.com" });
		expect(toIdentifier("bücher.example")).toEqual({ type: "dns", value: "xn--bcher-kva.example" });
		expect(toIdentifiers(["a.example.com", "A.example.com", "b.example.com"]).map((identifier) => identifier.value)).toEqual([
			"a.example.com",
			"b.example.com",
		]);
	});

	test("refuses names that cannot be in a certificate", () => {
		for (const name of [
			"localhost",
			"a..example.com",
			"*.*.example.com",
			"a.*.example.com",
			"example.com/x",
			"-a.example.com",
			"a-.example.com",
			"1.2.3",
			"a_b.example.com",
			"",
		]) {
			expect(() => toIdentifier(name)).toThrow();
		}
		expect(() => toIdentifier(`${"a".repeat(64)}.example.com`)).toThrow();
		for (const name of ["bü@evil.com", "bü.com/x", "bü.com?x", "bü.com#x", "bü.com:8080", "bü.com\\x", "ex\u00ADample.com"])
			expect(() => toIdentifier(name)).toThrow();
		expect(() => toIdentifiers([])).toThrow("at least one");
	});

	test("parses and formats IP addresses canonically", () => {
		expect(toIdentifier("192.0.2.1")).toEqual({ type: "ip", value: "192.0.2.1" });
		expect(toIdentifier("2001:DB8:0:0:0:0:0:1")).toEqual({ type: "ip", value: "2001:db8::1" });
		expect(toIdentifier("[::1]")).toEqual({ type: "ip", value: "::1" });
		expect(formatIp(parseIp("2001:db8:0:0:1:0:0:1") as Uint8Array)).toBe("2001:db8::1:0:0:1");
		expect(formatIp(parseIp("2001:0:0:1:0:0:0:1") as Uint8Array)).toBe("2001:0:0:1::1");
		expect(formatIp(parseIp("2001:db8:1:1:1:1:0:1") as Uint8Array)).toBe("2001:db8:1:1:1:1:0:1");
		expect(formatIp(parseIp("::ffff:192.0.2.1") as Uint8Array)).toBe("::ffff:c000:201");
		expect(formatIp(parseIp("::") as Uint8Array)).toBe("::");
		for (const bad of ["256.1.1.1", "01.2.3.4", "1.2.3", "1::2::3", "1:2:3:4:5:6:7:8:9", "12345::", "1:2:3:4:5:6:7::8"]) expect(parseIp(bad)).toBeNull();
	});
});

describe("keys", () => {
	test("computes the RFC 7638 thumbprint", async () => {
		const jwk = {
			kty: "RSA",
			n: "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
			e: "AQAB",
			alg: "RS256",
			kid: "2011-04-29",
		};
		expect(await jwkThumbprint(jwk)).toBe("NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs");
	});

	test("generates every key type and imports it as PEM and as a JSON Web Key", async () => {
		for (const [type, alg] of [
			["P-256", "ES256"],
			["P-384", "ES384"],
			["RSA-2048", "RS256"],
		] as const) {
			const pem = await generateKey(type);
			const imported = await importPrivateKey(pem);
			expect(imported.alg).toBe(alg);

			const jwk = await crypto.subtle.exportKey("jwk", imported.privateKey);
			const again = await importPrivateKey(jwk);
			expect(again.jwk).toEqual(imported.jwk);
			expect(await jwkThumbprint(pem)).toBe(await jwkThumbprint(jwk));
			expect(await jwkThumbprint(pem)).toMatch(/^[A-Za-z0-9_-]{43}$/);
		}
		await expect(generateKey("P-521" as never)).rejects.toThrow("Unknown key type");
	});

	test("generates ML-DSA-44 keys in seed form and imports them as PEM and as a JSON Web Key", async () => {
		const pem = await generateKey("ML-DSA-44");
		const der = pemDecode(pem)[0]?.der as Uint8Array;
		expect(der.length).toBe(54);

		const imported = await importPrivateKey(pem);
		expect(imported.alg).toBe("ML-DSA-44");
		expect(Object.keys(imported.jwk)).toEqual(["alg", "kty", "pub"]);
		expect(imported.jwk.kty).toBe("AKP");
		expect(imported.spki.length).toBe(1334);

		const jwk = await crypto.subtle.exportKey("jwk", imported.privateKey);
		const again = await importPrivateKey(jwk);
		expect(again.spki).toEqual(imported.spki);
		expect(await jwkThumbprint(pem)).toBe(await jwkThumbprint(jwk));
		expect(await jwkThumbprint(imported.jwk as JsonWebKey)).toBe(await jwkThumbprint(pem));

		const message = new TextEncoder().encode("signed");
		const signature = await crypto.subtle.sign(imported.signing, imported.privateKey, message);
		const publicKey = await crypto.subtle.importKey("spki", new Uint8Array(imported.spki), { name: "ML-DSA-44" }, false, ["verify"]);
		expect(await crypto.subtle.verify({ name: "ML-DSA-44" }, publicKey, signature, message)).toBe(true);
	});

	test.skipIf(!opensslAvailable)("reads ML-DSA-44 keys from OpenSSL and refuses keys without their seed", async () => {
		const both = (await openssl(["genpkey", "-algorithm", "ML-DSA-44"])).output;
		const spki = (await openssl(["pkey", "-pubout", "-outform", "DER"], both)).bytes;
		expect([...(await importPrivateKey(both)).spki]).toEqual([...spki]);

		const generated = await generateKey("ML-DSA-44");
		const fromOpenssl = (await openssl(["pkey", "-pubout", "-outform", "DER"], generated)).bytes;
		expect([...(await importPrivateKey(generated)).spki]).toEqual([...fromOpenssl]);

		const parts = children(parseDer(pemDecode(both)[0]?.der as Uint8Array));
		const [seed, expanded] = children(parseDer((parts[2] as DerNode).content)) as unknown as [DerNode, DerNode];
		const wrap = (privateKey: Uint8Array) =>
			`-----BEGIN PRIVATE KEY-----\n${btoa(String.fromCharCode(...sequence(integer(Uint8Array.of(0)), sequence(objectIdentifier("2.16.840.1.101.3.4.3.17")), octetString(privateKey))))}\n-----END PRIVATE KEY-----\n`;
		expect((await importPrivateKey(wrap(tag(0x80, seed.content)))).spki).toEqual((await importPrivateKey(both)).spki);
		await expect(importPrivateKey(wrap(octetString(expanded.content)))).rejects.toThrow("without their seed");
		await expect(importPrivateKey(wrap(tag(0x80, seed.content.subarray(1))))).rejects.toThrow("malformed");

		const mlDsa65 = (await openssl(["genpkey", "-algorithm", "ML-DSA-65"])).output;
		await expect(importPrivateKey(mlDsa65)).rejects.toThrow("ECDSA, RSA and ML-DSA-44");
	});

	test.skipIf(!opensslAvailable)("imports PKCS#8, SEC1 and PKCS#1 keys from OpenSSL with the same public key", async () => {
		for (const [algorithm, convert] of [
			[["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"], ["ec"]],
			[["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"], ["ec"]],
			[
				["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"],
				["rsa", "-traditional"],
			],
		] as const) {
			const pkcs8 = (await openssl(["genpkey", ...algorithm])).output;
			const traditional = (await openssl([...convert], pkcs8)).output;
			const spki = (await openssl(["pkey", "-pubout", "-outform", "DER"], pkcs8)).bytes;
			expect(traditional).toMatch(/BEGIN (EC|RSA) PRIVATE KEY/);
			expect([...(await importPrivateKey(pkcs8)).spki]).toEqual([...spki]);
			expect([...(await importPrivateKey(traditional)).spki]).toEqual([...spki]);
		}
	});

	test.skipIf(!opensslAvailable)("refuses encrypted, short RSA and unsupported keys", async () => {
		const encrypted = (await openssl(["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-aes256", "-pass", "pass:secret"])).output;
		await expect(importPrivateKey(encrypted)).rejects.toThrow("Encrypted");
		const short = (await openssl(["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:1024"])).output;
		await expect(importPrivateKey(short)).rejects.toThrow("2048");
		const ed25519 = (await openssl(["genpkey", "-algorithm", "ed25519"])).output;
		await expect(importPrivateKey(ed25519)).rejects.toThrow("ECDSA, RSA and ML-DSA-44");
		const p521 = (await openssl(["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-521"])).output;
		await expect(importPrivateKey(p521)).rejects.toThrow("P-256 and P-384");
		await expect(importPrivateKey("not a key")).rejects.toThrow("No private key");
		await expect(importPrivateKey({ kty: "EC", crv: "P-256", x: "a", y: "b" })).rejects.toThrow("private JSON Web Key");
	});
});

describe.skipIf(!opensslAvailable)("certificate requests", () => {
	test("builds requests that OpenSSL verifies for every key type", async () => {
		for (const type of ["P-256", "P-384", "RSA-2048", "ML-DSA-44"] as const) {
			const csr = await createCsr(["mx1.example.net", "*.example.net", "192.0.2.1", "2001:db8::1"], await generateKey(type));
			const { code, output, error } = await openssl(["req", "-noout", "-verify", "-text"], csr);
			expect(code).toBe(0);
			expect(`${output}${error}`).toMatch(/verif(y OK|ication OK)/i);
			expect(output).toMatch(/CN ?= ?mx1\.example\.net/);
			expect(output).toContain("DNS:mx1.example.net, DNS:*.example.net, IP Address:192.0.2.1, IP Address:2001:DB8:0:0:0:0:0:1");
			if (type === "ML-DSA-44") expect(output).toMatch(/Signature Algorithm: ML-DSA-44/);
		}
	});

	test("leaves the common name out when no host name fits in 64 characters", async () => {
		const long = `${"a".repeat(60)}.example.com`;
		const { code, output } = await openssl(["req", "-noout", "-verify", "-text"], await createCsr([long, "192.0.2.7"], await generateKey()));
		expect(code).toBe(0);
		expect(output).not.toContain("CN");
		expect(output).toContain(`DNS:${long}, IP Address:192.0.2.7`);
	});
});

describe.skipIf(!opensslAvailable)("certificates", () => {
	test("reads names, validity, serial, issuer and the renewal identifier like OpenSSL", async () => {
		const key = await generateKey();
		const pem = await selfSigned({ key, subject: "CN = Test Issuer", altNames: "DNS:Example.COM, DNS:*.example.com, IP:192.0.2.1, IP:2001:db8::1" });
		const info = certificateInfo(pem);
		const text = (await openssl(["x509", "-noout", "-serial", "-startdate", "-enddate", "-ext", "authorityKeyIdentifier"], pem)).output;
		const serial = /serial=([0-9A-F]+)/.exec(text)?.[1]?.toLowerCase();
		const keyId = /\n\s+([0-9A-F:]+)\s*$/m.exec(text.split("Authority Key Identifier:")[1] ?? "")?.[1]?.replace(/^keyid:/, "");
		const serialBytes = Uint8Array.from((serial as string).padStart(Math.ceil((serial as string).length / 2) * 2, "0").match(/../g) ?? [], (pair) =>
			parseInt(pair, 16),
		);
		const serialContent = (serialBytes[0] as number) & 0x80 ? Uint8Array.of(0, ...serialBytes) : serialBytes;

		expect(info.domains).toEqual(["example.com", "*.example.com"]);
		expect(info.ips).toEqual(["192.0.2.1", "2001:db8::1"]);
		expect(info.issuer).toBe("Test Issuer");
		expect(info.serialNumber.replace(/^0+/, "")).toBe((serial as string).replace(/^0+/, ""));
		expect(info.notBefore.valueOf()).toBe(new Date(/notBefore=(.+)/.exec(text)?.[1] as string).valueOf());
		expect(info.notAfter.valueOf()).toBe(new Date(/notAfter=(.+)/.exec(text)?.[1] as string).valueOf());
		expect(info.renewalId).toBe(`${toBase64Url(Uint8Array.from((keyId as string).split(":"), (pair) => parseInt(pair, 16)))}.${toBase64Url(serialContent)}`);
		expect(splitCertificates(`${pem}${pem}`)).toHaveLength(2);
		expect(certificateInfo(`${pem}${pem}`).domains).toEqual(info.domains);
	});

	test("has no renewal identifier without an authority key identifier", async () => {
		const pem = await selfSigned({ key: await generateKey(), subject: "CN = x", altNames: "DNS:example.com", authorityKeyId: false });
		expect(certificateInfo(pem).renewalId).toBeNull();
	});

	test("matches certificates to their private keys", async () => {
		const key = await generateKey("P-384");
		const pem = await selfSigned({ key, subject: "CN = example.com", altNames: "DNS:example.com" });
		expect(await certificateMatchesKey(pem, key)).toBe(true);
		expect(await certificateMatchesKey(pem, await generateKey("P-384"))).toBe(false);
	});

	test("reads ML-DSA-44 certificates and matches them to their keys", async () => {
		const key = await generateKey("ML-DSA-44");
		const pem = await selfSigned({ key, subject: "CN = example.com", altNames: "DNS:example.com, IP:192.0.2.1", digest: false });
		expect(certificateInfo(pem)).toMatchObject({ domains: ["example.com"], ips: ["192.0.2.1"], issuer: "example.com" });
		expect(await certificateMatchesKey(pem, key)).toBe(true);
		expect(await certificateMatchesKey(pem, await generateKey("ML-DSA-44"))).toBe(false);
		expect(await certificateMatchesKey(pem, await generateKey())).toBe(false);
	});

	test("checks coverage including single label wildcards", async () => {
		const pem = await selfSigned({ key: await generateKey(), subject: "CN = example.com", altNames: "DNS:example.com, DNS:*.example.com, IP:192.0.2.1" });
		const info = certificateInfo(pem);
		expect(certificateCovers(info, ["example.com", "www.example.com", "*.example.com", "192.0.2.1"])).toBe(true);
		expect(certificateCovers(info, ["a.b.example.com"])).toBe(false);
		expect(certificateCovers(info, ["192.0.2.2"])).toBe(false);
		expect(certificateCovers(info, ["example.net"])).toBe(false);
	});
});

describe("renewal", () => {
	const info = {
		domains: ["mx1.example.net"],
		ips: [],
		notBefore: new Date("2026-01-01T00:00:00Z"),
		notAfter: new Date("2026-04-01T00:00:00Z"),
		serialNumber: "01",
		issuer: "",
		renewalId: null,
	};

	test("renews a month before expiry, after two thirds of a short lifetime, and when names change", () => {
		expect(needsRenewal(info, ["mx1.example.net"], new Date("2026-02-01T00:00:00Z"))).toBe(false);
		expect(needsRenewal(info, ["mx1.example.net"], new Date("2026-03-15T00:00:00Z"))).toBe(true);
		expect(needsRenewal(info, ["MX1.example.net"], new Date("2026-02-01T00:00:00Z"))).toBe(false);
		expect(needsRenewal(info, ["mx2.example.net"], new Date("2026-02-01T00:00:00Z"))).toBe(true);

		const shortLived = { ...info, notAfter: new Date("2026-01-07T00:00:00Z") };
		expect(needsRenewal(shortLived, ["mx1.example.net"], new Date("2026-01-03T00:00:00Z"))).toBe(false);
		expect(needsRenewal(shortLived, ["mx1.example.net"], new Date("2026-01-05T12:00:00Z"))).toBe(true);
	});
});
