import { afterAll, describe, expect, test } from "bun:test";

import { AcmeError, resolveTxtOverHttps, waitForTxtRecord } from "../src/acme.ts";
import { parseTxtData } from "../src/dns.ts";

const records = new Map<string, string[]>();
const failing = new Set<string>();
const lookups: string[] = [];

const doh = Bun.serve({
	hostname: "127.0.0.1",
	port: 0,
	fetch(request) {
		const url = new URL(request.url);
		const name = url.searchParams.get("name") ?? "";
		lookups.push(`${url.pathname}:${name}:${url.searchParams.get("type")}:${request.headers.get("accept")}`);
		if (url.pathname === "/broken") return new Response("down", { status: 502 });
		if (failing.has(name)) return Response.json({ Status: 2 });

		const values = records.get(`${url.pathname}:${name}`);
		if (!values) return Response.json({ Status: 3 });

		return Response.json({
			Status: 0,
			Answer: [
				{ name, type: 5, data: "elsewhere.example." },
				...values.map((value) => ({ name, type: 16, data: url.pathname === "/plain" ? value : `"${value}"` })),
			],
		});
	},
});
afterAll(() => doh.stop(true));

const resolver = (path: string) => `http://127.0.0.1:${doh.port}${path}`;

describe("TXT parsing", () => {
	test("joins quoted parts, decodes escapes and keeps unquoted text", () => {
		expect(parseTxtData('"abc"')).toBe("abc");
		expect(parseTxtData('"abc" "def"')).toBe("abcdef");
		expect(parseTxtData('"a\\"b\\\\c\\065"')).toBe('a"b\\cA');
		expect(parseTxtData("plain-value")).toBe("plain-value");
	});
});

describe("DNS-over-HTTPS", () => {
	test("reads TXT records, skips other types and treats a missing name as empty", async () => {
		records.set("/a:_acme-challenge.example.com", ["one", "two"]);
		records.set("/plain:_acme-challenge.example.com", ["three"]);
		lookups.length = 0;

		expect(await resolveTxtOverHttps("_acme-challenge.example.com", resolver("/a"))).toEqual(["one", "two"]);
		expect(await resolveTxtOverHttps("_acme-challenge.example.com", resolver("/plain"))).toEqual(["three"]);
		expect(await resolveTxtOverHttps("_acme-challenge.missing.example", resolver("/a"))).toEqual([]);
		expect(lookups[0]).toBe("/a:_acme-challenge.example.com:TXT:application/dns-json");
		await expect(resolveTxtOverHttps("x.example.com", resolver("/broken"))).rejects.toThrow("502");
		failing.add("servfail.example.com");
		await expect(resolveTxtOverHttps("servfail.example.com", resolver("/a"))).rejects.toThrow("DNS status 2");
	});

	test("waits until every resolver sees the value", async () => {
		const name = "_acme-challenge.wait.example.com";
		records.set(`/a:${name}`, ["other"]);
		setTimeout(() => records.set(`/a:${name}`, ["other", "token"]), 150);
		setTimeout(() => records.set(`/b:${name}`, ["token"]), 300);

		const started = Date.now();
		await waitForTxtRecord(name, "token", { resolvers: [resolver("/a"), resolver("/b")], interval: 50, timeout: 5000 });
		expect(Date.now() - started).toBeGreaterThanOrEqual(250);
	});

	test("gives up with a clear error after the timeout", async () => {
		const error = (await waitForTxtRecord("_acme-challenge.never.example.com", "token", { resolvers: [resolver("/a")], interval: 50, timeout: 200 }).catch(
			(caught: unknown) => caught,
		)) as AcmeError;

		expect(error).toBeInstanceOf(AcmeError);
		expect(error.code).toBe("dnsTimeout");
		expect(error.message).toContain("_acme-challenge.never.example.com");
		expect(error.message).toContain("does not see it yet");

		const broken = (await waitForTxtRecord("x.example.com", "token", { resolvers: [resolver("/broken")], interval: 50, timeout: 100 }).catch(
			(caught: unknown) => caught,
		)) as AcmeError;
		expect(broken.message).toContain("failed: ");
	});

	test("uses a custom lookup and stops when the signal aborts", async () => {
		let calls = 0;
		await waitForTxtRecord("name", "value", { resolveTxt: async () => (++calls >= 3 ? ["value"] : []), interval: 10 });
		expect(calls).toBe(3);

		const controller = new AbortController();
		setTimeout(() => controller.abort(new Error("Stopped")), 50);
		await expect(waitForTxtRecord("name", "value", { resolveTxt: async () => [], interval: 1000, signal: controller.signal })).rejects.toThrow("Stopped");
		await expect(waitForTxtRecord("name", "value", { resolvers: [] })).rejects.toThrow("At least one resolver");
	});
});
