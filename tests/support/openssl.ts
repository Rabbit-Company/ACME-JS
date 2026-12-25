import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

export const opensslAvailable = Bun.which("openssl") !== null;

export async function openssl(args: string[], stdin?: string | Uint8Array): Promise<{ code: number; output: string; error: string; bytes: Uint8Array }> {
	const process = Bun.spawn(["openssl", ...args], {
		stdin: stdin === undefined ? "ignore" : new Blob([typeof stdin === "string" ? stdin : new Uint8Array(stdin)]),
		stdout: "pipe",
		stderr: "pipe",
	});
	const [bytes, error, code] = await Promise.all([new Response(process.stdout).bytes(), new Response(process.stderr).text(), process.exited]);

	return { code, output: new TextDecoder().decode(bytes), error, bytes };
}

export async function withTempDir<T>(work: (directory: string) => Promise<T>): Promise<T> {
	const directory = await mkdtemp(join(tmpdir(), "acme-js-"));
	try {
		return await work(directory);
	} finally {
		await rm(directory, { recursive: true, force: true });
	}
}

export async function selfSigned(options: {
	key: string;
	subject: string;
	altNames: string;
	days?: number;
	authorityKeyId?: boolean;
	digest?: boolean;
}): Promise<string> {
	return withTempDir(async (directory) => {
		const keyPath = join(directory, "key.pem");
		const configPath = join(directory, "openssl.cnf");
		await writeFile(keyPath, options.key);
		await writeFile(
			configPath,
			[
				"[req]",
				"distinguished_name = dn",
				"x509_extensions = ext",
				"prompt = no",
				"[dn]",
				options.subject,
				"[ext]",
				`subjectAltName = ${options.altNames}`,
				"subjectKeyIdentifier = hash",
				options.authorityKeyId === false ? "" : "authorityKeyIdentifier = keyid:always",
			].join("\n"),
		);
		const result = await openssl([
			"req",
			"-new",
			"-x509",
			"-key",
			keyPath,
			"-config",
			configPath,
			"-days",
			String(options.days ?? 90),
			...(options.digest === false ? [] : ["-sha256"]),
		]);
		if (result.code !== 0) throw new Error(result.error);

		return result.output;
	});
}
