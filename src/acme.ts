/**
 * Lightweight ACME client for Let's Encrypt and other certificate authorities, built on Web Crypto
 * with no dependencies.
 *
 * Create an account once, store its key and URL, then issue certificates with HTTP or DNS validation.
 *
 * @example
 * ```ts
 * import { AcmeClient, directories, generateKey, certificateInfo, needsRenewal } from "jsr:@rabbit-company/acme";
 *
 * const challenges = new Map<string, string>();
 *
 * Bun.serve({
 *   port: 80,
 *   fetch(request) {
 *     const token = new URL(request.url).pathname.split("/").at(-1) ?? "";
 *     const answer = challenges.get(token);
 *     return answer ? new Response(answer) : new Response("Not found", { status: 404 });
 *   },
 * });
 *
 * const accountKey = await generateKey();
 * const client = new AcmeClient({ directoryUrl: directories.letsEncrypt.staging, accountKey });
 * await client.createAccount({ termsOfServiceAgreed: true });
 * // Store accountKey and client.accountUrl, then pass both to new clients.
 *
 * const { certificate, privateKey } = await client.issue({
 *   identifiers: ["example.com", "www.example.com"],
 *   setChallenge: (challenge) => {
 *     if (challenge.type === "http-01") challenges.set(challenge.token, challenge.keyAuthorization);
 *   },
 *   clearChallenge: (challenge) => {
 *     if (challenge.type === "http-01") challenges.delete(challenge.token);
 *   },
 * });
 *
 * if (needsRenewal(certificateInfo(certificate), ["example.com", "www.example.com"])) {
 *   // Issue again.
 * }
 * ```
 *
 * @module
 */
export {
	AcmeClient,
	type AcmeAccount,
	type AcmeClientOptions,
	type AcmeDirectory,
	type AcmeFetch,
	type Challenge,
	type ChallengeType,
	type CreateAccountOptions,
	type Dns01Challenge,
	type ExternalAccountBinding,
	type Http01Challenge,
	type IssuedCertificate,
	type IssueOptions,
	type RenewalInfo,
	type RevocationReason,
	type RevokeOptions,
} from "./client.ts";
export { certificateCovers, certificateInfo, certificateMatchesKey, needsRenewal, splitCertificates, type CertificateInfo } from "./certificate.ts";
export { createCsr } from "./csr.ts";
export { directories } from "./directories.ts";
export { DOH_RESOLVERS, resolveTxtOverHttps, waitForTxtRecord, type DnsCheckOptions, type DohLookupOptions } from "./dns.ts";
export { AcmeError, type AcmeErrorDetails, type AcmeSubproblem } from "./errors.ts";
export { generateKey, jwkThumbprint, type KeyInput, type KeyType } from "./keys.ts";
export {
	CertificateManager,
	type CertificateManagerOptions,
	type CertificateStatus,
	type CertificateStore,
	type StoredAccount,
	type StoredCertificate,
} from "./manager.ts";
