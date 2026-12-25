const ACME_ERROR_PREFIX = "urn:ietf:params:acme:error:";

/** A problem the certificate authority reported for one identifier. */
export interface AcmeSubproblem {
	/** Problem type, such as urn:ietf:params:acme:error:rejectedIdentifier. */
	type: string;
	/** Description from the certificate authority. */
	detail: string;
	/** Identifier the problem is about. */
	identifier?: { type: string; value: string };
}

/** Details used to create an {@link AcmeError}. */
export interface AcmeErrorDetails {
	/** HTTP status of the answer, or 0 when no request failed. */
	status?: number;
	/** Problem type from the certificate authority. */
	type?: string;
	/** Problems for single identifiers. */
	subproblems?: AcmeSubproblem[];
	/** When the certificate authority allows the next attempt. */
	retryAfter?: Date;
}

/** Error raised when the certificate authority refuses a request or an order does not finish. */
export class AcmeError extends Error {
	/** Problem type, such as urn:ietf:params:acme:error:rateLimited, or an empty string. */
	readonly type: string;
	/**
	 * Short name of the problem, such as `rateLimited`, `unauthorized`, `badNonce` or `timeout`.
	 * Problems outside the ACME namespace keep their full type, and a missing type is `unknown`.
	 */
	readonly code: string;
	/** HTTP status of the answer, or 0 when no request failed. */
	readonly status: number;
	/** Problems for single identifiers. */
	readonly subproblems: AcmeSubproblem[];
	/** When the certificate authority allows the next attempt, if it said so. */
	readonly retryAfter: Date | undefined;

	/**
	 * Create an error from a problem document or a failed step.
	 *
	 * @param message Description of what failed.
	 * @param details Status, problem type, subproblems and retry time.
	 */
	constructor(message: string, details: AcmeErrorDetails = {}) {
		super(message);
		this.name = "AcmeError";
		this.type = details.type ?? "";
		this.code = this.type.startsWith(ACME_ERROR_PREFIX) ? this.type.slice(ACME_ERROR_PREFIX.length) : this.type || "unknown";
		this.status = details.status ?? 0;
		this.subproblems = details.subproblems ?? [];
		this.retryAfter = details.retryAfter;
	}
}
