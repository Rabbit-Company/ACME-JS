/**
 * Directory URLs of well known certificate authorities.
 *
 * ZeroSSL and Google Trust Services need External Account Binding keys from their websites.
 */
export const directories = {
	/** Let's Encrypt, free and needs no External Account Binding. */
	letsEncrypt: {
		/** Let's Encrypt production. Certificates are trusted by browsers. */
		production: "https://acme-v02.api.letsencrypt.org/directory",
		/** Let's Encrypt staging. Use it while testing, it has much higher rate limits. */
		staging: "https://acme-staging-v02.api.letsencrypt.org/directory",
	},
	/** ZeroSSL, which needs External Account Binding keys from its website. */
	zeroSsl: {
		/** ZeroSSL production. Needs External Account Binding. */
		production: "https://acme.zerossl.com/v2/DV90",
	},
	/** Google Trust Services, which needs External Account Binding keys from Google Cloud. */
	google: {
		/** Google Trust Services production. Needs External Account Binding. */
		production: "https://dv.acme-v02.api.pki.goog/directory",
		/** Google Trust Services staging. Needs External Account Binding. */
		staging: "https://dv.acme-v02.test-api.pki.goog/directory",
	},
} as const;
