<?php
/**
 * Single-use capture tokens: short-lived transients binding a capture
 * purpose and page key to one collector pageload.
 *
 * @package DragonCheckoutGuard
 */

namespace DragonCheckoutGuard;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Mint stores `['purpose', 'page_key']` under a transient keyed by the
 * token itself; consume is a single-use get-then-delete lookup by that
 * exact key. Tokens are generated with PHP's own CSPRNG (`random_bytes()`),
 * not `wp_generate_password()`, because they must round-trip unchanged
 * through `sanitize_key()` in `from_request()` - lowercase hex does,
 * `wp_generate_password()`'s mixed-case alphanumeric output would not.
 */
class Capture_Token {

	/**
	 * Transient key prefix.
	 */
	const PREFIX = 'dragoncheckoutguard_tok_';

	/**
	 * Token lifetime, in seconds.
	 */
	const TTL = 60;

	/**
	 * The GET parameter a capture request carries the token in.
	 */
	const REQUEST_PARAM = 'dragoncheckoutguard_t';

	/**
	 * Tokens this request has already claimed, token => payload (or null
	 * for a token that did not consume). One request can have more than
	 * one reader of its token - the scan cart before WooCommerce's
	 * empty-cart redirect, the capture later on `template_redirect` - and
	 * each must see the same answer, while the token itself is still
	 * consumed exactly once.
	 *
	 * @var array<string,array{purpose:string,page_key:string}|null>
	 */
	private static array $claims = array();

	/**
	 * Mint a single-use token bound to a purpose and page key.
	 *
	 * @param string $purpose  Capture purpose (e.g. `passive`, `full`).
	 * @param string $page_key Page key the token is scoped to.
	 * @return string 32-character lowercase hex token.
	 */
	public static function mint( string $purpose, string $page_key ): string {
		$token = bin2hex( random_bytes( 16 ) );

		set_transient(
			self::PREFIX . $token,
			array(
				'purpose'  => $purpose,
				'page_key' => $page_key,
			),
			self::TTL
		);

		return $token;
	}

	/**
	 * Consume a token: a single-use get-then-delete lookup by its exact
	 * transient key. Malformed input is rejected before it ever reaches a
	 * lookup.
	 *
	 * @param string $token Token to consume.
	 * @return array{purpose:string,page_key:string}|null
	 */
	public static function consume( string $token ): ?array {
		if ( ! self::is_well_formed( $token ) ) {
			return null;
		}

		$key  = self::PREFIX . $token;
		$data = get_transient( $key );

		if ( ! is_array( $data ) || ! isset( $data['purpose'], $data['page_key'] ) ) {
			return null;
		}

		delete_transient( $key );

		return $data;
	}

	/**
	 * Consume a token once per request and remember the answer, so every
	 * later reader in the same request gets the same payload. The token is
	 * gone from the store after the first claim, so another request
	 * presenting it (a replay) gets null.
	 *
	 * @param string $token Token to claim.
	 * @return array{purpose:string,page_key:string}|null
	 */
	public static function claim( string $token ): ?array {
		if ( ! array_key_exists( $token, self::$claims ) ) {
			self::$claims[ $token ] = self::consume( $token );
		}

		return self::$claims[ $token ];
	}

	/**
	 * Forget this request's claims. The claim cache lives for one request;
	 * this exists so a test can start a new one.
	 */
	public static function reset_claims(): void {
		self::$claims = array();
	}

	/**
	 * Read and claim the token carried on the current request, if any.
	 *
	 * @return array{purpose:string,page_key:string}|null
	 */
	public static function from_request(): ?array {
		$token = self::request_token();

		if ( '' === $token ) {
			return null;
		}

		return self::claim( $token );
	}

	/**
	 * The payload of the token carried on the current request, without
	 * consuming it: the claim when this request already made one, otherwise
	 * a read of the still-live token. Used where a decision has to be made
	 * before the page is known (WooCommerce picks its session handler on
	 * `init`), and never on its own as permission to capture.
	 *
	 * @return array{purpose:string,page_key:string}|null
	 */
	public static function peek_request(): ?array {
		$token = self::request_token();

		if ( '' === $token || ! self::is_well_formed( $token ) ) {
			return null;
		}

		if ( array_key_exists( $token, self::$claims ) ) {
			return self::$claims[ $token ];
		}

		$data = get_transient( self::PREFIX . $token );

		if ( ! is_array( $data ) || ! isset( $data['purpose'], $data['page_key'] ) ) {
			return null;
		}

		return $data;
	}

	/**
	 * The token string carried on the current request, or ''.
	 *
	 * @return string
	 */
	private static function request_token(): string {
		return isset( $_GET[ self::REQUEST_PARAM ] ) && is_string( $_GET[ self::REQUEST_PARAM ] ) ? sanitize_key( wp_unslash( $_GET[ self::REQUEST_PARAM ] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- the single-use token itself is the request's credential; this cross-context capture request has no session/nonce to check against.
	}

	/**
	 * Whether a token string is a well-formed 32-character lowercase hex
	 * string, checked before it is used to build a transient key.
	 *
	 * @param string $token Token to check.
	 * @return bool
	 */
	private static function is_well_formed( string $token ): bool {
		return 1 === preg_match( '/^[a-f0-9]{32}$/', $token );
	}
}
