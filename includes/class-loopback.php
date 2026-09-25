<?php
/**
 * Same-site loopback fetch of a checkout-like page.
 *
 * @package DragonCheckoutGuard
 */

namespace DragonCheckoutGuard;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Requests one of the site's own in-scope pages, carrying a single-use
 * `Capture_Token` so the serving request arms `Server_Capture`'s full mode
 * and records the page's scripts from the real rendered markup.
 *
 * Constrained deliberately: only `wp_safe_remote_get()` (so WordPress's own
 * unsafe-URL rejection applies), only a URL whose host already matches the
 * site's own home host, `redirection => 0` so nothing can walk the request
 * somewhere else, and only HTTP 200 is accepted - with redirects disabled a
 * 3xx body would otherwise be handed to the parser as though it were the
 * checkout page.
 */
class Loopback {

	/**
	 * Request timeout, in seconds.
	 */
	const TIMEOUT = 10;

	/**
	 * Fetch a page key's own URL, with a capture token attached unless
	 * `$with_token` is false.
	 *
	 * Without a capture token the request is an ordinary logged-out
	 * pageview: the site answers it exactly as it answers a shopper, which
	 * is what a header observation needs. Its `token` is ''. Checkout is
	 * the one exception: its probe carries a `probe` token, which arms
	 * nothing but the scan cart (see `Scan_Cart`), because WooCommerce
	 * redirects an empty-cart checkout and the probe would otherwise never
	 * see the page's own headers.
	 *
	 * @param string $page_key   Page key (see `Scope::page_keys()`).
	 * @param bool   $with_token Whether to ask for a full capture.
	 * @return array{body:string,headers:array<string,mixed>,status:int,token:string}|\WP_Error
	 *         `WP_Error` for an unusable response: no URL, an off-site URL, a
	 *         redirect, a non-200 status, or a body at the
	 *         `Server_Capture::MAX_BUFFER_BYTES` ceiling (`too_large`).
	 */
	public static function fetch( string $page_key, bool $with_token = true ) {
		$url = Scope::url_for( $page_key );

		if ( null === $url || '' === $url ) {
			return new \WP_Error(
				'dragoncheckoutguard_no_url',
				__( 'No loopback URL is available for this page.', 'dragon-checkout-guard' )
			);
		}

		$home_host = Url_Normaliser::host( home_url( '/' ) );

		if ( '' === $home_host || Url_Normaliser::host( $url ) !== $home_host ) {
			return new \WP_Error(
				'dragoncheckoutguard_offsite',
				__( 'The page URL is not on this site.', 'dragon-checkout-guard' )
			);
		}

		$purpose     = self::token_purpose( $page_key, $with_token );
		$sent_token  = '' !== $purpose ? Capture_Token::mint( $purpose, $page_key ) : '';
		$request_url = '' !== $sent_token ? add_query_arg( Capture_Token::REQUEST_PARAM, $sent_token, $url ) : $url;
		$token       = $with_token ? $sent_token : '';

		$response = wp_safe_remote_get(
			$request_url,
			array(
				'timeout'             => self::TIMEOUT,
				'redirection'         => 0,
				'sslverify'           => true,
				// The same ceiling `Server_Capture` puts on its own output
				// buffer, so a runaway page cannot be pulled into memory
				// here either.
				'limit_response_size' => Server_Capture::MAX_BUFFER_BYTES,
				'cookies'             => array(),
				'user-agent'          => 'DragonCheckoutGuard/' . DRAGONCHECKOUTGUARD_VERSION . '; ' . home_url( '/' ),
				'headers'             => array( 'X-Dragon-Checkout-Guard' => 'loopback' ),
			)
		);

		if ( is_wp_error( $response ) ) {
			return $response;
		}

		$status  = (int) wp_remote_retrieve_response_code( $response );
		$headers = wp_remote_retrieve_headers( $response );
		$headers = ( is_object( $headers ) && method_exists( $headers, 'getAll' ) ) ? $headers->getAll() : (array) $headers;

		if ( $status >= 300 && $status < 400 ) {
			// Redirects are never followed (`redirection => 0`), so this is
			// reported rather than chased. In practice it usually means the
			// page needs state the loopback has no way to carry: WooCommerce
			// bounces an empty-cart checkout back to the cart, for example.
			$cart_state = self::header_value( $headers, Scan_Cart::STATE_HEADER );

			return new \WP_Error(
				'dragoncheckoutguard_redirected',
				self::redirect_message( $status, $cart_state ),
				array(
					'status'   => $status,
					'location' => isset( $headers['location'] ) ? (string) $headers['location'] : '',
					'cart'     => $cart_state,
				)
			);
		}

		if ( 200 !== $status ) {
			return new \WP_Error(
				'dragoncheckoutguard_bad_status',
				sprintf(
					/* translators: %d: HTTP status code. */
					__( 'Loopback request returned HTTP %d.', 'dragon-checkout-guard' ),
					$status
				),
				array(
					'status'  => $status,
					'headers' => $headers,
				)
			);
		}

		$body = (string) wp_remote_retrieve_body( $response );

		// `limit_response_size` truncates rather than failing, so a body at
		// the ceiling is a body that was cut - possibly mid-tag. Parsing it
		// would report a script count for a page only partly read, which
		// here means silently missing whatever loaded below the cut. Refused
		// instead, so the scan says so.
		if ( strlen( $body ) >= Server_Capture::MAX_BUFFER_BYTES ) {
			return new \WP_Error(
				'dragoncheckoutguard_too_large',
				sprintf(
					/* translators: %s: maximum response size, e.g. "5 MB". */
					__( 'The page response is larger than %s, so the scan only received part of it. It was not parsed: a partly read page would under-report the scripts it loads. Anything the page recorded for itself while serving the request is still in the inventory.', 'dragon-checkout-guard' ),
					size_format( Server_Capture::MAX_BUFFER_BYTES )
				),
				array( 'status' => $status )
			);
		}

		return array(
			'body'    => $body,
			'headers' => $headers,
			'status'  => $status,
			'token'   => $token,
		);
	}

	/**
	 * The purpose of the token a fetch carries, or '' for none. Pure.
	 *
	 * @param string $page_key   Page key.
	 * @param bool   $with_token Whether the fetch asks for a full capture.
	 * @return string `loopback`, `probe` or ''.
	 */
	public static function token_purpose( string $page_key, bool $with_token ): string {
		if ( $with_token ) {
			return 'loopback';
		}

		return Scan_Cart::PAGE_KEY === $page_key ? Scan_Cart::PURPOSE_PROBE : '';
	}

	/**
	 * Why a redirected loopback was not read. Pure apart from translation.
	 *
	 * @param int    $status     HTTP status code.
	 * @param string $cart_state The serving request's `Scan_Cart::STATE_HEADER`, or ''.
	 * @return string
	 */
	public static function redirect_message( int $status, string $cart_state ): string {
		if ( Scan_Cart::STATE_NO_PRODUCT === $cart_state ) {
			return sprintf(
				/* translators: 1: HTTP status code, 2: filter name, 3: number of products looked at. */
				__( 'Loopback request was redirected (HTTP %1$d). The scan found no product to put in its cart (it looks for a published, purchasable, in-stock simple product priced above zero among your first %3$s simple products by ID, or uses the one chosen with the %2$s filter), so WooCommerce sent the empty-cart checkout to the cart. The page is still captured passively when a real shopper visits it.', 'dragon-checkout-guard' ),
				$status,
				'dragoncheckoutguard_scan_cart_product',
				number_format_i18n( Scan_Cart::CANDIDATE_LIMIT * Scan_Cart::CANDIDATE_PAGES )
			);
		}

		return sprintf(
			/* translators: %d: HTTP status code. */
			__( 'Loopback request was redirected (HTTP %d). The page may need a signed-in session or something else the scan does not have; it is still captured passively when a real shopper visits it.', 'dragon-checkout-guard' ),
			$status
		);
	}

	/**
	 * One response header's value, matched case-insensitively.
	 *
	 * @param array<string,mixed> $headers Response headers.
	 * @param string              $name    Header name.
	 * @return string Value, or '' when absent.
	 */
	private static function header_value( array $headers, string $name ): string {
		$wanted = strtolower( $name );

		foreach ( $headers as $key => $value ) {
			if ( strtolower( trim( (string) $key ) ) !== $wanted ) {
				continue;
			}

			if ( is_array( $value ) ) {
				$value = reset( $value );
			}

			return trim( (string) $value );
		}

		return '';
	}

	/**
	 * Whether **this** fetch's own request was captured server-side, as
	 * opposed to a cache answering in front of PHP.
	 *
	 * The response header is authoritative when present: its value is the
	 * scan's own single-use token, so a cached copy of some earlier
	 * captured response carries a token that cannot match and is correctly
	 * read as "not captured" - which is the truth, since a cache, not PHP,
	 * produced that response, and its headers are therefore the site's own
	 * and safe to observe.
	 *
	 * The body marker remains the fallback for the case the header never
	 * arrives (a proxy that strips unknown headers). It cannot prove
	 * freshness, so it is treated conservatively: marker present is read as
	 * captured, which at worst skips one header observation.
	 *
	 * @param array<string,mixed> $response A successful `fetch()` result.
	 * @return bool
	 */
	public static function captured( array $response ): bool {
		$header = self::capture_header( $response );

		if ( '' !== $header ) {
			$token = isset( $response['token'] ) ? (string) $response['token'] : '';

			return '' !== $token && hash_equals( self::header_token( $header ), $token );
		}

		return false !== strpos( (string) ( $response['body'] ?? '' ), Server_Capture::MARKER );
	}

	/**
	 * The capture header's value from a response, matched case-insensitively.
	 *
	 * @param array<string,mixed> $response A `fetch()` result.
	 * @return string Header value, or '' when absent.
	 */
	private static function capture_header( array $response ): string {
		$headers = isset( $response['headers'] ) && is_array( $response['headers'] ) ? $response['headers'] : array();

		return self::header_value( $headers, Server_Capture::CAPTURE_HEADER );
	}

	/**
	 * Pull the token out of a `captured; <token>` header value.
	 *
	 * @param string $header Header value.
	 * @return string
	 */
	private static function header_token( string $header ): string {
		$parts = explode( ';', $header, 2 );

		return isset( $parts[1] ) ? trim( $parts[1] ) : '';
	}
}
