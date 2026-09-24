<?php
/**
 * Checkout-like page scope: which pages are watched, and how to reach them.
 *
 * @package DragonCheckoutGuard
 */

namespace DragonCheckoutGuard;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * `match_custom()` and `strip_home_path()` are kept pure (no WordPress
 * calls) so path matching can be unit tested without a database. Every
 * other method is WordPress glue - `page_keys()`, `enabled_keys()`,
 * `has_any()`, `woo_active()`, `current_page_key()` and `url_for()` all
 * guard WooCommerce calls behind `function_exists()` feature-detection,
 * since WooCommerce may not be active, and are exercised only via wp-env.
 */
class Scope {

	/**
	 * The full set of recognised page keys mapped to a display label
	 * (fixed keys) or the normalised path itself (`custom:<sha1>` keys,
	 * one per configured custom path).
	 *
	 * Filtered by `dragoncheckoutguard_page_keys`.
	 *
	 * @return array<string,string>
	 */
	public static function page_keys(): array {
		$keys = array(
			'checkout'           => __( 'Checkout', 'dragon-checkout-guard' ),
			'order_pay'          => __( 'Order Pay', 'dragon-checkout-guard' ),
			'add_payment_method' => __( 'Add Payment Method', 'dragon-checkout-guard' ),
			'cart'               => __( 'Cart', 'dragon-checkout-guard' ),
		);

		$custom_paths = Settings::get( 'custom_paths' );

		if ( is_array( $custom_paths ) ) {
			foreach ( $custom_paths as $custom_path ) {
				if ( ! is_string( $custom_path ) || '' === $custom_path ) {
					continue;
				}

				$path = self::normalise_path( $custom_path );

				$keys[ 'custom:' . sha1( $path ) ] = $path;
			}
		}

		/**
		 * Filters the full set of recognised page keys.
		 *
		 * @param array<string,string> $keys Page key => label/path map.
		 */
		return apply_filters( 'dragoncheckoutguard_page_keys', $keys );
	}

	/**
	 * The page keys currently in scope: fixed keys gated by their settings
	 * toggle, custom paths always included (being configured is itself the
	 * opt-in).
	 *
	 * @return array<string,string>
	 */
	public static function enabled_keys(): array {
		$toggles = array(
			'checkout'           => 'scope_checkout',
			'order_pay'          => 'scope_order_pay',
			'add_payment_method' => 'scope_add_payment_method',
			'cart'               => 'scope_cart',
		);

		$enabled = array();

		foreach ( self::page_keys() as $key => $value ) {
			if ( isset( $toggles[ $key ] ) ) {
				if ( Settings::get( $toggles[ $key ] ) ) {
					$enabled[ $key ] = $value;
				}
				continue;
			}

			$enabled[ $key ] = $value;
		}

		return $enabled;
	}

	/**
	 * Whether any page is currently in scope.
	 *
	 * @return bool
	 */
	public static function has_any(): bool {
		return array() !== self::enabled_keys();
	}

	/**
	 * Whether WooCommerce is active.
	 *
	 * @return bool
	 */
	public static function woo_active(): bool {
		return function_exists( 'WC' );
	}

	/**
	 * Match a request path against the configured custom paths.
	 *
	 * Pure: an exact match, or a prefix match on a `/` segment boundary (so
	 * `/pay` matches `/pay/step-2` but not `/payments`); a trailing slash on
	 * either side is tolerated; any query string or fragment on the request
	 * path is ignored.
	 *
	 * @param string        $request_path The request path (query ignored).
	 * @param array<string> $custom_paths Configured custom paths.
	 * @return string|null `custom:<sha1(path)>` of the first match, or null.
	 */
	public static function match_custom( string $request_path, array $custom_paths ): ?string {
		$path = self::normalise_path( $request_path );

		foreach ( $custom_paths as $custom_path ) {
			if ( ! is_string( $custom_path ) || '' === $custom_path ) {
				continue;
			}

			$custom = self::normalise_path( $custom_path );

			if ( $path === $custom ) {
				return 'custom:' . sha1( $custom );
			}

			$custom_length = strlen( $custom );

			if ( strlen( $path ) > $custom_length
				&& 0 === strpos( $path, $custom )
				&& '/' === $path[ $custom_length ]
			) {
				return 'custom:' . sha1( $custom );
			}
		}

		return null;
	}

	/**
	 * The in-scope page key for the current front-end request, or null.
	 *
	 * Front-end only: relies on WooCommerce conditional tags, each guarded
	 * with `function_exists()` since WooCommerce may not be active. Falls
	 * back to `match_custom()` against the request path when no WooCommerce
	 * page is matched. Filtered by `dragoncheckoutguard_in_scope`.
	 *
	 * @return string|null
	 */
	public static function current_page_key(): ?string {
		$key      = null;
		$is_front = ! ( function_exists( 'is_admin' ) && is_admin() );

		if ( $is_front && function_exists( 'is_checkout_pay_page' ) && is_checkout_pay_page() ) {
			$key = 'order_pay';
		} elseif ( $is_front && function_exists( 'is_add_payment_method_page' ) && is_add_payment_method_page() ) {
			$key = 'add_payment_method';
		} elseif ( $is_front && function_exists( 'is_order_received_page' ) && is_order_received_page() ) {
			$key = null; // Thank-you page: nothing left to capture.
		} elseif ( $is_front && function_exists( 'is_checkout' ) && is_checkout() ) {
			$key = 'checkout';
		} elseif ( $is_front && function_exists( 'is_cart' ) && is_cart() ) {
			$key = 'cart';
		}

		if ( $is_front && null === $key && isset( $_SERVER['REQUEST_URI'] ) ) {
			$custom_paths = Settings::get( 'custom_paths' );

			if ( is_array( $custom_paths ) && ! empty( $custom_paths ) ) {
				$home_path = (string) wp_parse_url( home_url( '/' ), PHP_URL_PATH );

				// Control characters only. `sanitize_text_field()` removes
				// percent-encoded octets, which would mangle the request
				// path the same way it used to mangle the stored one, so a
				// page whose path carries any would be matched on a string
				// neither side can serve. What survives is only ever
				// compared with the configured paths, never emitted.
				// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Control characters stripped below; the value is only compared against the configured paths.
				$request_uri = (string) preg_replace( '/[\x00-\x1F\x7F]/', '', (string) wp_unslash( $_SERVER['REQUEST_URI'] ) );

				$request_path = self::strip_home_path( $request_uri, $home_path );
				$key          = self::match_custom( $request_path, $custom_paths );
			}
		}

		$enabled = self::enabled_keys();

		if ( null !== $key && ! isset( $enabled[ $key ] ) ) {
			$key = null;
		}

		/**
		 * Filters the resolved in-scope page key for the current request.
		 *
		 * @param string|null $key Resolved page key, or null if out of scope.
		 */
		return apply_filters( 'dragoncheckoutguard_in_scope', $key );
	}

	/**
	 * The canonical front-end URL for a page key, used for scanner loopback.
	 *
	 * `order_pay` always returns null: without a specific order id there is
	 * nothing to loop back to, so it is skipped upstream with reason
	 * `needs_order`.
	 *
	 * @param string $key Page key.
	 * @return string|null
	 */
	public static function url_for( string $key ): ?string {
		if ( 'order_pay' === $key ) {
			return null;
		}

		if ( 0 === strpos( $key, 'custom:' ) ) {
			$path = self::page_keys()[ $key ] ?? null;

			return null !== $path ? home_url( $path ) : null;
		}

		if ( ! self::woo_active() ) {
			return null;
		}

		switch ( $key ) {
			case 'checkout':
				return function_exists( 'wc_get_checkout_url' ) ? wc_get_checkout_url() : null;

			case 'add_payment_method':
				if ( ! function_exists( 'wc_get_endpoint_url' ) || ! function_exists( 'wc_get_page_permalink' ) ) {
					return null;
				}

				return wc_get_endpoint_url( 'add-payment-method', '', wc_get_page_permalink( 'myaccount' ) );

			case 'cart':
				return function_exists( 'wc_get_cart_url' ) ? wc_get_cart_url() : null;

			default:
				return null;
		}
	}

	/**
	 * Strip a site's home path (e.g. `/shop` on a subdirectory install)
	 * from a request path, so it lines up with the bare paths stored in
	 * `custom_paths` and matched by `match_custom()`. `url_for()` builds
	 * custom URLs with `home_url( $path )`, which prepends that same home
	 * path, so both sides must agree on what a "path" is relative to.
	 *
	 * Pure, and boundary-aware like `match_custom()`: `/shop` strips from
	 * `/shop/checkout` and from `/shop` itself, but is left untouched
	 * against `/shopfront-page` (not a `/`-bounded segment, just a longer
	 * page slug that happens to start with the same characters).
	 *
	 * @param string $request_path Raw request path (e.g. `$_SERVER['REQUEST_URI']`).
	 * @param string $home_path    The site's home path (e.g. from `wp_parse_url( home_url( '/' ), PHP_URL_PATH )`).
	 * @return string
	 */
	public static function strip_home_path( string $request_path, string $home_path ): string {
		$home_path = rtrim( $home_path, '/' );

		if ( '' === $home_path ) {
			return $request_path;
		}

		$home_length = strlen( $home_path );

		if ( 0 === strpos( $request_path, $home_path )
			&& ( strlen( $request_path ) === $home_length || '/' === $request_path[ $home_length ] )
		) {
			$request_path = substr( $request_path, $home_length );
		}

		return '' === $request_path ? '/' : $request_path;
	}

	/**
	 * Normalise a path for comparison: strip any query string/fragment,
	 * force a leading slash, drop a non-root trailing slash, and upper-case
	 * the hex digits of any percent-encoded octet.
	 *
	 * @param string $path Raw path.
	 * @return string
	 */
	private static function normalise_path( string $path ): string {
		$path = explode( '?', $path, 2 )[0];
		$path = explode( '#', $path, 2 )[0];

		if ( '' === $path ) {
			return '/';
		}

		if ( '/' !== $path[0] ) {
			$path = '/' . $path;
		}

		if ( strlen( $path ) > 1 ) {
			$path = rtrim( $path, '/' );
		}

		return '' === $path ? '/' : self::normalise_percent_encoding( $path );
	}

	/**
	 * Percent-encoded octets with their hex digits upper-cased, which is
	 * RFC 3986's normal form: `%c3%a9` and `%C3%A9` are the same octet, so
	 * a browser that sends one and a setting that holds the other are the
	 * same page. Only the two hex digits change case - the rest of a path
	 * is case-sensitive and is left exactly as it came.
	 *
	 * Idempotent, so normalising an already-normalised path is a no-op, and
	 * a PCRE failure returns the path unchanged rather than an empty one.
	 *
	 * @param string $path Path with a leading slash.
	 * @return string
	 */
	private static function normalise_percent_encoding( string $path ): string {
		$normalised = preg_replace_callback(
			'/%([0-9A-Fa-f]{2})/',
			static function ( array $matches ): string {
				return '%' . strtoupper( $matches[1] );
			},
			$path
		);

		return null === $normalised ? $path : $normalised;
	}
}
