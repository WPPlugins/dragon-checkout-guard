<?php
/**
 * Script-src normalisation, redaction and stable keying.
 *
 * @package DragonCheckoutGuard
 */

namespace DragonCheckoutGuard;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Kept pure (no WordPress calls beyond `wp_parse_url()`, already a thin
 * wrapper over `parse_url()`) so it can be unit tested without a database.
 */
class Url_Normaliser {

	/**
	 * Normalise a raw `<script src>` (or CSP/observation-reported URL) into
	 * a canonical absolute URL, or null if it isn't one worth recording.
	 *
	 * - Scheme-relative `//host/x` inherits `$home_url`'s scheme, so a
	 *   plain-HTTP site is not recorded as having loaded an HTTPS URL it
	 *   never requested.
	 * - A root-relative path is joined against `$home_url`'s scheme, host
	 *   and port (never its own path - a `/`-leading path resolves against
	 *   the host, not the current directory, even under a subdirectory
	 *   install). The port matters: dropping it points every local script
	 *   at a host nothing is listening on, which on a dev or staging site
	 *   running off a port is every script on the page.
	 * - Scheme and host are lower-cased; the path/query case is untouched.
	 * - The fragment is dropped.
	 * - For a local URL (same host as `$home_url`) the `ver` query param is
	 *   stripped, since it's WordPress's own cache-busting version string
	 *   and would otherwise fragment one script into many observed keys.
	 *   External URLs keep `ver` - it may be a script's real, meaningful
	 *   query param rather than a WP asset version.
	 * - Anything that isn't ultimately http(s) (`javascript:`, `data:`,
	 *   empty/whitespace-only) returns null.
	 *
	 * @param string $src      Raw script src.
	 * @param string $home_url Site home URL, used to resolve relative srcs
	 *                         and to decide whether a src is local.
	 * @return string|null
	 */
	public static function normalise( string $src, string $home_url ): ?string {
		$src = trim( $src );
		if ( '' === $src ) {
			return null;
		}

		$home_parts  = wp_parse_url( trim( $home_url ) );
		$home_scheme = ( is_array( $home_parts ) && ! empty( $home_parts['scheme'] ) ) ? strtolower( $home_parts['scheme'] ) : 'https';
		$home_host   = ( is_array( $home_parts ) && ! empty( $home_parts['host'] ) ) ? strtolower( $home_parts['host'] ) : '';
		$home_port   = ( is_array( $home_parts ) && isset( $home_parts['port'] ) ) ? ':' . (int) $home_parts['port'] : '';

		if ( 0 === strpos( $src, '//' ) ) {
			// Scheme-relative: the src carries its own host (and port, if
			// any), so only the scheme is inherited from home.
			$src = $home_scheme . ':' . $src;
		} elseif ( 0 === strpos( $src, '/' ) ) {
			$src = $home_scheme . '://' . $home_host . $home_port . $src;
		}

		$parts = wp_parse_url( $src );
		if ( ! is_array( $parts ) || empty( $parts['scheme'] ) || empty( $parts['host'] ) ) {
			return null;
		}

		$scheme = strtolower( $parts['scheme'] );
		if ( ! in_array( $scheme, array( 'http', 'https' ), true ) ) {
			return null;
		}

		$host  = strtolower( $parts['host'] );
		$path  = $parts['path'] ?? '';
		$query = $parts['query'] ?? '';

		if ( $host === $home_host && '' !== $query ) {
			$query = self::strip_query_param( $query, 'ver' );
		}

		$result = $scheme . '://' . $host;
		if ( isset( $parts['port'] ) ) {
			$result .= ':' . $parts['port'];
		}
		$result .= $path;
		if ( '' !== $query ) {
			$result .= '?' . $query;
		}

		return $result;
	}

	/**
	 * Whether a URL's host matches `$home_url`'s host (case-insensitive).
	 *
	 * @param string $url      URL to check.
	 * @param string $home_url Site home URL.
	 * @return bool
	 */
	public static function is_local( string $url, string $home_url ): bool {
		$host = self::host( $url );

		return '' !== $host && self::host( $home_url ) === $host;
	}

	/**
	 * Lower-cased host of a URL, including scheme-relative `//host/x` ones.
	 * Empty string if the URL has no host (e.g. a bare path).
	 *
	 * @param string $url URL to inspect.
	 * @return string
	 */
	public static function host( string $url ): string {
		$url = trim( $url );
		if ( 0 === strpos( $url, '//' ) ) {
			$url = 'https:' . $url;
		}

		$host = wp_parse_url( $url, PHP_URL_HOST );

		return is_string( $host ) ? strtolower( $host ) : '';
	}

	/**
	 * A display-safe copy of a URL: the value of every query param whose
	 * name matches `$redacted_params` (case-insensitive) is replaced with
	 * `…`. The param key and every other param are left untouched.
	 *
	 * Operates on the raw query string (not parse_str()/http_build_query())
	 * so untouched params keep their original encoding byte-for-byte.
	 *
	 * @param string        $url             URL to redact for display.
	 * @param array<string> $redacted_params Query param names to redact.
	 * @return string
	 */
	public static function display( string $url, array $redacted_params ): string {
		$query_pos = strpos( $url, '?' );
		if ( false === $query_pos ) {
			return $url;
		}

		$base  = substr( $url, 0, $query_pos );
		$query = substr( $url, $query_pos + 1 );
		if ( '' === $query ) {
			return $url;
		}

		$redacted_lower = array_map( 'strtolower', $redacted_params );
		$pairs          = explode( '&', $query );

		foreach ( $pairs as &$pair ) {
			$eq  = strpos( $pair, '=' );
			$key = false !== $eq ? substr( $pair, 0, $eq ) : $pair;

			if ( in_array( strtolower( rawurldecode( $key ) ), $redacted_lower, true ) ) {
				$pair = $key . '=…';
			}
		}
		unset( $pair );

		return $base . '?' . implode( '&', $pairs );
	}

	/**
	 * A stable identity key for a script: one src (or, for an inline
	 * script, one content fingerprint) always hashes to the same key, and
	 * a src and an inline fingerprint sharing the same literal value never
	 * collide (the `src:`/`inline:` prefix disambiguates them).
	 *
	 * @param string|null $normalised_src     Normalised src, or null for inline.
	 * @param string|null $inline_fingerprint Inline script content fingerprint.
	 * @return string
	 */
	public static function script_key( ?string $normalised_src, ?string $inline_fingerprint ): string {
		if ( null !== $normalised_src && '' !== $normalised_src ) {
			return hash( 'sha256', 'src:' . $normalised_src );
		}

		return hash( 'sha256', 'inline:' . (string) $inline_fingerprint );
	}

	/**
	 * Identity for an inline block WordPress prints for a registered
	 * handle (`wp_localize_script`, `wp_add_inline_script`). The block is
	 * one script whose content may change; content change is recorded as
	 * drift on the row, not as a new row.
	 *
	 * Keyed on handle and position so both capture tiers converge on the
	 * same row: the registry knows the handle and position directly, and
	 * the rendered markup carries them in `id="{handle}-js-{position}"`.
	 *
	 * @param string $handle   Script handle.
	 * @param string $position `data`|`before`|`after`.
	 * @return string
	 */
	public static function inline_key( string $handle, string $position ): string {
		return hash( 'sha256', 'inline-handle:' . $handle . ':' . $position );
	}

	/**
	 * Remove every occurrence of a query param by name from a raw query
	 * string, leaving the rest byte-for-byte as given.
	 *
	 * @param string $query Raw query string (no leading `?`).
	 * @param string $name  Param name to remove (case-insensitive).
	 * @return string
	 */
	private static function strip_query_param( string $query, string $name ): string {
		$pairs = array_filter(
			explode( '&', $query ),
			static function ( $pair ) use ( $name ) {
				$eq  = strpos( $pair, '=' );
				$key = false !== $eq ? substr( $pair, 0, $eq ) : $pair;

				return strtolower( rawurldecode( $key ) ) !== strtolower( $name );
			}
		);

		return implode( '&', $pairs );
	}
}
