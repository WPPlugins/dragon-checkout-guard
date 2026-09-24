<?php
/**
 * Validation of browser-collector report payloads.
 *
 * @package DragonCheckoutGuard
 */

namespace DragonCheckoutGuard;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * The hostile-input gate in front of the plugin's only public endpoint.
 *
 * Everything this class is handed is attacker-controlled: the collector
 * token is printed into the page source, so any visitor can read it and
 * POST a payload of their choosing. Nothing here is trusted - the page key
 * must be one of the currently enabled keys, every row must identify
 * exactly one thing (a normalisable http(s) src, or a 64-hex inline hash),
 * every scalar is type-checked before use, and anything that doesn't fit is
 * dropped and counted rather than coerced.
 *
 * Kept pure (no WordPress calls beyond `Url_Normaliser`, itself pure) so
 * the whole gate is unit tested without a database: the caller supplies the
 * enabled page keys and the home URL.
 */
class Report_Validator {

	/**
	 * Maximum rows accepted in one report. A payload with more is rejected
	 * outright rather than truncated - a caller sending 10k rows is not a
	 * caller worth partially trusting.
	 */
	const MAX_ROWS = 300;

	/**
	 * Maximum accepted length of a raw `src`, checked before normalisation.
	 */
	const MAX_SRC_LENGTH = 2048;

	/**
	 * The only `kind` values that may reach the database; anything else
	 * falls back to `script`.
	 */
	const KINDS = array( 'script', 'module' );

	/**
	 * Control characters (C0 plus DEL) that must never appear in a src.
	 */
	const CONTROL_CHARS = '/[\x00-\x1F\x7F]/';

	/**
	 * Validate one report payload into rows `Observations::record()` can
	 * consume directly.
	 *
	 * @param mixed                $payload    Decoded JSON body (any type - not trusted to be an array).
	 * @param array<string,string> $known_keys Enabled page keys, as `Scope::enabled_keys()` returns them:
	 *                                         page key => label/path. Matched on the *keys*.
	 * @param string               $home_url   Site home URL, for resolving relative srcs.
	 * @return array{ok:bool,page_key:?string,rows:array<int,array<string,mixed>>,dropped:int,error:?string} {
	 *     Each surviving row is shaped exactly as `Observations::record()` reads it.
	 *
	 *     @type string      $script_key  `Url_Normaliser::script_key()` of the row's identity.
	 *     @type string|null $src         Normalised absolute http(s) src, or null for an inline row.
	 *     @type string|null $inline_hash Lower-case 64-hex inline hash, or null for a src row.
	 *     @type string      $kind        `script` or `module`.
	 *     @type int         $dyn         1 if the script was injected at runtime, else 0.
	 * }
	 */
	public static function validate( $payload, array $known_keys, string $home_url ): array {
		if ( ! is_array( $payload ) ) {
			return self::fail( 'invalid_payload' );
		}

		$page_key = $payload['page_key'] ?? null;

		if ( ! is_string( $page_key ) || '' === $page_key || ! isset( $known_keys[ $page_key ] ) ) {
			return self::fail( 'unknown_page_key' );
		}

		$rows = $payload['rows'] ?? null;

		if ( ! is_array( $rows ) ) {
			return self::fail( 'invalid_rows' );
		}

		if ( count( $rows ) > self::MAX_ROWS ) {
			return self::fail( 'too_many_rows' );
		}

		$clean   = array();
		$dropped = 0;

		foreach ( $rows as $row ) {
			$parsed = is_array( $row ) ? self::parse_row( $row, $home_url ) : null;

			if ( null === $parsed ) {
				++$dropped;
				continue;
			}

			$key = $parsed['script_key'];

			if ( isset( $clean[ $key ] ) ) {
				// First sighting wins, but a later duplicate reported as
				// runtime-injected upgrades the flag: a script present in
				// the static HTML *and* re-inserted by another script is
				// still a runtime injection worth flagging.
				if ( 1 === $parsed['dyn'] ) {
					$clean[ $key ]['dyn'] = 1;
				}
				continue;
			}

			$clean[ $key ] = $parsed;
		}

		return array(
			'ok'       => true,
			'page_key' => $page_key,
			'rows'     => array_values( $clean ),
			'dropped'  => $dropped,
			'error'    => null,
		);
	}

	/**
	 * Validate one raw row into observation shape, or null to drop it.
	 *
	 * A row must identify exactly one thing: either a src that normalises
	 * to an absolute http(s) URL, or a 64-hex inline content hash. Both, or
	 * neither, is ambiguous and dropped.
	 *
	 * @param array<string,mixed> $row      Raw row from the payload.
	 * @param string              $home_url Site home URL.
	 * @return array<string,mixed>|null
	 */
	private static function parse_row( array $row, string $home_url ): ?array {
		$raw_src  = isset( $row['src'] ) && is_string( $row['src'] ) ? trim( $row['src'] ) : '';
		$raw_hash = isset( $row['hash'] ) && is_string( $row['hash'] ) ? trim( $row['hash'] ) : '';

		$has_src  = '' !== $raw_src;
		$has_hash = '' !== $raw_hash;

		if ( $has_src === $has_hash ) {
			return null;
		}

		$src         = null;
		$inline_hash = null;

		if ( $has_src ) {
			if ( strlen( $raw_src ) > self::MAX_SRC_LENGTH ) {
				return null;
			}

			// Checked before normalising, because parse_url() happily carries a
			// NUL or a newline through into the stored src, where it renders
			// invisibly: two srcs that look identical in the admin review
			// screen would be different scripts. Evidence has to be readable
			// to be evidence.
			if ( 1 === preg_match( self::CONTROL_CHARS, $raw_src ) ) {
				return null;
			}

			$src = Url_Normaliser::normalise( $raw_src, $home_url );

			if ( null === $src ) {
				return null;
			}
		} else {
			$candidate = strtolower( $raw_hash );

			if ( 1 !== preg_match( '/^[a-f0-9]{64}$/', $candidate ) ) {
				return null;
			}

			$inline_hash = $candidate;
		}

		$kind = isset( $row['kind'] ) && is_string( $row['kind'] ) && in_array( $row['kind'], self::KINDS, true )
			? $row['kind']
			: 'script';

		// is_scalar() first: `! empty( array( 'x' ) )` is true, and an array
		// must never reach a tinyint column.
		$dyn = ( isset( $row['dyn'] ) && is_scalar( $row['dyn'] ) && (bool) $row['dyn'] ) ? 1 : 0;

		return array(
			'script_key'  => Url_Normaliser::script_key( $src, $inline_hash ),
			'src'         => $src,
			'inline_hash' => $inline_hash,
			'kind'        => $kind,
			'dyn'         => $dyn,
		);
	}

	/**
	 * A rejected-payload result.
	 *
	 * @param string $error Machine-readable reason code.
	 * @return array{ok:bool,page_key:?string,rows:array<int,array<string,mixed>>,dropped:int,error:?string}
	 */
	private static function fail( string $error ): array {
		return array(
			'ok'       => false,
			'page_key' => null,
			'rows'     => array(),
			'dropped'  => 0,
			'error'    => $error,
		);
	}
}
