<?php
/**
 * Stable fingerprinting of inline script bodies.
 *
 * @package DragonCheckoutGuard
 */

namespace DragonCheckoutGuard;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Kept pure (no WordPress calls beyond translating `preview()`'s failure
 * placeholder) so it can be unit tested without a database. Two copies of
 * the same inline checkout/gateway config that
 * differ only in dynamic per-request values (nonces, order ids, cart
 * hashes, timestamps) must fingerprint identically, while genuinely
 * different scripts must not collide.
 */
class Inline_Fingerprint {

	/**
	 * A stable content fingerprint: the body is normalised (comments
	 * stripped, string literals collapsed, long hex/base64-looking runs
	 * and bare digit runs zeroed, whitespace collapsed) before hashing, so
	 * dynamic per-request values don't fragment one script into many
	 * observed identities.
	 *
	 * @param string $body Inline script text content.
	 * @return string sha256 hex digest of the normalised body.
	 */
	public static function fingerprint( string $body ): string {
		return hash( 'sha256', self::normalise( $body ) );
	}

	/**
	 * The exact-body sha256 - no normalisation. Lets a caller distinguish
	 * "same normalised shape" (fingerprint) from "byte-for-byte identical"
	 * (raw_hash).
	 *
	 * @param string $body Inline script text content.
	 * @return string sha256 hex digest of the exact body.
	 */
	public static function raw_hash( string $body ): string {
		return hash( 'sha256', $body );
	}

	/**
	 * A display-safe (caller escapes) preview: the first 120 chars of the
	 * whitespace-collapsed, trimmed body, with the string values of
	 * sensitive-looking keys (nonce, token, secret, key, hash, email,
	 * e-mail, name, phone, address, postcode, zip, user, customer,
	 * session) redacted first, so a stored preview never carries a
	 * nonce, token or customer identity.
	 *
	 * A PCRE failure (a backtrack or JIT stack limit on a large body) fails
	 * to a fixed placeholder, never to the body it was given: this string is
	 * stored on the row and read back on the inventory screens, in the CSV
	 * exports and on the printed record, so falling back to the raw body
	 * would copy a nonce or a customer's name into all four.
	 *
	 * @param string $body Inline script text content.
	 * @return string
	 */
	public static function preview( string $body ): string {
		$pattern  = '/(["\']?)((?<![A-Za-z0-9_])[A-Za-z0-9_]{0,40}?(?:nonce|token|secret|key|hash|email|e-mail|name|phone|address|postcode|zip|user|customer|session)[A-Za-z0-9_]{0,40})\1(\s*[:=]\s*)(["\'])(?:\\\\.|(?!\4).)*\4/i';
		$redacted = preg_replace( $pattern, '$1$2$1$3"[redacted]"', $body );

		if ( null === $redacted ) {
			return __( '[preview unavailable]', 'dragon-checkout-guard' );
		}

		return mb_substr( self::collapse_whitespace( $redacted ), 0, 120 );
	}

	/**
	 * Normalise a body for stable fingerprinting: strip comments, collapse
	 * string literals to `"S"`, zero long hex/base64 runs and bare digit
	 * runs, then collapse whitespace.
	 *
	 * @param string $body Inline script text content.
	 * @return string
	 */
	private static function normalise( string $body ): string {
		$body = self::strip_comments( $body );
		$body = self::collapse_string_literals( $body );
		$body = self::zero_hex_base64_runs( $body );
		$body = preg_replace( '/\d+/', '0', $body ) ?? $body;

		return self::collapse_whitespace( $body );
	}

	/**
	 * Strip `<!-- … -->` HTML comments, then C-style block comments
	 * and `//…` line comments via a quote-state scanner (see
	 * strip_code_comments()) so a `//` or `/*` occurring anywhere inside
	 * an open string literal - not just immediately after the opening
	 * quote - is never mistaken for a comment start. A regex lookbehind
	 * can only see the single character immediately before `//`/`/*`, so
	 * it can't tell "still inside the string opened earlier on this line"
	 * from "back in code"; only tracking string state char-by-char can.
	 *
	 * @param string $body Text to strip comments from.
	 * @return string
	 */
	private static function strip_comments( string $body ): string {
		$body = preg_replace( '/<!--.*?-->/s', '', $body ) ?? $body;

		return self::strip_code_comments( $body );
	}

	/**
	 * States for strip_code_comments()'s single-pass scanner.
	 */
	private const SCAN_NORMAL        = 'normal';
	private const SCAN_STRING        = 'string';
	private const SCAN_LINE_COMMENT  = 'line_comment';
	private const SCAN_BLOCK_COMMENT = 'block_comment';

	/**
	 * Single-pass character scanner that strips C-style block
	 * comments and `//…` line comments while tracking whether the cursor
	 * is inside a single-, double- or backtick-quoted string (with
	 * backslash-escape handling) - `//` and `/*` are only ever treated as
	 * comment starts outside of a string. String contents (including any
	 * `//`/`/*` they contain) are left completely untouched for the
	 * subsequent literal-replacement step. An unterminated string at the
	 * end of the body is copied through as-is rather than erroring.
	 *
	 * Operates byte-wise, which is safe on UTF-8 input: every delimiter
	 * this scanner looks for (`'"\`/*\n\\`) is ASCII, and UTF-8
	 * continuation bytes are always ≥ 0x80 so they can never be mistaken
	 * for one.
	 *
	 * @param string $body Text (post HTML-comment-stripping) to scan.
	 * @return string
	 */
	private static function strip_code_comments( string $body ): string {
		$length     = strlen( $body );
		$output     = '';
		$state      = self::SCAN_NORMAL;
		$quote_char = '';
		$i          = 0;

		while ( $i < $length ) {
			$char = $body[ $i ];
			$next = $i + 1 < $length ? $body[ $i + 1 ] : '';

			if ( self::SCAN_LINE_COMMENT === $state ) {
				if ( "\n" === $char ) {
					$output .= $char;
					$state   = self::SCAN_NORMAL;
				}
				++$i;
				continue;
			}

			if ( self::SCAN_BLOCK_COMMENT === $state ) {
				if ( '*' === $char && '/' === $next ) {
					$state = self::SCAN_NORMAL;
					$i    += 2;
				} else {
					++$i;
				}
				continue;
			}

			if ( self::SCAN_STRING === $state ) {
				$output .= $char;
				if ( '\\' === $char && '' !== $next ) {
					$output .= $next;
					$i      += 2;
					continue;
				}
				if ( $char === $quote_char ) {
					$state = self::SCAN_NORMAL;
				}
				++$i;
				continue;
			}

			// Normal (non-string, non-comment) state.
			if ( "'" === $char || '"' === $char || '`' === $char ) {
				$state      = self::SCAN_STRING;
				$quote_char = $char;
				$output    .= $char;
				++$i;
				continue;
			}

			if ( '/' === $char && '/' === $next ) {
				$state = self::SCAN_LINE_COMMENT;
				$i    += 2;
				continue;
			}

			if ( '/' === $char && '*' === $next ) {
				$state = self::SCAN_BLOCK_COMMENT;
				$i    += 2;
				continue;
			}

			$output .= $char;
			++$i;
		}

		return $output;
	}

	/**
	 * Replace every single-, double- or backtick-quoted string literal
	 * with the literal token `"S"`, via a single-pass byte scanner
	 * (mirroring strip_code_comments()'s quote handling) rather than
	 * three independent per-quote regexes. Two failure modes with the
	 * old regex approach motivated this: a large literal (e.g. a
	 * percent-encoded WooCommerce settings blob) can exceed PCRE's
	 * backtrack/JIT-stack limits, at which point preg_replace() returns
	 * null and the raw, per-request-value-bearing body is kept instead of
	 * being collapsed; and an escaped or mismatched quote inside one
	 * quote style's literal can desynchronise a later independent pass
	 * for a different quote style, letting per-session values leak
	 * through uncollapsed. A single scanner that tracks one quote state
	 * across the whole body can't hit either failure mode.
	 *
	 * @param string $body Text to collapse string literals in.
	 * @return string
	 */
	private static function collapse_string_literals( string $body ): string {
		$out   = '';
		$len   = strlen( $body );
		$quote = '';
		$i     = 0;

		while ( $i < $len ) {
			$ch = $body[ $i ];

			if ( '' !== $quote ) {
				if ( '\\' === $ch ) {
					$i += 2;
					continue;
				}
				if ( $ch === $quote ) {
					$quote = '';
					$out  .= '"S"';
				}
				++$i;
				continue;
			}

			if ( "'" === $ch || '"' === $ch || '`' === $ch ) {
				$quote = $ch;
				++$i;
				continue;
			}

			$out .= $ch;
			++$i;
		}

		// An unterminated literal at the end of the body is dropped rather
		// than copied through: its contents are exactly the per-request
		// values this pass exists to remove.
		return $out;
	}

	/**
	 * Replace runs of 16+ hex/base64-alphabet characters that contain at
	 * least one digit with a single `0`. The digit requirement keeps
	 * ordinary long lowercase-only identifiers/hostnames (e.g.
	 * `googletagmanager`) from being mistaken for a hex/base64 token,
	 * while still catching nonces, hashes and client secrets, which
	 * always mix digits in.
	 *
	 * @param string $body Text to zero long hex/base64 runs in.
	 * @return string
	 */
	private static function zero_hex_base64_runs( string $body ): string {
		return preg_replace_callback(
			'/[A-Za-z0-9+\/=]{16,}/',
			static function ( array $matches ): string {
				return 1 === preg_match( '/\d/', $matches[0] ) ? '0' : $matches[0];
			},
			$body
		) ?? $body;
	}

	/**
	 * Collapse any run of whitespace to a single space and trim the ends.
	 *
	 * @param string $body Text to collapse whitespace in.
	 * @return string
	 */
	private static function collapse_whitespace( string $body ): string {
		return trim( preg_replace( '/\s+/', ' ', $body ) ?? $body );
	}
}
