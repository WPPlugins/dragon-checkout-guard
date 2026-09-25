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
	 * Default ports of the two schemes a script can be loaded over.
	 */
	private const SPECIAL_PORTS = array(
		'http'  => 80,
		'https' => 443,
	);

	/**
	 * Characters the URL Standard's path percent-encode set adds to the C0
	 * control set (which covers everything below 0x20 and above 0x7E).
	 */
	private const PATH_ENCODE = array( ' ', '"', '#', '<', '>', '?', '`', '{', '}' );

	/**
	 * Characters the URL Standard's special-query percent-encode set adds
	 * to the C0 control set.
	 */
	private const QUERY_ENCODE = array( ' ', '"', '#', '<', '>', "'" );

	/**
	 * Normalise a raw `<script src>` (or CSP/observation-reported URL) into
	 * a canonical absolute URL, or null if it isn't one worth recording.
	 *
	 * The src is parsed the way a browser parses it - the WHATWG URL
	 * Standard's basic URL parser for the `http`/`https` schemes - so the
	 * host and path recorded are the host and path the browser fetched.
	 * PHP's `parse_url()` follows a different grammar, and the gap is
	 * exploitable: a browser reads `\` as `/` and drops tabs and newlines
	 * anywhere in a URL, so `https://evil.com\@js.stripe.com/v3/` loads
	 * from evil.com while `parse_url()` reports js.stripe.com.
	 *
	 * - A relative src (root-relative, scheme-relative or path-relative)
	 *   resolves against `$base_url` - the page it was on, after any
	 *   `<base href>` - falling back to `$home_url` when no page URL is
	 *   known.
	 * - Scheme and host are lower-cased (the host is also percent-decoded,
	 *   IDNA-mapped and, when numeric, written as a dotted IPv4 address);
	 *   the path/query case is untouched.
	 * - A default port is dropped; any other port is kept.
	 * - Dot segments (including `%2e` spellings) are removed from the path.
	 * - The fragment is dropped, as is an empty query.
	 * - For a local URL (same host and port as `$home_url`, see `site()`)
	 *   the `ver` query param is
	 *   stripped, since it's WordPress's own cache-busting version string
	 *   and would otherwise fragment one script into many observed keys.
	 *   External URLs keep `ver` - it may be a script's real, meaningful
	 *   query param rather than a WP asset version.
	 * - Anything that isn't ultimately http(s) (`javascript:`, `data:`), or
	 *   that a browser could not parse either, returns null, as does an
	 *   empty or whitespace-only src. A caller recording what a page loads
	 *   records such a src with `unparsed_key()` instead of dropping it.
	 *
	 * Normalising an already normalised URL returns it unchanged.
	 *
	 * @param string      $src      Raw script src.
	 * @param string      $home_url Site home URL, used to resolve relative srcs
	 *                              and to decide whether a src is local.
	 * @param string|null $base_url URL a relative src resolves against;
	 *                              null means `$home_url`.
	 * @return string|null
	 */
	public static function normalise( string $src, string $home_url, ?string $base_url = null ): ?string {
		if ( '' === trim( $src ) ) {
			return null;
		}

		$home = self::parse( $home_url, null );
		$base = null;

		if ( null !== $base_url && '' !== trim( $base_url ) ) {
			$base = self::parse( $base_url, $home );
		}

		$url = self::parse( $src, $base ?? $home );

		if ( null === $url ) {
			return null;
		}

		$query = (string) $url['query'];

		if ( null !== $home && self::site_of( $url ) === self::site_of( $home ) && '' !== $query ) {
			$query = self::strip_query_param( $query, 'ver' );
		}

		$result = $url['scheme'] . '://' . $url['host'];

		if ( null !== $url['port'] ) {
			$result .= ':' . $url['port'];
		}

		$result .= '/' . implode( '/', $url['path'] );

		if ( '' !== $query ) {
			$result .= '?' . $query;
		}

		return $result;
	}

	/**
	 * The identity key for a script src that `normalise()` could not turn
	 * into an http(s) URL - a `data:` URI, or a src no parser agrees on.
	 * A browser may still have run it, so it is recorded rather than
	 * skipped, under its exact raw text in a namespace of its own that can
	 * collide with neither a src, an inline fingerprint nor a handle key.
	 *
	 * @param string $raw_src The src exactly as the page or registry gave it.
	 * @return string
	 */
	public static function unparsed_key( string $raw_src ): string {
		return hash( 'sha256', 'raw-src:' . $raw_src );
	}

	/**
	 * A short, display-safe copy of a src `normalise()` could not parse:
	 * control characters shown as U+FFFD, redacted params redacted, and cut
	 * to 250 characters (a `data:` URI can run to megabytes).
	 *
	 * @param string        $raw_src         The raw src.
	 * @param array<string> $redacted_params Query param names to redact.
	 * @return string
	 */
	public static function unparsed_display( string $raw_src, array $redacted_params ): string {
		$visible = preg_replace( '/[\x00-\x1F\x7F]/', "\u{FFFD}", $raw_src );
		$visible = self::display( null === $visible ? '' : $visible, $redacted_params );

		if ( strlen( $visible ) <= 250 ) {
			return $visible;
		}

		$cut = 1 === preg_match( '/^.{0,250}/us', $visible, $m ) ? $m[0] : substr( $visible, 0, 250 );

		return $cut === $visible ? $visible : $cut . '…';
	}

	/**
	 * A URL path with its dot segments resolved the way the URL Standard
	 * resolves them: `\` read as `/`, and `.`/`..` recognised in their
	 * percent-encoded spellings (`%2e`, `.%2E`, `%2e%2e` ...) too. Only
	 * whole dot segments are decoded - `jquery%2emin.js` is left alone.
	 *
	 * For matching a stored src's path against directory prefixes: a src
	 * recorded before normalisation handled these spellings still names
	 * the directory the browser really loaded from.
	 *
	 * @param string $path URL path, `/`-leading.
	 * @return string
	 */
	public static function canonical_path( string $path ): string {
		$segments = array();
		$pieces   = explode( '/', str_replace( '\\', '/', $path ) );

		// A `/`-leading path splits into a leading empty piece.
		if ( '' === $pieces[0] ) {
			array_shift( $pieces );
		}

		$last = count( $pieces ) - 1;

		foreach ( $pieces as $index => $piece ) {
			$lower = strtolower( $piece );

			if ( self::is_double_dot( $lower ) ) {
				array_pop( $segments );

				if ( $index === $last ) {
					$segments[] = '';
				}
			} elseif ( self::is_single_dot( $lower ) ) {
				if ( $index === $last ) {
					$segments[] = '';
				}
			} else {
				$segments[] = $piece;
			}
		}

		return '/' . implode( '/', $segments );
	}

	/**
	 * The path a web server serves a URL path from, for deciding which
	 * directory a script really came from. On top of `canonical_path()`,
	 * the encoded separators and dots a server decodes before resolving
	 * dot segments (`%2f`, `%5c`, `%2e`, as nginx and IIS do) are decoded
	 * first, so `plugins/woocommerce/..%2f..%2fuploads/x.js` is not
	 * credited to WooCommerce either. Stricter than the URL Standard on
	 * purpose: it only ever withholds a directory's credit, never grants it.
	 *
	 * @param string $path URL path, `/`-leading.
	 * @return string
	 */
	public static function served_path( string $path ): string {
		return self::canonical_path( str_ireplace( array( '%2f', '%5c', '%2e' ), array( '/', '/', '.' ), $path ) );
	}

	/**
	 * Parse a URL as a browser does: the URL Standard's basic URL parser,
	 * restricted to the `http` and `https` schemes (the only ones a script
	 * is fetched over from a web page).
	 *
	 * @param string                                                                                          $input Raw URL.
	 * @param array{scheme:string,host:string,port:?int,path:array<int,string>,query:?string}|null $base  Parsed base, for a relative input.
	 * @return array{scheme:string,host:string,port:?int,path:array<int,string>,query:?string}|null
	 *         Null when the input is not an http(s) URL or does not parse.
	 */
	private static function parse( string $input, ?array $base ): ?array {
		// Leading and trailing C0 controls and spaces go, and ASCII tab and
		// newline are removed from anywhere in the input.
		$input = preg_replace( '/^[\x00-\x20]+|[\x00-\x20]+$/', '', $input );

		if ( null === $input ) {
			return null;
		}

		$chars = preg_split( '//u', str_replace( array( "\t", "\n", "\r" ), '', $input ), -1, PREG_SPLIT_NO_EMPTY );

		if ( false === $chars ) {
			return null;
		}

		$length  = count( $chars );
		$url     = array(
			'scheme' => '',
			'host'   => '',
			'port'   => null,
			'path'   => array(),
			'query'  => null,
		);
		$state   = 'scheme start';
		$buffer  = '';
		$buf_len = 0;
		$at_seen = false;
		$bracket = false;

		for ( $pointer = 0; $pointer <= $length; $pointer++ ) {
			$c = $pointer < $length ? $chars[ $pointer ] : null;

			switch ( $state ) {
				case 'scheme start':
					if ( null !== $c && 1 === preg_match( '/^[A-Za-z]$/', $c ) ) {
						$buffer .= strtolower( $c );
						$state   = 'scheme';
					} else {
						$state = 'no scheme';
						--$pointer;
					}
					break;

				case 'scheme':
					if ( null !== $c && 1 === preg_match( '/^[A-Za-z0-9+\-.]$/', $c ) ) {
						$buffer .= strtolower( $c );
					} elseif ( ':' === $c ) {
						if ( ! isset( self::SPECIAL_PORTS[ $buffer ] ) ) {
							return null;
						}

						$url['scheme'] = $buffer;
						$buffer        = '';
						$state         = ( null !== $base && $base['scheme'] === $url['scheme'] ) ? 'special relative or authority' : 'special authority slashes';
					} else {
						$buffer  = '';
						$state   = 'no scheme';
						$pointer = -1;
					}
					break;

				case 'no scheme':
					if ( null === $base ) {
						return null;
					}

					$state = 'relative';
					--$pointer;
					break;

				case 'special relative or authority':
					if ( '/' === $c && '/' === ( $chars[ $pointer + 1 ] ?? null ) ) {
						$state = 'special authority ignore slashes';
						++$pointer;
					} else {
						$state = 'relative';
						--$pointer;
					}
					break;

				case 'relative':
					$url['scheme'] = $base['scheme'];

					if ( '/' === $c || '\\' === $c ) {
						$state = 'relative slash';
					} else {
						$url['host']  = $base['host'];
						$url['port']  = $base['port'];
						$url['path']  = $base['path'];
						$url['query'] = $base['query'];

						if ( '?' === $c ) {
							$url['query'] = '';
							$state        = 'query';
						} elseif ( '#' === $c ) {
							return $url;
						} elseif ( null !== $c ) {
							$url['query'] = null;
							array_pop( $url['path'] );
							$state = 'path';
							--$pointer;
						}
					}
					break;

				case 'relative slash':
					if ( '/' === $c || '\\' === $c ) {
						$state = 'special authority ignore slashes';
					} else {
						$url['host'] = $base['host'];
						$url['port'] = $base['port'];
						$state       = 'path';
						--$pointer;
					}
					break;

				case 'special authority slashes':
					$state = 'special authority ignore slashes';

					if ( '/' === $c && '/' === ( $chars[ $pointer + 1 ] ?? null ) ) {
						++$pointer;
					} else {
						--$pointer;
					}
					break;

				case 'special authority ignore slashes':
					if ( '/' !== $c && '\\' !== $c ) {
						$state = 'authority';
						--$pointer;
					}
					break;

				case 'authority':
					// Everything up to the last `@` is userinfo, which is
					// never part of the recorded URL; the host follows it.
					if ( '@' === $c ) {
						$at_seen = true;
						$buffer  = '';
						$buf_len = 0;
					} elseif ( null === $c || '/' === $c || '?' === $c || '#' === $c || '\\' === $c ) {
						if ( $at_seen && '' === $buffer ) {
							return null;
						}

						$pointer -= $buf_len + 1;
						$buffer   = '';
						$buf_len  = 0;
						$state    = 'host';
					} else {
						$buffer .= $c;
						++$buf_len;
					}
					break;

				case 'host':
					if ( ':' === $c && ! $bracket ) {
						$host = '' === $buffer ? null : self::parse_host( $buffer );

						if ( null === $host ) {
							return null;
						}

						$url['host'] = $host;
						$buffer      = '';
						$state       = 'port';
					} elseif ( null === $c || '/' === $c || '?' === $c || '#' === $c || '\\' === $c ) {
						--$pointer;
						$host = '' === $buffer ? null : self::parse_host( $buffer );

						if ( null === $host ) {
							return null;
						}

						$url['host'] = $host;
						$buffer      = '';
						$state       = 'path start';
					} else {
						if ( '[' === $c ) {
							$bracket = true;
						} elseif ( ']' === $c ) {
							$bracket = false;
						}

						$buffer .= $c;
					}
					break;

				case 'port':
					if ( null !== $c && 1 === preg_match( '/^[0-9]$/', $c ) ) {
						$buffer .= $c;
					} elseif ( null === $c || '/' === $c || '?' === $c || '#' === $c || '\\' === $c ) {
						if ( '' !== $buffer ) {
							$digits = ltrim( $buffer, '0' );

							if ( strlen( $digits ) > 5 || (int) $digits > 65535 ) {
								return null;
							}

							$url['port'] = self::SPECIAL_PORTS[ $url['scheme'] ] === (int) $digits ? null : (int) $digits;
							$buffer      = '';
						}

						$state = 'path start';
						--$pointer;
					} else {
						return null;
					}
					break;

				case 'path start':
					$state = 'path';

					if ( '/' !== $c && '\\' !== $c ) {
						--$pointer;
					}
					break;

				case 'path':
					if ( null === $c || '/' === $c || '\\' === $c || '?' === $c || '#' === $c ) {
						$lower = strtolower( $buffer );
						$slash = '/' === $c || '\\' === $c;

						if ( self::is_double_dot( $lower ) ) {
							array_pop( $url['path'] );

							if ( ! $slash ) {
								$url['path'][] = '';
							}
						} elseif ( self::is_single_dot( $lower ) ) {
							if ( ! $slash ) {
								$url['path'][] = '';
							}
						} else {
							$url['path'][] = $buffer;
						}

						$buffer = '';

						if ( '?' === $c ) {
							$url['query'] = '';
							$state        = 'query';
						} elseif ( '#' === $c ) {
							return $url;
						}
					} else {
						$buffer .= self::percent_encode( $c, self::PATH_ENCODE );
					}
					break;

				case 'query':
					if ( null === $c || '#' === $c ) {
						$url['query'] .= $buffer;

						return $url;
					}

					$buffer .= self::percent_encode( $c, self::QUERY_ENCODE );
					break;
			}
		}

		return $url;
	}

	/**
	 * Parse a special URL's host as the URL Standard's host parser does:
	 * an IPv6 literal, a (percent-decoded, IDNA-mapped) domain, or an IPv4
	 * address in any of the numeric spellings a browser accepts.
	 *
	 * @param string $input Host text between the authority and the port/path.
	 * @return string|null Serialised host, or null on failure.
	 */
	private static function parse_host( string $input ): ?string {
		if ( '[' === $input[0] ) {
			return ']' === substr( $input, -1 ) ? self::parse_ipv6( substr( $input, 1, -1 ) ) : null;
		}

		$domain = rawurldecode( $input );

		if ( 1 !== preg_match( '//u', $domain ) ) {
			return null;
		}

		$ascii = self::domain_to_ascii( $domain );

		if ( null === $ascii || '' === $ascii || 1 === preg_match( '/[\x00-\x20#%\/:<>?@\[\\\\\]^|\x7F]/', $ascii ) ) {
			return null;
		}

		return self::ends_in_number( $ascii ) ? self::parse_ipv4( $ascii ) : $ascii;
	}

	/**
	 * UTS #46 ToASCII with the URL Standard's options. An all-ASCII domain
	 * with no `xn--` label is simply lower-cased; anything else needs the
	 * intl extension, and without it the host is reported as unparseable
	 * rather than guessed at.
	 *
	 * @param string $domain Percent-decoded UTF-8 domain.
	 * @return string|null
	 */
	private static function domain_to_ascii( string $domain ): ?string {
		if ( 1 !== preg_match( '/[^\x00-\x7F]/', $domain ) && 1 !== preg_match( '/(^|\.)xn--/i', $domain ) ) {
			return strtolower( $domain );
		}

		if ( ! function_exists( 'idn_to_ascii' ) || ! defined( 'INTL_IDNA_VARIANT_UTS46' ) ) {
			return null;
		}

		$info = array();
		idn_to_ascii( $domain, IDNA_NONTRANSITIONAL_TO_ASCII | IDNA_CHECK_BIDI | IDNA_CHECK_CONTEXTJ, INTL_IDNA_VARIANT_UTS46, $info );

		// The URL Standard runs ToASCII with CheckHyphens and
		// VerifyDnsLength off, so those errors do not fail the host.
		$ignored = IDNA_ERROR_EMPTY_LABEL | IDNA_ERROR_LABEL_TOO_LONG | IDNA_ERROR_DOMAIN_NAME_TOO_LONG
			| IDNA_ERROR_LEADING_HYPHEN | IDNA_ERROR_TRAILING_HYPHEN | IDNA_ERROR_HYPHEN_3_4;
		$errors  = (int) ( $info['errors'] ?? -1 );

		if ( 0 !== ( $errors & ~$ignored ) || ! isset( $info['result'] ) || ! is_string( $info['result'] ) ) {
			return null;
		}

		return $info['result'];
	}

	/**
	 * Whether a domain's last label is numeric, which makes the whole host
	 * an IPv4 address (or a failure) in the URL Standard.
	 *
	 * @param string $domain ASCII domain.
	 * @return bool
	 */
	private static function ends_in_number( string $domain ): bool {
		$parts = explode( '.', $domain );

		if ( '' === end( $parts ) ) {
			if ( 1 === count( $parts ) ) {
				return false;
			}

			array_pop( $parts );
		}

		$last = (string) end( $parts );

		return ( '' !== $last && 1 === preg_match( '/^[0-9]+$/', $last ) ) || null !== self::ipv4_number( $last );
	}

	/**
	 * The URL Standard's IPv4 parser, serialised as a dotted quad.
	 *
	 * @param string $input ASCII host ending in a number.
	 * @return string|null
	 */
	private static function parse_ipv4( string $input ): ?string {
		$parts = explode( '.', $input );

		if ( '' === end( $parts ) && count( $parts ) > 1 ) {
			array_pop( $parts );
		}

		$count = count( $parts );

		if ( $count > 4 ) {
			return null;
		}

		$numbers = array();

		foreach ( $parts as $part ) {
			$number = self::ipv4_number( $part );

			if ( null === $number ) {
				return null;
			}

			$numbers[] = $number;
		}

		$last = (int) array_pop( $numbers );

		foreach ( $numbers as $number ) {
			if ( $number > 255 ) {
				return null;
			}
		}

		if ( $last >= 256 ** ( 5 - $count ) ) {
			return null;
		}

		$address = $last;

		foreach ( $numbers as $index => $number ) {
			$address += $number * 256 ** ( 3 - $index );
		}

		return implode( '.', array( ( $address >> 24 ) & 255, ( $address >> 16 ) & 255, ( $address >> 8 ) & 255, $address & 255 ) );
	}

	/**
	 * One IPv4 part: decimal, `0x` hex or `0`-prefixed octal.
	 *
	 * @param string $part Dot-separated part.
	 * @return int|null Null when the part is not a number.
	 */
	private static function ipv4_number( string $part ): ?int {
		if ( '' === $part ) {
			return null;
		}

		$radix = 10;

		if ( strlen( $part ) >= 2 && 0 === strncasecmp( $part, '0x', 2 ) ) {
			$radix = 16;
			$part  = substr( $part, 2 );
		} elseif ( strlen( $part ) >= 2 && '0' === $part[0] ) {
			$radix = 8;
			$part  = substr( $part, 1 );
		}

		if ( '' === $part ) {
			return 0;
		}

		$patterns = array(
			8  => '/^[0-7]+$/',
			10 => '/^[0-9]+$/',
			16 => '/^[0-9A-Fa-f]+$/',
		);

		if ( 1 !== preg_match( $patterns[ $radix ], $part ) ) {
			return null;
		}

		$digits = ltrim( $part, '0' );

		// Anything this long is past 2^32 in every radix, and failing it
		// here keeps the arithmetic inside a 64-bit integer.
		if ( strlen( $digits ) > 12 ) {
			return PHP_INT_MAX;
		}

		return '' === $digits ? 0 : (int) intval( $digits, $radix );
	}

	/**
	 * An IPv6 literal, serialised as the URL Standard serialises it: lower
	 * case, no leading zeros, the first longest run of two or more zero
	 * pieces compressed to `::`.
	 *
	 * @param string $input Text between the brackets.
	 * @return string|null
	 */
	private static function parse_ipv6( string $input ): ?string {
		$binary = false !== strpos( $input, ':' ) && 1 === preg_match( '/^[0-9A-Fa-f:.]+$/', $input ) ? inet_pton( $input ) : false;

		if ( ! is_string( $binary ) || 16 !== strlen( $binary ) ) {
			return null;
		}

		$pieces = array_values( (array) unpack( 'n8', $binary ) );

		$best_start  = -1;
		$best_length = 1;

		for ( $i = 0; $i < 8; $i++ ) {
			$run = 0;

			while ( $i + $run < 8 && 0 === $pieces[ $i + $run ] ) {
				++$run;
			}

			if ( $run > $best_length ) {
				$best_start  = $i;
				$best_length = $run;
			}

			$i += max( 0, $run - 1 );
		}

		$out = '';

		for ( $i = 0; $i < 8; $i++ ) {
			if ( $i === $best_start ) {
				$out .= 0 === $i ? '::' : ':';
				$i   += $best_length - 1;
				continue;
			}

			$out .= dechex( (int) $pieces[ $i ] ) . ( $i < 7 ? ':' : '' );
		}

		return '[' . $out . ']';
	}

	/**
	 * Whether a (lower-cased) path segment is `..` in any spelling.
	 *
	 * @param string $segment Lower-cased segment.
	 * @return bool
	 */
	private static function is_double_dot( string $segment ): bool {
		return in_array( $segment, array( '..', '.%2e', '%2e.', '%2e%2e' ), true );
	}

	/**
	 * Whether a (lower-cased) path segment is `.` in any spelling.
	 *
	 * @param string $segment Lower-cased segment.
	 * @return bool
	 */
	private static function is_single_dot( string $segment ): bool {
		return '.' === $segment || '%2e' === $segment;
	}

	/**
	 * Percent-encode one code point if it is in the C0 control set or in
	 * `$extra`. Existing `%` escapes are left as they are.
	 *
	 * @param string        $c     One UTF-8 code point.
	 * @param array<string> $extra Characters encoded on top of the C0 set.
	 * @return string
	 */
	private static function percent_encode( string $c, array $extra ): string {
		$byte = ord( $c[0] );

		if ( strlen( $c ) > 1 || $byte < 0x20 || $byte > 0x7E || in_array( $c, $extra, true ) ) {
			return strtoupper( implode( '', array_map( static fn( $b ) => '%' . bin2hex( $b ), str_split( $c ) ) ) );
		}

		return $c;
	}

	/**
	 * Resolve a reference against an absolute base URL, per RFC 3986
	 * section 5.2.2 (strict parsing: a reference with a scheme is used as
	 * is). The fragment of the reference is kept; `normalise()` drops it.
	 *
	 * @param string $ref  Reference, e.g. `../lib/s.js`.
	 * @param string $base Absolute base URL.
	 * @return string|null Null when the base is not an absolute URL.
	 */
	public static function resolve( string $ref, string $base ): ?string {
		$r = self::split( $ref );
		$b = self::split( $base );

		if ( null === $b['scheme'] ) {
			return null;
		}

		if ( null !== $r['scheme'] || null !== $r['authority'] ) {
			// A scheme or an authority of its own: only its path is tidied,
			// and a scheme-relative reference borrows the base's scheme.
			$t           = $r;
			$t['scheme'] = $r['scheme'] ?? $b['scheme'];
			$t['path']   = self::remove_dot_segments( $r['path'] );
		} elseif ( '' === $r['path'] ) {
			$t          = $b;
			$t['query'] = $r['query'] ?? $b['query'];
		} else {
			$t          = $b;
			$t['query'] = $r['query'];
			$t['path']  = self::remove_dot_segments( 0 === strpos( $r['path'], '/' ) ? $r['path'] : self::merge_paths( $b, $r['path'] ) );
		}

		$t['fragment'] = $r['fragment'];

		$result = $t['scheme'] . ':';

		if ( null !== $t['authority'] ) {
			$result .= '//' . $t['authority'];
		}

		$result .= $t['path'];

		if ( null !== $t['query'] ) {
			$result .= '?' . $t['query'];
		}

		if ( null !== $t['fragment'] ) {
			$result .= '#' . $t['fragment'];
		}

		return $result;
	}

	/**
	 * Remove `.` and `..` segments from a path (RFC 3986 section 5.2.4).
	 *
	 * @param string $path URL path.
	 * @return string
	 */
	public static function remove_dot_segments( string $path ): string {
		if ( false === strpos( $path, '.' ) ) {
			return $path;
		}

		$input  = $path;
		$output = '';

		while ( '' !== $input ) {
			if ( 0 === strpos( $input, '../' ) ) {
				$input = substr( $input, 3 );
			} elseif ( 0 === strpos( $input, './' ) ) {
				$input = substr( $input, 2 );
			} elseif ( 0 === strpos( $input, '/./' ) ) {
				$input = substr( $input, 2 );
			} elseif ( '/.' === $input ) {
				$input = '/';
			} elseif ( 0 === strpos( $input, '/../' ) || '/..' === $input ) {
				$input     = '/' . substr( $input, '/..' === $input ? 3 : 4 );
				$last_step = strrpos( $output, '/' );
				$output    = false === $last_step ? '' : substr( $output, 0, $last_step );
			} elseif ( '.' === $input || '..' === $input ) {
				$input = '';
			} else {
				$next    = strpos( $input, '/', 1 );
				$segment = false === $next ? $input : substr( $input, 0, $next );
				$output .= $segment;
				$input   = false === $next ? '' : substr( $input, $next );
			}
		}

		return $output;
	}

	/**
	 * The five RFC 3986 components of a URI reference, null where a
	 * component is absent (an empty query is not an absent one).
	 *
	 * @param string $url URI reference.
	 * @return array{scheme:?string,authority:?string,path:string,query:?string,fragment:?string}
	 */
	private static function split( string $url ): array {
		$m = array();

		// The regular expression from RFC 3986 appendix B.
		preg_match( '~^(([^:/?#]+):)?(//([^/?#]*))?([^?#]*)(\?([^#]*))?(#(.*))?~', $url, $m );

		return array(
			'scheme'    => isset( $m[2] ) && '' !== $m[1] ? strtolower( $m[2] ) : null,
			'authority' => isset( $m[4] ) && '' !== ( $m[3] ?? '' ) ? $m[4] : null,
			'path'      => $m[5] ?? '',
			'query'     => isset( $m[6] ) && '' !== $m[6] ? ( $m[7] ?? '' ) : null,
			'fragment'  => isset( $m[8] ) && '' !== $m[8] ? ( $m[9] ?? '' ) : null,
		);
	}

	/**
	 * Merge a relative path onto a base (RFC 3986 section 5.2.3).
	 *
	 * @param array{scheme:?string,authority:?string,path:string,query:?string,fragment:?string} $base Split base.
	 * @param string                                                                            $path Relative path.
	 * @return string
	 */
	private static function merge_paths( array $base, string $path ): string {
		if ( null !== $base['authority'] && '' === $base['path'] ) {
			return '/' . $path;
		}

		$last_slash = strrpos( $base['path'], '/' );

		return false === $last_slash ? $path : substr( $base['path'], 0, $last_slash + 1 ) . $path;
	}

	/**
	 * Whether a URL is served by the same site as `$home_url`: same host and
	 * port, compared as a browser parses them (see `site()`).
	 *
	 * @param string $url      URL to check.
	 * @param string $home_url Site home URL.
	 * @return bool
	 */
	public static function is_local( string $url, string $home_url ): bool {
		$site = self::site( $url );

		return '' !== $site && self::site( $home_url ) === $site;
	}

	/**
	 * The site a URL is served by, for comparing with the site's own: its
	 * host as a browser parses it (lower-cased, an IDN in its punycode form,
	 * a numeric host as a dotted IPv4 address), plus the port when it is
	 * neither 80 nor 443. The two default ports are treated alike under
	 * either scheme, so a site whose home URL says `http` while its pages
	 * are served over `https` still matches itself, while
	 * `https://shop.example:8443` is not `https://shop.example`.
	 *
	 * A scheme-relative `//host/x` is read as https. Empty when the URL has
	 * no host or does not parse.
	 *
	 * @param string $url URL, or a bare `host[:port]`.
	 * @return string
	 */
	public static function site( string $url ): string {
		$url = trim( $url );

		if ( 0 === strpos( $url, '//' ) ) {
			$url = 'https:' . $url;
		}

		$parts = '' === $url ? null : self::parse( $url, null );

		if ( null === $parts && '' !== $url && false === strpos( $url, '/' ) && false === strpos( $url, ':/' ) ) {
			$parts = self::parse( 'https://' . $url, null );
		}

		return null === $parts ? '' : self::site_of( $parts );
	}

	/**
	 * The path of a URL as a browser parses it, or null when it does not
	 * parse as an absolute (or scheme-relative) http(s) URL.
	 *
	 * @param string $url URL.
	 * @return string|null
	 */
	public static function path_of( string $url ): ?string {
		$url = trim( $url );

		if ( 0 === strpos( $url, '//' ) ) {
			$url = 'https:' . $url;
		}

		$parts = '' === $url ? null : self::parse( $url, null );

		return null === $parts ? null : '/' . implode( '/', $parts['path'] );
	}

	/**
	 * A URL's scheme, host and (non-default) port, as a browser parses
	 * them, with no trailing slash; null when it does not parse.
	 *
	 * @param string $url Absolute URL.
	 * @return string|null
	 */
	public static function origin( string $url ): ?string {
		$parts = '' === trim( $url ) ? null : self::parse( $url, null );

		if ( null === $parts ) {
			return null;
		}

		return $parts['scheme'] . '://' . $parts['host'] . ( null !== $parts['port'] ? ':' . $parts['port'] : '' );
	}

	/**
	 * `site()` of an already parsed URL.
	 *
	 * @param array{host:string,port:?int} $parts Parsed URL.
	 * @return string
	 */
	private static function site_of( array $parts ): string {
		$port = $parts['port'] ?? null;

		return (string) $parts['host'] . ( null !== $port && ! in_array( (int) $port, self::SPECIAL_PORTS, true ) ? ':' . $port : '' );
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
