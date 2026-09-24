<?php
/**
 * Content-hash integrity observations for known checkout scripts.
 *
 * @package DragonCheckoutGuard
 */

namespace DragonCheckoutGuard;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * The SSRF-sensitive edge of the plugin: `refresh_pending()` walks
 * `dcg_scripts` rows and, for each, either hashes a local file under this
 * site's own filesystem or fetches an external/uploads src over HTTPS to
 * hash its body.
 *
 * `is_public_ip()` is pure and deliberately over-explicit - it neither
 * relies solely on PHP's `FILTER_FLAG_NO_PRIV_RANGE|FILTER_FLAG_NO_RES_RANGE`
 * nor solely on the manual range checks, it does both, so correctness
 * doesn't depend on one PHP version's exact flag semantics. It also unwraps
 * every IPv6 form that can smuggle an IPv4 address past a naive check
 * (`::ffff:a.b.c.d` mapped, `64:ff9b::a.b.c.d` NAT64, `2002:a.b.c.d::`
 * 6to4, and the deprecated `::a.b.c.d` IPv4-compatible form) and re-checks
 * the embedded v4 address under the same v4 rules. `resolve_ok()` layers
 * hostname resolution on top of it.
 *
 * DNS-rebind / TOCTOU: validation resolves the host, but the transport would
 * otherwise resolve it a second time at connect time, and a TTL-0 record can
 * answer public to the first lookup and private to the second. That window is
 * closed here by pinning: `hash_remote()` hands the transport the exact
 * address `resolve_check()` validated, via `CURLOPT_RESOLVE` on the
 * `http_api_curl` action, so the connection goes to the address that was
 * checked and the second lookup never happens. The pin names only the one
 * host being fetched, is added immediately before the request and removed in
 * a `finally`, so it can never apply to another plugin's request; SNI and
 * certificate validation are untouched, because the URL (and therefore the
 * host header and the name curl verifies) is unchanged.
 *
 * Pinning is curl-only. WordPress uses curl on virtually every host, but on a
 * site where curl is unavailable the streams transport has no equivalent
 * option, so the fetch still goes out unpinned rather than being refused: an
 * unpinned fetch is the behaviour this plugin had before, and refusing it
 * would silently stop integrity monitoring on those sites. The residual risk
 * below is therefore now scoped to non-curl transports rather than accepted
 * outright.
 *
 * What that residual would be: the srcs fetched here come from the site's own
 * rendered checkout pages (not an unauthenticated caller's input), and a
 * redirect can't be used to pivot off-host because `redirection => 0` - but
 * the response is never merely discarded, its sha256 is persisted into
 * `content_hash` and surfaced in the admin UI. A successful rebind is
 * therefore not a blind status oracle but a **content oracle**: an attacker
 * who wins the DNS race and already knows/guesses a candidate response body
 * can confirm its presence behind the internal host by matching hashes, not
 * just learn that the host is reachable.
 */
class Integrity {

	/**
	 * Option holding the rolling daily fetch budget: `{date, used}`.
	 */
	const BUDGET_OPTION = 'dragoncheckoutguard_integrity_budget';

	/**
	 * Maximum external/remote fetches per UTC day.
	 */
	const DAILY_BUDGET = 200;

	/**
	 * Largest response body this plugin will hash, in bytes.
	 *
	 * Used both as the transport's `limit_response_size` and as the check on
	 * the body that comes back, so the request cap, the refusal and the
	 * "Response over ..." label cannot drift apart.
	 */
	const MAX_BODY_BYTES = 2 * MB_IN_BYTES;

	/**
	 * Wall-clock cap on one `refresh_pending()` call, in seconds.
	 *
	 * The pass now loops batches until the registry is exhausted, and a
	 * full daily budget of remote fetches at the 5 second request timeout
	 * is 1000 seconds on its own. A scan holds `Scanner::LOCK_TTL`, so an
	 * unbounded pass would let the next trigger decide the run had died and
	 * start a second one over the same pages. Whatever is left is simply
	 * picked up by the next pass, oldest-checked-first.
	 */
	const REFRESH_MAX_SECONDS = 300;

	/**
	 * How long a script may go unseen on any scanned page before the
	 * integrity pass stops refetching it, in seconds.
	 *
	 * A row that no page has rendered for this long is almost always a
	 * script that was removed: refetching it forever spends daily budget and
	 * per-host backoff on something the site no longer loads. The row keeps
	 * its last hash and says so in the inventory (`Admin::is_stale()`, which
	 * reads the same cut-off) rather than being deleted, so the record of
	 * what was once on the checkout page survives.
	 */
	const STALE_AFTER_SECONDS = 30 * DAY_IN_SECONDS;

	/**
	 * Transient name prefix for the per-host failure counter.
	 */
	const HOSTFAIL_PREFIX = 'dragoncheckoutguard_hostfail_';

	/**
	 * Consecutive failures before a host is backed off.
	 */
	const HOSTFAIL_THRESHOLD = 3;

	/**
	 * How long a host stays backed off after hitting the threshold.
	 */
	const HOSTFAIL_TTL = HOUR_IN_SECONDS;

	/**
	 * File extensions eligible for local-filesystem hashing. Deliberately
	 * narrow: `hash_local_file()` maps a URL path to a real file under
	 * `ABSPATH`/`WP_CONTENT_DIR`, and without this allowlist a script row
	 * whose `src` path happened to point at, say, `wp-config.php` would get
	 * that file's content hashed (and its hash exposed via drift-detection
	 * events/UI) even though it was never actually a `<script src>`.
	 */
	private const LOCAL_HASH_EXTENSIONS = array( 'js', 'mjs', 'css' );

	/**
	 * Reason codes that describe the host behaving badly rather than a fixed
	 * fact about one src, so only these extend the per-host backoff.
	 *
	 * `insecure_scheme` and `private_address` are properties of the src (an
	 * `http://` URL, or a host pinned to a private address): counting them
	 * as host failures backed the whole host off after three passes, which
	 * both suppressed the real reason and stopped legitimate `https://` srcs
	 * on the same host from ever being hashed. `too_large` is the same kind
	 * of fact about one URL - a vendor shipping a single oversize bundle
	 * would otherwise back off their whole CDN and stop every other script
	 * on it from being hashed.
	 *
	 * `fetch_failed` is the imprecise one and is deliberately left in: it
	 * covers a transport failure (genuinely host-level, exactly what the
	 * backoff is for) as well as a 404 on one src (which is not). Splitting
	 * it would need a second reason code, so the host-level reading wins.
	 */
	private const HOST_FAILURE_REASONS = array( 'unresolvable', 'fetch_failed' );

	/**
	 * Why the most recent `hash_for()` call returned null, or null when it
	 * succeeded (or had nothing to hash). Reset at the top of every
	 * `hash_for()` call, so it always describes that call and never a
	 * previous row.
	 *
	 * @var string|null
	 */
	private static $last_error = null;

	/**
	 * The address the in-flight fetch is pinned to: `{host, port, ip}`, or
	 * null when nothing is pinned. Set by `hash_remote()` immediately before
	 * its request and cleared in the same `finally` that removes the
	 * `http_api_curl` callback, so it never outlives one fetch.
	 *
	 * @var array{host:string,port:int,ip:string}|null
	 */
	private static $pin = null;

	/**
	 * Whether a reason code says the host misbehaved, and so should extend
	 * its backoff window, rather than describing one src.
	 *
	 * @param string|null $reason A reason code, or null.
	 * @return bool
	 */
	public static function is_host_failure( ?string $reason ): bool {
		return in_array( $reason, self::HOST_FAILURE_REASONS, true );
	}

	/**
	 * The reason the most recent `hash_for()` call produced no hash.
	 *
	 * One of `insecure_scheme`, `unresolvable`, `private_address`,
	 * `fetch_failed`, `too_large`, `not_found_locally`, `unsupported_type`,
	 * or null. The two codes recorded without calling `hash_for()` at all,
	 * `backed_off` and `budget_exhausted`, are written straight to the row
	 * by `refresh_pending()`.
	 *
	 * @return string|null
	 */
	public static function last_error(): ?string {
		return self::$last_error;
	}

	/**
	 * Whether an IP address is routable on the public internet.
	 *
	 * Rejects: private (10/8, 172.16/12, 192.168/16), loopback (127/8,
	 * ::1, and `::`), link-local (169.254/16, fe80::/10), CGNAT (100.64/10),
	 * 0.0.0.0/8, IPv6 ULA (fc00::/7), documentation/benchmark/multicast
	 * (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 198.18.0.0/15,
	 * 2001:db8::/32, 224.0.0.0/4), and anything PHP's own
	 * `FILTER_FLAG_NO_PRIV_RANGE|FILTER_FLAG_NO_RES_RANGE` additionally
	 * flags (e.g. 240.0.0.0/4, the other IANA-reserved IPv6 blocks).
	 *
	 * Every IPv6 form that can embed an IPv4 address is unwrapped and the
	 * embedded address is recursively re-checked under the same v4 rules -
	 * so an embedded private address is rejected and an embedded public one
	 * is accepted, exactly as if the bare v4 address had been given:
	 * `::ffff:a.b.c.d` (mapped), `64:ff9b::a.b.c.d` (NAT64, RFC 6052),
	 * `2002:a.b.c.d::` (6to4, RFC 3056 - the v4 address lives in bits
	 * 16-47), and `::a.b.c.d` (IPv4-compatible, RFC 4291, deprecated -
	 * excludes `::` and `::1`, which are handled as native v6 addresses).
	 *
	 * Pure: no I/O, safe to unit test exhaustively.
	 *
	 * @param string $ip Address to check.
	 * @return bool
	 */
	public static function is_public_ip( string $ip ): bool {
		$ip = trim( $ip );

		if ( '' === $ip || false === filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			return false;
		}

		if ( filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) ) {
			return self::is_public_ipv4( $ip );
		}

		$packed = inet_pton( $ip );
		if ( false === $packed || 16 !== strlen( $packed ) ) {
			return false; // Fail closed on anything unparseable.
		}

		$embedded = self::extract_embedded_v4( $packed );
		if ( null !== $embedded ) {
			return self::is_public_ipv4( $embedded );
		}

		// Belt: PHP's own private/reserved-range flags, for a genuine
		// (non-embedded-v4) IPv6 address.
		if ( false === filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) ) {
			return false;
		}

		return self::is_public_ipv6( $packed );
	}

	/**
	 * Extract an embedded IPv4 address from a packed 16-byte IPv6 address,
	 * for every form that can smuggle one: IPv4-mapped, NAT64, 6to4, and
	 * the deprecated IPv4-compatible form. Returns null for a native IPv6
	 * address (including `::` and `::1`, which the v4-compatible check
	 * deliberately excludes so they're handled as native addresses instead
	 * of as "embedded 0.0.0.0/0.0.0.1").
	 *
	 * @param string $packed 16-byte packed IPv6 address (`inet_pton()` output).
	 * @return string|null Dotted-decimal IPv4 address, or null.
	 */
	private static function extract_embedded_v4( string $packed ): ?string {
		// ::ffff:a.b.c.d (IPv4-mapped, RFC 4291) - bytes 0-9 zero, 10-11 = 0xffff.
		if ( "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff" === substr( $packed, 0, 12 ) ) {
			return self::bytes_to_v4( substr( $packed, 12, 4 ) );
		}

		// 64:ff9b::a.b.c.d (NAT64, RFC 6052) - well-known prefix in bytes 0-11.
		if ( "\x00\x64\xff\x9b\x00\x00\x00\x00\x00\x00\x00\x00" === substr( $packed, 0, 12 ) ) {
			return self::bytes_to_v4( substr( $packed, 12, 4 ) );
		}

		// 2002:a.b.c.d::/16 (6to4, RFC 3056) - v4 address is bits 16-47 (bytes 2-5).
		if ( "\x20\x02" === substr( $packed, 0, 2 ) ) {
			return self::bytes_to_v4( substr( $packed, 2, 4 ) );
		}

		// ::a.b.c.d (IPv4-compatible, RFC 4291, deprecated) - first 96 bits
		// zero. Excludes `::` (unspecified) and `::1` (loopback): those are
		// native v6 addresses, not "embedded 0.0.0.0"/"embedded 0.0.0.1",
		// and are rejected by is_public_ipv6()'s own explicit checks.
		if ( "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" === substr( $packed, 0, 12 ) ) {
			$tail = substr( $packed, 12, 4 );
			if ( "\x00\x00\x00\x00" !== $tail && "\x00\x00\x00\x01" !== $tail ) {
				return self::bytes_to_v4( $tail );
			}
		}

		return null;
	}

	/**
	 * Pack 4 raw bytes into a dotted-decimal IPv4 string.
	 *
	 * @param string $bytes Exactly 4 bytes.
	 * @return string
	 */
	private static function bytes_to_v4( string $bytes ): string {
		return implode( '.', array_values( unpack( 'C4', $bytes ) ) );
	}

	/**
	 * IPv4-specific range checks used by `is_public_ip()`. Takes a
	 * dotted-decimal string - either a genuine v4 address, or one extracted
	 * from an embedded-v4 IPv6 form.
	 *
	 * @param string $ip Dotted-decimal IPv4 address.
	 * @return bool
	 */
	private static function is_public_ipv4( string $ip ): bool {
		if ( false === filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) ) {
			return false;
		}

		$long = ip2long( $ip );
		if ( false === $long ) {
			return false;
		}

		// Network address => subnet mask, every value explicit per the
		// brief/review rather than relied on from the flags above. In order:
		// the "this network" block, CGNAT (RFC 6598), link-local, the three
		// documentation ranges (RFC 5737), the benchmarking range
		// (RFC 2544), and multicast.
		$blocked_ranges = array(
			'0.0.0.0'      => 0xFF000000,
			'100.64.0.0'   => 0xFFC00000,
			'169.254.0.0'  => 0xFFFF0000,
			'192.0.2.0'    => 0xFFFFFF00,
			'198.51.100.0' => 0xFFFFFF00,
			'203.0.113.0'  => 0xFFFFFF00,
			'198.18.0.0'   => 0xFFFE0000,
			'224.0.0.0'    => 0xF0000000,
		);

		foreach ( $blocked_ranges as $network => $mask ) {
			if ( ( $long & $mask ) === ( ip2long( $network ) & $mask ) ) {
				return false;
			}
		}

		return true;
	}

	/**
	 * IPv6-specific range checks used by `is_public_ip()`, for a native
	 * (non-embedded-v4) IPv6 address.
	 *
	 * @param string $packed 16-byte packed IPv6 address (`inet_pton()` output).
	 * @return bool
	 */
	private static function is_public_ipv6( string $packed ): bool {
		// The all-zero unspecified address and the IPv6 loopback address are
		// both rejected outright.
		if ( "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" === $packed
			|| "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01" === $packed
		) {
			return false;
		}

		// 2001:db8::/32 (documentation, RFC 3849).
		if ( "\x20\x01\x0d\xb8" === substr( $packed, 0, 4 ) ) {
			return false;
		}

		$first  = ord( $packed[0] );
		$second = ord( $packed[1] );

		// fc00::/7 (unique local): top 7 bits are 1111110.
		if ( ( $first & 0xFE ) === 0xFC ) {
			return false;
		}

		// fe80::/10 (link-local): top 10 bits are 1111111010.
		if ( 0xFE === $first && ( $second & 0xC0 ) === 0x80 ) {
			return false;
		}

		// fec0::/10 (deprecated site-local, RFC 3879): top 10 bits are
		// 1111111011. Still routed on plenty of internal networks.
		if ( 0xFE === $first && ( $second & 0xC0 ) === 0xC0 ) {
			return false;
		}

		// ff00::/8 (multicast).
		if ( 0xFF === $first ) {
			return false;
		}

		// 64:ff9b:1::/48 (local-use NAT64, RFC 8215). Distinct from the
		// well-known 64:ff9b::/96 prefix, whose embedded v4 address is
		// extracted and checked before this point.
		if ( "\x00\x64\xff\x9b\x00\x01" === substr( $packed, 0, 6 ) ) {
			return false;
		}

		// 100::/64 (discard-only, RFC 6666).
		if ( "\x01\x00\x00\x00\x00\x00\x00\x00" === substr( $packed, 0, 8 ) ) {
			return false;
		}

		return true;
	}

	/**
	 * Whether a host is safe to fetch: a literal IP is checked directly;
	 * a hostname is resolved to every A/AAAA address, all of which must be
	 * public. `localhost` (and any `*.localhost`) is rejected outright.
	 * An unresolvable hostname fails closed.
	 *
	 * @param string $host Hostname or literal IP.
	 * @return bool
	 */
	public static function resolve_ok( string $host ): bool {
		return null === self::resolve_check( $host )['reason'];
	}

	/**
	 * The same check as `resolve_ok()`, reporting which of the two ways a
	 * host can fail applied: it did not resolve at all, or it resolved (or
	 * was written) as an address this plugin will not fetch from. The two
	 * read very differently in the inventory, and only one of them says
	 * anything about the host's health.
	 *
	 * It also hands back the addresses it validated, so the caller can pin
	 * the connection to one of them. That is the load-bearing part: the
	 * pinned address must come from *this* resolution, never from a second
	 * lookup, or the pin would be pinning an address nothing checked.
	 *
	 * @param string $host Hostname or literal IP.
	 * @return array{reason:string|null,ips:array<int,string>} `reason` is
	 *         `unresolvable`, `private_address`, or null when the host is
	 *         safe to fetch; `ips` holds every validated address (the host
	 *         itself for a literal IP) and is empty whenever `reason` is set.
	 */
	private static function resolve_check( string $host ): array {
		$refused = static function ( string $reason ): array {
			return array(
				'reason' => $reason,
				'ips'    => array(),
			);
		};

		$host = self::normalise_host( $host );

		if ( '' === $host ) {
			return $refused( 'unresolvable' );
		}

		if ( false !== filter_var( $host, FILTER_VALIDATE_IP ) ) {
			return self::is_public_ip( $host )
				? array(
					'reason' => null,
					'ips'    => array( $host ),
				)
				: $refused( 'private_address' );
		}

		if ( 'localhost' === $host || str_ends_with( $host, '.localhost' ) ) {
			return $refused( 'private_address' );
		}

		$ips = self::resolve_host( $host );
		if ( empty( $ips ) ) {
			return $refused( 'unresolvable' ); // Fail closed: an unresolvable host must not slip through.
		}

		foreach ( $ips as $ip ) {
			if ( ! self::is_public_ip( $ip ) ) {
				return $refused( 'private_address' );
			}
		}

		return array(
			'reason' => null,
			'ips'    => array_values( $ips ),
		);
	}

	/**
	 * A host in the form every check here compares against: lowercased, and
	 * with the brackets a URL wraps an IPv6 literal in removed.
	 *
	 * @param string $host Host, as taken from a URL.
	 * @return string
	 */
	private static function normalise_host( string $host ): string {
		return strtolower( trim( $host, "[]\t\n\r\0\x0B " ) );
	}

	/**
	 * The UTC `Y-m-d H:i:s` cut-off before which a `last_seen` means the
	 * script has not been rendered by any scanned page recently enough to
	 * keep refetching. Pure: the batch query and the inventory pill both
	 * read it, so the two can never disagree about what "recently" means.
	 *
	 * @param int $now Unix timestamp to measure back from.
	 * @return string
	 */
	public static function pending_cutoff( int $now ): string {
		return gmdate( 'Y-m-d H:i:s', $now - self::STALE_AFTER_SECONDS );
	}

	/**
	 * One `CURLOPT_RESOLVE` entry: `HOST:PORT:ADDRESS`.
	 *
	 * An IPv6 address goes in bare, without the brackets a URL would wrap it
	 * in - that is the form curl expects, and the extra colons in it are not
	 * ambiguous because curl only splits the first two fields. Pure.
	 *
	 * @param string $host Host the entry applies to.
	 * @param int    $port Port the entry applies to.
	 * @param string $ip   Address to send the connection to.
	 * @return string
	 */
	public static function resolve_option( string $host, int $port, string $ip ): string {
		return self::normalise_host( $host ) . ':' . $port . ':' . trim( $ip, "[]\t\n\r\0\x0B " );
	}

	/**
	 * Send the in-flight request to the address that was validated, instead
	 * of letting curl resolve the host a second time.
	 *
	 * Registered on `http_api_curl` (which core's curl transport fires with
	 * the handle, the parsed args and the URL just before `curl_exec()`) for
	 * the duration of one fetch and removed straight after, so this is only
	 * ever reached for requests this class made. The host check is belt and
	 * braces for the case where something else issues a request from inside
	 * the same call stack: a URL that is not the pinned host is left alone.
	 *
	 * Public only so it can be added and removed as a callback.
	 *
	 * @param resource|\CurlHandle|null $handle      The curl handle, by value.
	 * @param array<string,mixed>       $parsed_args Request args (unused).
	 * @param string                    $url         Request URL.
	 */
	public static function pin_resolved_ip( $handle, $parsed_args, $url ): void {
		unset( $parsed_args );

		if ( null === self::$pin ) {
			return;
		}

		if ( ! function_exists( 'curl_setopt' ) || ! defined( 'CURLOPT_RESOLVE' ) ) {
			return;
		}

		if ( ! $handle instanceof \CurlHandle && ! is_resource( $handle ) ) {
			return;
		}

		if ( self::normalise_host( Url_Normaliser::host( (string) $url ) ) !== self::$pin['host'] ) {
			return;
		}

		// phpcs:ignore WordPress.WP.AlternativeFunctions.curl_curl_setopt -- Not an HTTP call: this sets one option on the handle core's own curl transport is about to execute, which is the only way to pin the validated address.
		curl_setopt(
			$handle,
			CURLOPT_RESOLVE,
			array( self::resolve_option( self::$pin['host'], self::$pin['port'], self::$pin['ip'] ) )
		);
	}

	/**
	 * Resolve a hostname to every IPv4 and IPv6 address it answers.
	 *
	 * @param string $host Hostname (never a literal IP).
	 * @return array<int,string>
	 */
	private static function resolve_host( string $host ): array {
		$ips = array();

		$v4 = gethostbynamel( $host );
		if ( is_array( $v4 ) ) {
			$ips = $v4;
		}

		$aaaa = dns_get_record( $host, DNS_AAAA );
		if ( is_array( $aaaa ) ) {
			foreach ( $aaaa as $record ) {
				if ( ! empty( $record['ipv6'] ) ) {
					$ips[] = (string) $record['ipv6'];
				}
			}
		}

		return $ips;
	}

	/**
	 * Compute a script's current content hash.
	 *
	 * Inline scripts (no `src`) return null - their fingerprint (recorded
	 * at discovery) is already their identity, there is nothing further to
	 * fetch.
	 *
	 * A local script - `src` actually resolves to this site's own host,
	 * regardless of stored attribution (see `is_local_script()`) - is
	 * hashed from the filesystem: the URL path is mapped to a file which
	 * must `realpath()` to somewhere under `ABSPATH` or `WP_CONTENT_DIR` -
	 * never outside either, and never a symlink escape - and have a
	 * `.js`/`.mjs`/`.css` extension.
	 *
	 * Everything else (external hosts, and any src whose host doesn't
	 * actually match this site's home host, e.g. a CDN/offload, or a stale
	 * `plugin:`/`theme:`/`core` attribution left over from a `home_url`
	 * change) is fetched over HTTPS via `resolve_ok()` + `wp_safe_remote_get()`.
	 *
	 * @param array<string,mixed> $script Row with at least `src` and `attribution`.
	 * @return string|null sha256 hex digest, or null if it couldn't be determined.
	 */
	public static function hash_for( array $script ): ?string {
		self::$last_error = null;

		$src = $script['src'] ?? null;
		if ( ! is_string( $src ) || '' === $src ) {
			return null; // Inline: nothing to fetch, so nothing to explain.
		}

		return self::is_local_script( $script )
			? self::hash_local_file( $src )
			: self::hash_remote( $src );
	}

	/**
	 * Whether a script (with a non-empty `src`) hashes from the local
	 * filesystem rather than over the network. Shared between `hash_for()`
	 * and `refresh_pending()`, which needs the answer *before* calling
	 * `hash_for()` so it only spends daily fetch budget - and only touches
	 * the per-host network backoff - on rows that actually make a request.
	 *
	 * Stored `attribution` (`plugin:*`/`theme:*`/`core`/`site`/`uploads`)
	 * is only ever a hint that a src is *plausibly* local - it's set at
	 * discovery time and never re-validated, so a later `home_url` change
	 * (or a deliberately spoofed row) could leave a `plugin:`-attributed
	 * row pointing at a foreign host. The actual host of `$src` is always
	 * re-checked against the *current* `home_url()` here, every call -
	 * attribution alone is never trusted to route straight to the
	 * filesystem.
	 *
	 * @param array<string,mixed> $script Row with at least `src` and `attribution`.
	 * @return bool
	 */
	private static function is_local_script( array $script ): bool {
		$src = $script['src'] ?? null;
		if ( ! is_string( $src ) || '' === $src ) {
			return true; // Inline: hash_for() returns null without any fetch.
		}

		$attribution = (string) ( $script['attribution'] ?? '' );

		$plausibly_local = 0 === strpos( $attribution, 'plugin:' )
			|| 0 === strpos( $attribution, 'muplugin:' )
			|| 0 === strpos( $attribution, 'theme:' )
			|| 'core' === $attribution
			|| 'site' === $attribution
			|| 'uploads' === $attribution;

		return $plausibly_local && Url_Normaliser::is_local( $src, home_url() );
	}

	/**
	 * Hash a local script from disk. Only `.js`/`.mjs`/`.css` files are
	 * eligible (see `LOCAL_HASH_EXTENSIONS`) - a `src` path is attacker/
	 * plugin-influenced text, and without this an unrelated file (e.g.
	 * `wp-config.php`) reachable via path-mapping would get hashed and that
	 * hash surfaced through drift-detection events/UI.
	 *
	 * @param string $src Normalised (same-host) src URL.
	 * @return string|null
	 */
	private static function hash_local_file( string $src ): ?string {
		$path = wp_parse_url( $src, PHP_URL_PATH );
		if ( ! is_string( $path ) || '' === $path ) {
			self::$last_error = 'not_found_locally';

			return null;
		}

		// The web server maps the decoded path to disk, so a `%20` or
		// non-ASCII file name only resolves once decoded here too. The
		// `realpath()` containment check below still governs where a
		// decoded `..` can land.
		$path = rawurldecode( $path );

		// A decoded `%00` would make `realpath()` throw, aborting the whole
		// batch; no legitimate file name contains a null byte.
		if ( false !== strpos( $path, "\0" ) ) {
			self::$last_error = 'not_found_locally';

			return null;
		}

		$ext = strtolower( (string) pathinfo( $path, PATHINFO_EXTENSION ) );
		if ( ! in_array( $ext, self::LOCAL_HASH_EXTENSIONS, true ) ) {
			self::$last_error = 'unsupported_type';

			return null;
		}

		foreach ( Site_Paths::map() as $location ) {
			$below = Site_Paths::remainder( $path, $location['path'] );
			$root  = realpath( $location['dir'] );
			if ( null === $below || false === $root ) {
				continue;
			}

			// `realpath()` resolves any `..` the src carried, so the file
			// only counts when it is still inside the directory it was
			// mapped to.
			$real = realpath( $root . $below );
			if ( false === $real || ! is_file( $real ) || 0 !== strpos( $real, $root . DIRECTORY_SEPARATOR ) ) {
				continue;
			}

			$hash = hash_file( 'sha256', $real );
			if ( false !== $hash ) {
				return $hash;
			}

			// The file is there but could not be read (permissions, a race
			// with a deploy). Reported as not found: from the inventory's
			// point of view there is no readable local file behind this src.
			break;
		}

		self::$last_error = 'not_found_locally';

		return null;
	}

	/**
	 * The pin for one fetch: the first validated address, against the host
	 * and port the request is going to. Null when there is nothing useful to
	 * pin.
	 *
	 * The first address is taken rather than all of them because a pin is
	 * only meaningful if the connection goes where this class looked: every
	 * address in the list passed `is_public_ip()`, so any of them is safe,
	 * and naming one removes the second lookup entirely. The cost is that a
	 * host whose first address is down is not retried against its others
	 * within this pass, which the per-host backoff already handles.
	 *
	 * An IPv6 *literal* host is not pinned: `HOST:PORT:ADDRESS` has no way to
	 * express a host that is itself full of colons, and a literal needs no
	 * pin anyway - there is no lookup to race.
	 *
	 * @param string            $host Host taken from the src.
	 * @param string            $src  The src being fetched.
	 * @param array<int,string> $ips  Validated addresses from `resolve_check()`.
	 * @return array{host:string,port:int,ip:string}|null
	 */
	private static function pin_for( string $host, string $src, array $ips ): ?array {
		$host = self::normalise_host( $host );
		$ip   = isset( $ips[0] ) ? (string) $ips[0] : '';

		if ( '' === $host || '' === $ip ) {
			return null;
		}

		if ( false !== filter_var( $host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) ) {
			return null;
		}

		$port = wp_parse_url( $src, PHP_URL_PORT );

		return array(
			'host' => $host,
			'port' => is_numeric( $port ) ? (int) $port : 443,
			'ip'   => $ip,
		);
	}

	/**
	 * Hash a remote script's body.
	 *
	 * @param string $src Absolute src URL.
	 * @return string|null
	 */
	private static function hash_remote( string $src ): ?string {
		$scheme = (string) wp_parse_url( $src, PHP_URL_SCHEME );
		if ( 'https' !== strtolower( $scheme ) ) {
			self::$last_error = 'insecure_scheme';

			return null;
		}

		$host = Url_Normaliser::host( $src );
		if ( '' === $host ) {
			self::$last_error = 'unresolvable';

			return null;
		}

		$resolved = self::resolve_check( $host );
		if ( null !== $resolved['reason'] ) {
			self::$last_error = $resolved['reason'];

			return null;
		}

		/*
		 * Spend the budget here, not at the caller: a src refused above on
		 * scheme or resolution grounds never reaches the network, and
		 * charging it a fetch let a handful of permanently unfetchable rows
		 * burn the whole day's allowance and starve the rows that are
		 * genuinely reachable.
		 */
		self::consume_budget();

		self::$pin = self::pin_for( $host, $src, $resolved['ips'] );
		add_action( 'http_api_curl', array( __CLASS__, 'pin_resolved_ip' ), 10, 3 );

		try {
			$response = wp_safe_remote_get(
				$src,
				array(
					'timeout'             => 5,
					'redirection'         => 0,
					'limit_response_size' => self::MAX_BODY_BYTES,
					// WordPress's default user agent carries the site's URL,
					// which a third-party host has no need to be told.
					'user-agent'          => 'Mozilla/5.0 (compatible; DragonCheckoutGuard/' . DRAGONCHECKOUTGUARD_VERSION . '; +https://dragoncore.ltd/plugins/dragon-checkout-guard)',
					'headers'             => array( 'Accept' => '*/*' ),
				)
			);
		} finally {
			/*
			 * Both halves come off here, on every way out including a thrown
			 * transport error. A pin left behind would be applied to the next
			 * request any code on this page load makes - the host check in the
			 * callback would spare an unrelated host, but a second request to
			 * the same host would silently inherit an address validated for a
			 * different moment.
			 */
			remove_action( 'http_api_curl', array( __CLASS__, 'pin_resolved_ip' ), 10 );
			self::$pin = null;
		}

		if ( is_wp_error( $response ) ) {
			self::$last_error = 'fetch_failed';

			return null;
		}

		if ( 200 !== (int) wp_remote_retrieve_response_code( $response ) ) {
			self::$last_error = 'fetch_failed';

			return null;
		}

		$body = (string) wp_remote_retrieve_body( $response );

		/*
		 * A size policy for hashing, applied to the body as WordPress hands
		 * it over - which is after any transfer-encoding has been inflated,
		 * so this is the size of the script, not of the transfer. Anything
		 * at or above the cap is refused rather than hashed.
		 *
		 * One of the cases it catches is truncation: `limit_response_size`
		 * caps the raw transfer and truncates rather than erroring, so an
		 * uncompressed over-cap response arrives as its first
		 * `MAX_BODY_BYTES` bytes, and hashing that records a hash of part of
		 * a script, which reports drift whenever the cut point moves. A
		 * compressed response can inflate past the cap without having been
		 * truncated; it is refused too, under the same policy.
		 */
		if ( strlen( $body ) >= self::MAX_BODY_BYTES ) {
			self::$last_error = 'too_large';

			return null;
		}

		return hash( 'sha256', $body );
	}

	/**
	 * Refresh content hashes for pending `dcg_scripts` rows.
	 *
	 * Only rows with `status` `new`/`authorised` and a non-empty `src` are
	 * eligible - never inline rows (`src` is `''`, not `NULL`, for those;
	 * nothing to fetch either way) and never `dcg_observations` runtime-tier
	 * rows (this walks `dcg_scripts` only). Oldest-checked-first
	 * (`integrity_checked_at IS NULL DESC, integrity_checked_at ASC`),
	 * `$limit` rows at a time.
	 *
	 * Rows no scanned page has rendered within `STALE_AFTER_SECONDS` are
	 * excluded too (`last_seen >= pending_cutoff()`). A script that is no
	 * longer on the site would otherwise be refetched forever, spending
	 * daily budget and per-host backoff on something nothing loads. Such a
	 * row keeps its last hash and its reason untouched, and the inventory
	 * marks it as not seen recently.
	 *
	 * Batches are looped until the registry is exhausted rather than one
	 * batch per call: a weekly scan that hashed only the first 50 rows left
	 * a site with a few hundred scripts checking each one about once a
	 * quarter, which is not integrity monitoring. Each batch selects only
	 * rows this run has not already stamped (`integrity_checked_at` NULL or
	 * older than the run's own timestamp), so a skipped row is never
	 * re-selected into the next batch. The loop stops at `$max_batches`, at
	 * an empty batch, at `REFRESH_MAX_SECONDS`, on a stamp write that
	 * failed (whose row would otherwise come back in the next batch), or
	 * once the daily budget is spent and a whole batch held nothing local
	 * to hash.
	 *
	 * Every row selected in a batch gets `integrity_checked_at` stamped
	 * immediately, before any skip/backoff/budget decision - a `continue`
	 * that skipped the stamp would leave that row's `integrity_checked_at`
	 * `NULL` forever, and `NULL` rows sort first, so a run of ≥`$limit`
	 * perpetually-skipped rows would wedge the queue: the same rows would
	 * be re-selected every call and nothing else would ever be reached.
	 *
	 * A row that could not be hashed records why in `integrity_error`
	 * (`Integrity::last_error()`, or `backed_off`/`budget_exhausted` for the
	 * two skips decided here before `hash_for()` is called), and a row that
	 * hashed clears it via `Script_Store::set_content_hash()`.
	 *
	 * The daily budget and per-host backoff apply only to rows that
	 * actually make an outbound request (external/uploads-served-remotely
	 * srcs, per `is_local_script()`) - a page's local `plugin:*`/`theme:*`/
	 * `core`/`site`/`uploads` scripts are hashed from disk and never touch
	 * either: a run of missing local files can't back off a host, and a
	 * page full of local scripts can't starve the remote-fetch budget.
	 *
	 * @param int $limit       Maximum rows to process per batch.
	 * @param int $max_batches Maximum batches to run in one call.
	 * @return array{checked:int,changed:int,unrecorded:int,skipped:int,budget_left:int}
	 *         `unrecorded` counts rows whose new hash could not be written
	 *         (drift that was seen and lost) plus rows whose reason for not
	 *         hashing could not be written, both of which the scanner
	 *         reports: either way the database did not take what this pass
	 *         learned about that row.
	 */
	public static function refresh_pending( int $limit = 50, int $max_batches = 40 ): array {
		global $wpdb;

		$result = array(
			'checked'     => 0,
			'changed'     => 0,
			'unrecorded'  => 0,
			'skipped'     => 0,
			'budget_left' => self::budget_remaining(),
		);

		$row_limit = max( 0, $limit );
		if ( 0 === $row_limit || $max_batches < 1 ) {
			return $result;
		}

		$table = $wpdb->prefix . 'dcg_scripts';

		/*
		 * One timestamp for the whole run: it is both what every processed
		 * row is stamped with and the cut-off the next batch selects
		 * against. Recomputing it per batch would let rows stamped by batch
		 * one satisfy batch two's filter and be selected again, so the loop
		 * would walk the same head of the queue forever.
		 */
		$run_started = current_time( 'mysql', true );
		$deadline    = microtime( true ) + self::REFRESH_MAX_SECONDS;

		/*
		 * Fixed for the whole run for the same reason, and applied in the
		 * query rather than after selection: a stale row that was selected
		 * and then skipped would still be stamped, and stamping it is wasted
		 * writes on a row that will never be fetched again. Excluded here,
		 * stale rows never enter a batch at all, so they cannot wedge the
		 * NULL-first head of the queue either.
		 *
		 * `time()` rather than `current_time()` beside it: both are UTC, and
		 * `pending_cutoff()` needs a unix timestamp to subtract from and hand
		 * to `gmdate()`, which `current_time( 'mysql' )` does not give.
		 */
		$stale_cutoff = self::pending_cutoff( time() );

		for ( $batch = 0; $batch < $max_batches; $batch++ ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- Fixed skeleton (status list + NULL-first ordering aren't expressible via Script_Store::query()'s allowlisted filters); the only variables, $stale_cutoff, $run_started and $row_limit, are passed through prepare() below.
			$rows = $wpdb->get_results(
				$wpdb->prepare(
					"SELECT id, src, src_host, attribution, content_hash, integrity_error FROM %i
					WHERE status IN ('new','authorised') AND src IS NOT NULL AND src != ''
					AND last_seen >= %s
					AND ( integrity_checked_at IS NULL OR integrity_checked_at < %s )
					ORDER BY integrity_checked_at IS NULL DESC, integrity_checked_at ASC
					LIMIT %d",
					$table,
					$stale_cutoff,
					$run_started,
					$row_limit
				),
				ARRAY_A
			);

			if ( empty( $rows ) ) {
				break;
			}

			$local_rows     = 0;
			$stamp_failures = 0;

			foreach ( $rows as $row ) {
				// Stamp first, unconditionally: see the docblock note above on
				// why every selected row must move out of the NULL-first head
				// of the queue regardless of what happens next.
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table update; stamps the check timestamp regardless of outcome, including a skip, so a row can never wedge the NULL-first ordering.
				$stamped = $wpdb->update(
					$table,
					array( 'integrity_checked_at' => $run_started ),
					array( 'id' => (int) $row['id'] ),
					array( '%s' ),
					array( '%d' )
				);

				if ( false === $stamped ) {
					// The row could not be moved out of the queue head, so the
					// next batch would select it again and the loop would walk
					// the same rows. The work below still happens; the run just
					// stops after this batch and the next one starts clean.
					++$stamp_failures;
				}

				$host      = (string) ( $row['src_host'] ?? '' );
				$is_remote = ! self::is_local_script( $row );

				if ( ! $is_remote ) {
					++$local_rows;
				}

				if ( $is_remote && '' !== $host && self::host_backed_off( $host ) ) {
					++$result['skipped'];

					/*
					 * A reason already on the row says something about this
					 * src; "backed off" only says why it was not retried. The
					 * more informative one is kept, so a host that fell into
					 * backoff does not erase what was actually wrong.
					 */
					if ( self::reason_is_overwritable( $row )
						&& ! Script_Store::set_integrity_error( (int) $row['id'], 'backed_off' )
					) {
						++$result['unrecorded'];
					}
					continue;
				}

				if ( $is_remote && self::budget_remaining() <= 0 ) {
					++$result['skipped'];

					// Same rule as `backed_off` above, for the same reason: "the
					// budget ran out" says why the row was not retried today, not
					// what is wrong with the src.
					if ( self::reason_is_overwritable( $row )
						&& ! Script_Store::set_integrity_error( (int) $row['id'], 'budget_exhausted' )
					) {
						++$result['unrecorded'];
					}
					continue;
				}

				// The budget is spent inside hash_remote(), immediately before
				// the request goes out, so a src refused on scheme or DNS
				// grounds costs nothing.
				$new_hash = self::hash_for( $row );

				if ( null === $new_hash ) {
					++$result['skipped'];
					$reason = self::last_error();

					if ( ! Script_Store::set_integrity_error( (int) $row['id'], $reason ) ) {
						++$result['unrecorded'];
					}

					/*
					 * Only a host-level failure extends the backoff. A src
					 * refused on its own merits (an `http://` URL, a host
					 * pinned to a private address) says nothing about the
					 * host, and counting it backed the host off after three
					 * passes - hiding the real reason and starving the
					 * host's other, perfectly fetchable srcs.
					 */
					if ( $is_remote && '' !== $host && self::is_host_failure( $reason ) ) {
						self::record_host_failure( $host );
					}
					continue;
				}

				if ( $is_remote && '' !== $host ) {
					self::clear_host_failure( $host );
				}

				++$result['checked'];

				$old_hash = isset( $row['content_hash'] ) && '' !== $row['content_hash'] ? (string) $row['content_hash'] : null;

				/*
				 * Count the change only once the new hash is stored. Counting first and
				 * writing after reported drift that was not recorded, so the next pass
				 * would report the same row again as if it had just changed.
				 */
				if ( Script_Store::set_content_hash( (int) $row['id'], $old_hash, $new_hash ) ) {
					if ( null !== $old_hash && $old_hash !== $new_hash ) {
						++$result['changed'];
					}
					continue;
				}

				++$result['unrecorded'];
			}

			if ( $stamp_failures > 0 || microtime( true ) >= $deadline ) {
				break;
			}

			/*
			 * A whole batch of remote rows with nothing left to spend: every
			 * one of them was skipped, and the rows behind them sort no
			 * better, so further batches would only re-read and re-stamp.
			 * A batch that contained any local row is worth continuing from,
			 * since local hashing never touches the budget.
			 */
			if ( 0 === $local_rows && self::budget_remaining() <= 0 ) {
				break;
			}
		}

		$result['budget_left'] = self::budget_remaining();

		return $result;
	}

	/**
	 * Whether a row's stored `integrity_error` may be replaced with one of
	 * the two skip codes `refresh_pending()` decides before `hash_for()` is
	 * called.
	 *
	 * `backed_off` and `budget_exhausted` only say why the row was not
	 * retried; anything else on the row says something about the src
	 * itself, which is the more informative of the two, so it is kept.
	 *
	 * @param array<string,mixed> $row Row with at least `integrity_error`.
	 * @return bool
	 */
	private static function reason_is_overwritable( array $row ): bool {
		$stored = (string) ( $row['integrity_error'] ?? '' );

		return '' === $stored || 'backed_off' === $stored || 'budget_exhausted' === $stored;
	}

	/**
	 * Remaining fetches in today's daily budget.
	 *
	 * @return int
	 */
	private static function budget_remaining(): int {
		return max( 0, self::DAILY_BUDGET - self::budget_state()['used'] );
	}

	/**
	 * Record one fetch against today's daily budget.
	 */
	private static function consume_budget(): void {
		$state = self::budget_state();
		++$state['used'];
		update_option( self::BUDGET_OPTION, $state, false );
	}

	/**
	 * Today's budget-usage state, reset if the stored state is from a
	 * previous UTC day.
	 *
	 * @return array{date:string,used:int}
	 */
	private static function budget_state(): array {
		$today  = current_time( 'Y-m-d', true );
		$stored = get_option( self::BUDGET_OPTION, array() );

		if ( ! is_array( $stored ) || ( $stored['date'] ?? '' ) !== $today ) {
			return array(
				'date' => $today,
				'used' => 0,
			);
		}

		return array(
			'date' => $today,
			'used' => (int) ( $stored['used'] ?? 0 ),
		);
	}

	/**
	 * The per-host failure-counter transient name.
	 *
	 * @param string $host Host.
	 * @return string
	 */
	private static function host_transient( string $host ): string {
		return self::HOSTFAIL_PREFIX . md5( strtolower( $host ) );
	}

	/**
	 * Whether a host has hit the failure threshold within its backoff window.
	 *
	 * @param string $host Host.
	 * @return bool
	 */
	private static function host_backed_off( string $host ): bool {
		return (int) get_transient( self::host_transient( $host ) ) >= self::HOSTFAIL_THRESHOLD;
	}

	/**
	 * Record a fetch failure for a host, extending its backoff window.
	 *
	 * @param string $host Host.
	 */
	private static function record_host_failure( string $host ): void {
		$key   = self::host_transient( $host );
		$count = (int) get_transient( $key ) + 1;

		set_transient( $key, $count, self::HOSTFAIL_TTL );
	}

	/**
	 * Clear a host's failure counter after a successful fetch.
	 *
	 * @param string $host Host.
	 */
	private static function clear_host_failure( string $host ): void {
		delete_transient( self::host_transient( $host ) );
	}
}
