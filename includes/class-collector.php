<?php
/**
 * Browser collector: front-end enqueue + the public report endpoint.
 *
 * @package DragonCheckoutGuard
 */

namespace DragonCheckoutGuard;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * The only public (unauthenticated) surface the plugin exposes.
 *
 * `POST /wp-json/dragon-checkout-guard/v1/report` accepts what
 * `assets/js/collector.js` sees in a real visitor's browser - the scripts
 * actually executing on a checkout-like page, including the ones injected
 * at runtime by a tag manager, which never appear in the server-rendered
 * HTML that `Server_Capture` can see.
 *
 * It has to be public: the reporting browser is an anonymous shopper, so
 * there is no nonce worth checking (a nonce for an anonymous user is
 * derived from a constant and proves nothing) and no capability to test.
 * What guards it instead, in the order `handle()` applies them:
 *
 * 1. **Kill switch** - if `collector_enabled` is off the endpoint returns
 *    403 before any work, so an admin disabling the collector in response to
 *    abuse actually stops ingestion without also having to rotate the token.
 * 2. **Body cap** - a `rest_pre_dispatch` filter rejects a body over 64 KB
 *    with 413 before WordPress ever JSON-decodes it, and `handle()` repeats
 *    the same raw-body check near the top so the cap does not depend on route
 *    matching. Both run before anything touches the JSON.
 * 3. **Per-IP rate limit, read first**: 30 requests/minute, counted in a
 *    transient keyed by a salted, daily-rotating hash of the caller's
 *    address (`rate_limit_key()`: the /64 for IPv6, the full address for
 *    IPv4). The bucket is only *read* here; a caller already over budget is
 *    refused with 429 before anything else happens. The raw address is never
 *    stored, and nothing about the client (address, user agent, referer) is
 *    ever written to the database.
 * 4. **Shared secret** - the per-install `dragoncheckoutguard_collector_token`,
 *    compared with `hash_equals()`. It is printed in the page source of
 *    in-scope pages, so it is not a secret from a visitor; it is a secret
 *    from anyone who has never loaded a checkout page, and it makes the
 *    endpoint rotatable if it is ever abused.
 *
 *    The counter is incremented only *after* this check passes, so a
 *    wrong-token request never writes a transient, never writes an option
 *    and never touches a table: an anonymous caller cannot make the site
 *    store anything at all. The trade is that a wrong-token flood is not
 *    metered, so it costs one body-capped JSON decode and one `hash_equals`
 *    per request and nothing more. Metering it would mean letting an
 *    unauthenticated caller write, which is the thing worth avoiding: the
 *    budget exists to protect the token-holding caller's writes, and the
 *    body cap plus the kill switch are what bound a wrong-token flood.
 * 5. **Circuit breaker** - `Observations::is_tripped()` short-circuits with
 *    429, so a flood that has already blown the ingestion budget costs one
 *    transient read.
 * 6. **`Report_Validator`** - every field is type-checked and every row
 *    must identify exactly one thing, or the whole payload is 400.
 *
 * A successful report responds `204 No Content`: the collector has nothing
 * to do with a response body, and returning one would only leak state.
 */
class Collector {

	/**
	 * REST namespace.
	 */
	const REST_NAMESPACE = 'dragon-checkout-guard/v1';

	/**
	 * REST route, relative to the namespace.
	 */
	const REST_ROUTE = '/report';

	/**
	 * The full route as `WP_REST_Request::get_route()` reports it, used to
	 * scope the body-size filter to this endpoint alone.
	 */
	const FULL_ROUTE = '/' . self::REST_NAMESPACE . self::REST_ROUTE;

	/**
	 * Script handle.
	 */
	const HANDLE = 'dragoncheckoutguard-collector';

	/**
	 * The JS global that `wp_localize_script()` prints the collector config
	 * (endpoint, token, page key) into. `Server_Capture` keys its stale-token
	 * preview scrub off this name so that any token - current or rotated-away
	 * but still cached in a page - is redacted before it can be previewed into
	 * evidence, so the two must stay in sync.
	 */
	const CONFIG_OBJECT = 'dragoncheckoutguardCollector';

	/**
	 * Maximum accepted request body, in bytes.
	 */
	const MAX_BODY_BYTES = 65536;

	/**
	 * Requests accepted per IP per minute.
	 */
	const RATE_LIMIT = 30;

	/**
	 * Prefix of the per-IP rate-limit transient.
	 */
	const RATE_PREFIX = 'dragoncheckoutguard_rl_';

	/**
	 * Singleton instance.
	 *
	 * @var Collector|null
	 */
	private static ?Collector $instance = null;

	/**
	 * The singleton, so the hook callbacks share one instance.
	 *
	 * @return Collector
	 */
	public static function instance(): Collector {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}

		return self::$instance;
	}

	/**
	 * Register the front-end enqueue, the REST route and the body cap.
	 *
	 * Registered unconditionally (not behind `! is_admin()`): the REST
	 * route has to exist on a REST request, and `wp_enqueue_scripts` only
	 * fires on the front end anyway.
	 */
	public static function init_hooks(): void {
		$collector = self::instance();

		add_action( 'wp_enqueue_scripts', array( $collector, 'enqueue' ) );
		add_action( 'rest_api_init', array( $collector, 'register_routes' ) );
		add_filter( 'rest_pre_dispatch', array( $collector, 'limit_body_size' ), 10, 3 );
	}

	/**
	 * Enqueue the collector on an in-scope front-end pageview.
	 *
	 * Three gates, all of which must pass: the feature is switched on, this
	 * request is a page we watch, and the ingestion circuit breaker is not
	 * tripped (no point collecting reports the endpoint would 429).
	 */
	public function enqueue(): void {
		if ( ! Settings::get( 'collector_enabled' ) ) {
			return;
		}

		$page_key = Scope::current_page_key();

		if ( null === $page_key || Observations::is_tripped() ) {
			return;
		}

		$token = (string) get_option( Installer::TOKEN_OPTION, '' );

		if ( '' === $token ) {
			return;
		}

		wp_enqueue_script(
			self::HANDLE,
			DRAGONCHECKOUTGUARD_PLUGIN_URL . 'assets/js/collector.js',
			array(),
			DRAGONCHECKOUTGUARD_VERSION,
			array(
				'in_footer' => true,
				'strategy'  => 'defer',
			)
		);

		wp_localize_script(
			self::HANDLE,
			self::CONFIG_OBJECT,
			array(
				'endpoint' => rest_url( self::REST_NAMESPACE . self::REST_ROUTE ),
				'token'    => $token,
				'pageKey'  => $page_key,
			)
		);
	}

	/**
	 * Register the report route.
	 */
	public function register_routes(): void {
		register_rest_route(
			self::REST_NAMESPACE,
			self::REST_ROUTE,
			array(
				'methods'             => 'POST',
				'callback'            => array( $this, 'handle' ),
				// The reporting browser is an anonymous shopper: there is no
				// user to authenticate and no capability to check. Access is
				// controlled by the shared collector token, the circuit
				// breaker and the per-IP rate limit inside handle(), and the
				// route returns no data (204) under any circumstances.
				'permission_callback' => '__return_true',
			)
		);
	}

	/**
	 * Reject an oversized body before WordPress decodes it.
	 *
	 * Hooked on `rest_pre_dispatch`, which runs at the very top of
	 * `WP_REST_Server::dispatch()` - before route matching, before argument
	 * sanitisation and before `get_json_params()` parses anything - so an
	 * oversized payload never reaches `json_decode()`. The length is
	 * measured on the raw body, never on `Content-Length`: that header can
	 * be absent, chunked or simply a lie.
	 *
	 * @param mixed            $result  Pre-computed response, or null to continue.
	 * @param \WP_REST_Server  $server  REST server instance (unused).
	 * @param \WP_REST_Request $request The request.
	 * @return mixed
	 */
	public function limit_body_size( $result, $server, $request ) {
		unset( $server );

		if ( null !== $result ) {
			return $result;
		}

		// strcasecmp, not !==: WP_REST_Server::dispatch() matches routes with a
		// case-INSENSITIVE regex, so `/v1/REPORT` reaches the same handler. A
		// case-sensitive compare here would let that spelling walk straight
		// past the cap.
		if ( ! $request instanceof \WP_REST_Request || 0 !== strcasecmp( self::FULL_ROUTE, (string) $request->get_route() ) ) {
			return $result;
		}

		if ( strlen( (string) $request->get_body() ) > self::MAX_BODY_BYTES ) {
			return $this->body_too_large();
		}

		return $result;
	}

	/**
	 * Handle a collector report.
	 *
	 * @param \WP_REST_Request $request The request.
	 * @return \WP_REST_Response|\WP_Error 204 on success.
	 */
	public function handle( \WP_REST_Request $request ) {
		// Kill switch, and deliberately the very first check: an admin who
		// disables the collector in response to abuse must actually stop
		// ingestion, not merely stop enqueuing the script on future pageviews.
		// Checked before any parsing so a disabled endpoint costs nothing, and
		// with its own error code so the refusal is unambiguous.
		if ( ! Settings::get( 'collector_enabled' ) ) {
			return new \WP_Error(
				'dragoncheckoutguard_collector_disabled',
				__( 'The collector is disabled.', 'dragon-checkout-guard' ),
				array( 'status' => 403 )
			);
		}

		// Belt and braces: the rest_pre_dispatch cap depends on matching this
		// route by name, so a re-registration, an alias or a future
		// route-matching change could route a request here without passing it.
		// strlen() on the raw body costs nothing and parses nothing.
		if ( strlen( (string) $request->get_body() ) > self::MAX_BODY_BYTES ) {
			return $this->body_too_large();
		}

		// Read the caller's budget before anything is parsed, and refuse a
		// caller who is already over it. This is a read only: the counter is
		// incremented further down, once the token has been checked, so a
		// request that never proves it holds the token never causes a write.
		$bucket = $this->rate_bucket();

		if ( $bucket['count'] >= self::RATE_LIMIT ) {
			return $this->too_many_requests();
		}

		// Everything below this line may decode JSON; nothing above it does.
		$payload = $request->get_json_params();

		// Read the token from the decoded body only. get_param() would also
		// accept it from the query string, which would put the shared secret
		// in access logs, Referer headers and browser history.
		$stored   = (string) get_option( Installer::TOKEN_OPTION, '' );
		$provided = ( is_array( $payload ) && isset( $payload['token'] ) && is_string( $payload['token'] ) ) ? $payload['token'] : '';

		// An empty stored token is never a match: hash_equals( '', '' ) is
		// true, so without this a site whose token option went missing would
		// accept reports carrying no token at all.
		if ( '' === $stored || ! hash_equals( $stored, $provided ) ) {
			return new \WP_Error(
				'dragoncheckoutguard_forbidden',
				__( 'Invalid collector token.', 'dragon-checkout-guard' ),
				array( 'status' => 403 )
			);
		}

		// The token holds. Now, and only now, count the request: every write
		// this endpoint can cause is behind this line.
		$this->count_request( $bucket );

		if ( Observations::is_tripped() ) {
			return $this->too_many_requests();
		}

		$report = Report_Validator::validate( $payload, Scope::enabled_keys(), home_url() );

		if ( ! $report['ok'] ) {
			return new \WP_Error(
				'dragoncheckoutguard_invalid_report',
				__( 'Invalid report payload.', 'dragon-checkout-guard' ),
				array( 'status' => 400 )
			);
		}

		$page_key = (string) $report['page_key'];

		$recorded = Observations::record( $page_key, $report['rows'] );

		// The budget can refuse a batch that was within limits when the
		// breaker was read at the top of this request: a batch bigger than
		// the room left is refused whole and nothing is written. That is the
		// same condition the is_tripped() check above answers, so it gets the
		// same 429. A batch that WAS written and happened to fill the table
		// is not that: its rows are in the table, so it is answered as the
		// accepted report it is.
		$outcome = self::response_for_record( $recorded );

		if ( 'tripped' === $outcome ) {
			return $this->too_many_requests();
		}

		// A row the database refused is not a stored row. The caller cannot
		// be told which rows of its batch landed, so the whole report is
		// answered as a failure and the hook does not fire: the rows it
		// carries are meant to be rows that were recorded, and the next
		// shopper's browser reports the same scripts again.
		if ( 'accepted' !== $outcome ) {
			return new \WP_Error(
				'dragoncheckoutguard_report_not_stored',
				__( 'The report could not be stored.', 'dragon-checkout-guard' ),
				array( 'status' => 500 )
			);
		}

		/**
		 * Fires after a browser collector report has been recorded.
		 *
		 * @param array<int,array<string,mixed>> $rows     Validated observation rows.
		 * @param string                         $page_key The in-scope page key reported.
		 */
		do_action( 'dragoncheckoutguard_collector_report', $report['rows'], $page_key );

		return new \WP_REST_Response( null, 204 );
	}

	/**
	 * How `handle()` must answer what `Observations::record()` reported.
	 *
	 * Pure, so the one decision that separates "the report was stored" from
	 * "the budget refused it" is testable without a database. Anything that
	 * is not an explicit `refused => false` counts as a refusal, and
	 * anything that is not an explicit `failed => 0` counts as a failure: a
	 * result that cannot be read is never answered as a 204 with the
	 * `collector_report` hook fired behind it, because the hook's contract
	 * is that the rows it carries were recorded.
	 *
	 * `tripped` is deliberately not consulted. It says the breaker is now
	 * closed to the next caller, which the batch that was written in full
	 * can also cause, and answering that as a refusal would report rows that
	 * landed as rows that did not.
	 *
	 * @param array<string,mixed> $result What `Observations::record()` returned.
	 * @return string `accepted`, `tripped` or `failed`.
	 */
	public static function response_for_record( array $result ): string {
		$refused = $result['refused'] ?? true;

		if ( ! is_bool( $refused ) || $refused ) {
			return 'tripped';
		}

		$failed = $result['failed'] ?? 1;

		return ( is_int( $failed ) && 0 === $failed ) ? 'accepted' : 'failed';
	}

	/**
	 * The caller's current per-minute bucket, read but not written.
	 *
	 * The counter is stored with the minute it belongs to, rather than
	 * relying on the transient's own TTL: refreshing a 60-second TTL on
	 * every hit would let a steady 25-requests-per-minute caller hold the
	 * same window open forever. When the stored minute differs from the
	 * current one the count restarts here, so the limit is a true 30 per
	 * clock minute, so request 31 within one minute is refused.
	 *
	 * `REMOTE_ADDR` is deliberately the only source considered: honouring
	 * `X-Forwarded-For` would let a caller rotate a header to reset their
	 * own limit. Behind a reverse proxy that means every visitor shares one
	 * bucket, which fails in the safe direction (over-limiting, never
	 * under-limiting).
	 *
	 * @return array{key:string,minute:int,count:int}
	 */
	private function rate_bucket(): array {
		$ip = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '';

		$minute = (int) floor( time() / MINUTE_IN_SECONDS );
		$key    = self::rate_limit_key( $ip, wp_salt( 'auth' ), (int) floor( time() / DAY_IN_SECONDS ) );

		$stored = get_transient( $key );

		$count = ( is_array( $stored ) && isset( $stored['minute'], $stored['count'] ) && (int) $stored['minute'] === $minute )
			? (int) $stored['count']
			: 0;

		return array(
			'key'    => $key,
			'minute' => $minute,
			'count'  => $count,
		);
	}

	/**
	 * Count one accepted request against the bucket `rate_bucket()` read.
	 *
	 * @param array{key:string,minute:int,count:int} $bucket The bucket read at the top of the request.
	 */
	private function count_request( array $bucket ): void {
		set_transient(
			$bucket['key'],
			array(
				'minute' => $bucket['minute'],
				'count'  => $bucket['count'] + 1,
			),
			2 * MINUTE_IN_SECONDS
		);
	}

	/**
	 * The transient name holding one caller's per-minute counter.
	 *
	 * Pure, so the bucketing rules are testable without a request. Three
	 * cases, and the reasoning behind each:
	 *
	 * - **IPv6** buckets to the /64. A residential IPv6 host is routinely
	 *   handed an entire /64 (often more), so keying on the full address
	 *   would let one caller walk 2^64 addresses and reset its budget every
	 *   single request.
	 * - **IPv4**, and the IPv4 address inside an IPv4-mapped IPv6 address
	 *   (`::ffff:a.b.c.d`, which many dual-stack servers report), buckets to
	 *   the full address. A mapped address has eight zero bytes in front of
	 *   it, so treating it as IPv6 would collapse every visitor on the site
	 *   into one shared 30-per-minute bucket.
	 * - **Anything else**, meaning an empty `REMOTE_ADDR` or a proxy
	 *   writing something that is not an address, buckets on the raw
	 *   string. It
	 *   still meters, and it still fails in the over-limiting direction.
	 *
	 * The address is never stored: only this salted SHA-256 is, and `$day`
	 * is hashed in with it so the pseudonym rotates daily rather than being
	 * a stable identifier for a visitor.
	 *
	 * @param string $ip   The caller's address, as `REMOTE_ADDR` reported it.
	 * @param string $salt Site salt, i.e. `wp_salt( 'auth' )`.
	 * @param int    $day  Day number, i.e. `(int) floor( time() / DAY_IN_SECONDS )`.
	 * @return string Transient name, `RATE_PREFIX` included.
	 */
	public static function rate_limit_key( string $ip, string $salt, int $day ): string {
		$bucket = $ip;

		// filter_var() first: it decides what inet_pton() is handed, so a
		// malformed value can never reach it.
		if ( false !== filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) ) {
			$packed = inet_pton( $ip );

			if ( is_string( $packed ) && 16 === strlen( $packed ) ) {
				if ( 0 === strncmp( $packed, "\0\0\0\0\0\0\0\0\0\0\xff\xff", 12 ) ) {
					// IPv4-mapped: bucket on the address it carries, written
					// back out canonically so `::ffff:1.2.3.4` and
					// `::ffff:102:304` land in the same bucket.
					$mapped = inet_ntop( substr( $packed, 12 ) );
					$bucket = is_string( $mapped ) ? $mapped : $ip;
				} else {
					$bucket = 'v6/64:' . bin2hex( substr( $packed, 0, 8 ) );
				}
			}
		}

		return self::RATE_PREFIX . hash( 'sha256', $bucket . '|' . $day . '|' . $salt );
	}

	/**
	 * The shared 413 response.
	 *
	 * @return \WP_Error
	 */
	private function body_too_large(): \WP_Error {
		return new \WP_Error(
			'dragoncheckoutguard_body_too_large',
			__( 'Report too large.', 'dragon-checkout-guard' ),
			array( 'status' => 413 )
		);
	}

	/**
	 * The shared 429 response. Deliberately says nothing about *which*
	 * limit was hit.
	 *
	 * @return \WP_Error
	 */
	private function too_many_requests(): \WP_Error {
		return new \WP_Error(
			'dragoncheckoutguard_rate_limited',
			__( 'Too many reports.', 'dragon-checkout-guard' ),
			array( 'status' => 429 )
		);
	}
}
