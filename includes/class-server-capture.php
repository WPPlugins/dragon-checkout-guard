<?php
/**
 * Server-side capture of the scripts a checkout-like page actually loads.
 *
 * @package DragonCheckoutGuard
 */

namespace DragonCheckoutGuard;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Two capture modes, chosen per request on `template_redirect`:
 *
 * - **Passive** (any in-scope front-end pageview, rate-limited by a
 *   per-page transient): reads WordPress's own script registry at
 *   `wp_print_footer_scripts` - after the page body is already written -
 *   and defers every database write to `shutdown`. It never starts an
 *   output buffer and never parses HTML, and the only thing it runs before
 *   output is the `script_module_loader_src` filter callback (see
 *   `collect_module_src()`) - an array append that always returns its input
 *   untouched. Script modules print their `src` through that filter and
 *   nowhere else, so there is no post-output way to see them.
 *
 * - **Full** (only when the request carries a valid single-use
 *   `Capture_Token` for this exact page key - i.e. a scanner loopback):
 *   additionally buffers the response. The buffer callback stores a copy
 *   and returns the buffer **byte-for-byte unchanged**, so a parse
 *   failure, an exception or a memory problem can never alter what the
 *   visitor receives. The copy is parsed at `shutdown`, wrapped in
 *   `try`/`catch ( \Throwable )` that records `scan_failed` and never
 *   rethrows.
 *
 * All state is per-request instance state; the class is a singleton so the
 * hook callbacks share it.
 */
class Server_Capture {

	/**
	 * Printed at `wp_footer` in full mode. `Loopback`/`Scanner` look for it
	 * to tell "PHP ran and captured this response" apart from "a full-page
	 * cache served this response without ever reaching PHP".
	 */
	const MARKER = '<!-- dragoncheckoutguard:captured -->';

	/**
	 * Response header full mode sets, carrying the token the request came
	 * in with: `captured; <token>`. Unlike the body marker it survives a
	 * theme that never calls `wp_footer`, and because the value is the
	 * scan's own single-use token, a cached copy of someone else's captured
	 * response can be told apart from a live capture.
	 */
	const CAPTURE_HEADER = 'X-Dragon-Checkout-Guard';

	/**
	 * Hard cap on the buffered copy. Past this the copy is dropped and the
	 * request is flagged `too_large` rather than growing memory unbounded.
	 */
	const MAX_BUFFER_BYTES = 5242880;

	/**
	 * Response headers full mode deliberately sets on the capture request
	 * itself (`nocache_headers()` and the explicit `Referrer-Policy`).
	 * Both are in `Headers::MONITORED`, so observing them as-is would make
	 * every scan fight the baseline established by real pageviews - see
	 * `observe_headers()`.
	 */
	const MUTATED_HEADERS = array( 'cache-control', 'referrer-policy' );

	/**
	 * Stand-in body for the collector's own localized config block.
	 *
	 * The real body carries the collector token, so it is never read into a
	 * sighting: this fixed string is recorded instead. It keeps the row's
	 * fingerprint stable across a token rotation (a rotation is not a change
	 * to what the page runs), and it carries the config variable name, so
	 * the preview is the same redaction placeholder the parse path produces.
	 */
	const COLLECTOR_CONFIG_BODY = 'var ' . Collector::CONFIG_OBJECT . ' = {};';

	/**
	 * Option prefix holding the last capture summary for a page key. The
	 * scanner reads it back after a loopback whose response carried the
	 * marker, since the counts were tallied in the *other* PHP process.
	 */
	const LAST_CAPTURE_OPTION_PREFIX = 'dragoncheckoutguard_last_capture_';

	/**
	 * Transient prefix rate-limiting passive capture, one per page key.
	 */
	const PASSIVE_TRANSIENT_PREFIX = 'dragoncheckoutguard_cap_';

	/**
	 * Singleton instance.
	 *
	 * @var Server_Capture|null
	 */
	private static ?Server_Capture $instance = null;

	/**
	 * In-scope page key for this request, or null when not capturing.
	 *
	 * @var string|null
	 */
	private ?string $page_key = null;

	/**
	 * `none`|`passive`|`full`.
	 *
	 * @var string
	 */
	private string $mode = 'none';

	/**
	 * Buffered copy of the response (full mode only).
	 *
	 * @var string
	 */
	private string $copy = '';

	/**
	 * Whether the response exceeded `MAX_BUFFER_BYTES`.
	 *
	 * @var bool
	 */
	private bool $too_large = false;

	/**
	 * `ob_get_level()` immediately after our own `ob_start()`, or 0 when
	 * the buffer could not be started.
	 *
	 * @var int
	 */
	private int $ob_level = 0;

	/**
	 * Whether this capture leaves out the admin bar's scripts: set in full
	 * mode when the admin bar is on the page, which only happens for an
	 * administrator's "Open & capture" - a shopper never gets it.
	 *
	 * @var bool
	 */
	private bool $exclude_admin_bar = false;

	/**
	 * Script keys the registry tier left out as admin-only, used as a set,
	 * so the markup tier leaves out the same scripts.
	 *
	 * @var array<string,bool>
	 */
	private array $excluded_keys = array();

	/**
	 * Inline blocks of the admin-only handles the registry tier left out:
	 * `inline_key()` => the exact bodies WordPress prints for that block.
	 * The markup tier drops a block with that id only when its body is one
	 * of these - anything else printed under the id is not WordPress's.
	 *
	 * @var array<string,array<int,string>>
	 */
	private array $excluded_inline = array();

	/**
	 * Where this request's own response headers are read from:
	 * `headers_list()` unless a test supplies a stand-in.
	 *
	 * @var callable|null
	 */
	private $header_source = null;

	/**
	 * Whether the store requires an account to check out: WooCommerce's
	 * own answer (`checkout_requires_account()`) unless a test supplies a
	 * stand-in.
	 *
	 * @var callable|null
	 */
	private $account_source = null;

	/**
	 * sha256 of the capture token this request consumed (full mode only),
	 * written into the last-capture option so a scan can prove the counts
	 * it reads back are its own.
	 *
	 * @var string
	 */
	private string $token_hash = '';

	/**
	 * Script module id => src, collected from `script_module_loader_src`.
	 *
	 * @var array<string,string>
	 */
	private array $module_srcs = array();

	/**
	 * Registry sightings collected during the request, flushed at `shutdown`.
	 *
	 * @var array<int,array<string,mixed>>
	 */
	private array $pending = array();

	/**
	 * First non-fatal problem seen while capturing, reported at `shutdown`.
	 *
	 * @var string|null
	 */
	private ?string $error = null;

	/**
	 * Whether `finish()` has already run for this request.
	 *
	 * @var bool
	 */
	private bool $finished = false;

	/**
	 * `Html_Parser` warning codes from the last `sightings_from_html()`
	 * parse (see `ingest_html()`).
	 *
	 * @var array<int,string>
	 */
	private static array $parse_warnings = array();

	/**
	 * The singleton.
	 *
	 * @return Server_Capture
	 */
	public static function instance(): Server_Capture {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}

		return self::$instance;
	}

	/**
	 * Register the front-end capture hook.
	 *
	 * Deliberately late on `template_redirect`: any plugin that redirects
	 * or short-circuits the request does so before we arm anything, so we
	 * never buffer or record a response that was never really the checkout
	 * page.
	 */
	public static function init_hooks(): void {
		add_action( 'template_redirect', array( self::instance(), 'maybe_start' ), PHP_INT_MAX );
	}

	/**
	 * Decide this request's capture mode and arm the relevant hooks.
	 */
	public function maybe_start(): void {
		if ( null !== $this->page_key || ! $this->request_capturable() ) {
			return;
		}

		$key = Scope::current_page_key();

		// Resolve the page key *before* looking at the token: a token is
		// single-use, and consuming one on an out-of-scope request would
		// burn the scanner's only chance at a full capture.
		if ( null === $key || '' === $key ) {
			return;
		}

		// Read the raw token before consuming it: full mode echoes it back on
		// the response so a scan can prove the capture it is looking at is
		// its own, and `Capture_Token::from_request()` returns only the
		// decoded payload.
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- The single-use token is itself this request's credential; it is validated by Capture_Token::from_request() immediately below.
		$raw_token = isset( $_GET[ Capture_Token::REQUEST_PARAM ] ) ? sanitize_key( wp_unslash( $_GET[ Capture_Token::REQUEST_PARAM ] ) ) : '';

		$token = Capture_Token::from_request();

		// Both halves of the token's payload must match: a token minted for
		// another purpose (or another page) is consumed but never honoured.
		// Two purposes arm a full capture, and only these two - `loopback`
		// (the scanner fetching the page itself) and `admin` (an
		// administrator clicking "Open & capture" and being redirected to
		// the page in their own browser). Both are minted server-side by
		// code that has already checked a nonce and `manage_options`, and
		// both mean exactly "capture this page in full".
		if ( is_array( $token )
			&& in_array( $token['purpose'] ?? '', array( 'loopback', 'admin' ), true )
			&& ( $token['page_key'] ?? null ) === $key
		) {
			$this->start_full( $key, $raw_token );
			return;
		}

		$this->maybe_start_passive( $key );
	}

	/**
	 * Whether this request is a plain front-end pageview at all. Admin,
	 * REST, AJAX, cron, CLI, XML-RPC, feed, robots, trackback and favicon
	 * requests are never captured.
	 *
	 * @return bool
	 */
	private function request_capturable(): bool {
		if ( is_admin() || wp_doing_ajax() || wp_doing_cron() ) {
			return false;
		}

		if ( ( defined( 'REST_REQUEST' ) && REST_REQUEST )
			|| ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST )
			|| ( defined( 'WP_CLI' ) && WP_CLI )
			|| ( defined( 'DOING_AUTOSAVE' ) && DOING_AUTOSAVE )
		) {
			return false;
		}

		if ( is_feed() || is_robots() || is_trackback() ) {
			return false;
		}

		if ( function_exists( 'is_favicon' ) && is_favicon() ) {
			return false;
		}

		$method = isset( $_SERVER['REQUEST_METHOD'] )
			? strtoupper( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) )
			: 'GET';

		// HEAD produces no body worth parsing; anything exotic is not a
		// pageview a shopper would see.
		return in_array( $method, array( 'GET', 'POST' ), true );
	}

	/**
	 * Arm full mode for a token-carrying request.
	 *
	 * @param string $key       Page key.
	 * @param string $raw_token The token this request carried.
	 */
	private function start_full( string $key, string $raw_token ): void {
		$this->page_key   = $key;
		$this->mode       = 'full';
		$this->token_hash = '' !== $raw_token ? hash( 'sha256', $raw_token ) : '';

		if ( ! headers_sent() ) {
			nocache_headers();
			header( 'Referrer-Policy: same-origin' );
			header( self::CAPTURE_HEADER . ': captured; ' . $raw_token );
		}

		$this->exclude_admin_bar = is_admin_bar_showing();

		if ( ob_start( array( $this, 'buffer_callback' ) ) ) {
			$this->ob_level = ob_get_level();
		} else {
			// Nothing can be done about it here, but the scan must not be
			// told it got a complete picture: no copy means no HTML pass.
			$this->error = __( 'Could not start output buffering; captured the registry only.', 'dragon-checkout-guard' );
		}

		add_action( 'wp_footer', array( $this, 'print_marker' ), PHP_INT_MAX );

		$this->arm_common();
	}

	/**
	 * Arm passive mode, unless this page key was captured too recently.
	 *
	 * Full mode deliberately does *not* set this transient: a scan must not
	 * suppress the next organic capture, whose headers and markup are the
	 * ones a real shopper sees.
	 *
	 * @param string $key Page key.
	 */
	private function maybe_start_passive( string $key ): void {
		// A pageview with the admin bar is an administrator's, carrying
		// scripts no shopper is ever sent (the admin bar's own, and whatever
		// else loads only for editors), so it is not a view of the payment
		// page worth recording. Checked before the rate-limit slot is taken,
		// so the next shopper's pageview is still captured.
		if ( is_admin_bar_showing() ) {
			return;
		}

		// A scan's own tokenless header probe is not a shopper either, and
		// letting it take the rate-limit slot would suppress the next real
		// pageview's capture after every scan. A request that forges the
		// header only opts itself out.
		if ( isset( $_SERVER['HTTP_X_DRAGON_CHECKOUT_GUARD'] ) ) {
			return;
		}

		$transient = self::PASSIVE_TRANSIENT_PREFIX . $key;

		if ( get_transient( $transient ) ) {
			return;
		}

		$minutes = (int) Settings::get( 'passive_interval' );
		$seconds = max( 1, $minutes ) * MINUTE_IN_SECONDS;

		/**
		 * Filters the passive-capture interval, in **seconds** (the setting
		 * itself is in minutes; this filter sees the resolved transient
		 * lifetime).
		 *
		 * @param int    $seconds Interval in seconds.
		 * @param string $key     Page key being captured.
		 */
		$seconds = (int) apply_filters( 'dragoncheckoutguard_capture_interval', $seconds, $key );
		$seconds = max( 1, $seconds );

		set_transient( $transient, 1, $seconds );

		$this->page_key = $key;
		$this->mode     = 'passive';

		$this->arm_common();
	}

	/**
	 * Hooks both modes share: the script-module src collector, the registry
	 * snapshot, and the deferred flush.
	 *
	 * `shutdown` at priority 20 is deliberate - core registers
	 * `wp_ob_end_flush_all()` on `shutdown` at priority 1, which is what
	 * actually ends our output buffer and therefore what populates the
	 * copy. PHP itself only flushes buffers *after* every
	 * `register_shutdown_function()` callback has run, so a handler at
	 * priority 1 or below would see an empty copy.
	 */
	private function arm_common(): void {
		add_filter( 'script_module_loader_src', array( $this, 'collect_module_src' ), PHP_INT_MAX, 2 );
		add_action( 'wp_print_footer_scripts', array( $this, 'snapshot_registry' ), PHP_INT_MAX );
		add_action( 'shutdown', array( $this, 'finish' ), 20 );
	}

	/**
	 * Collect a script module's resolved src.
	 *
	 * This is the one thing either mode does *before* output, because
	 * `WP_Script_Modules::get_src()` is the only place a module's src is
	 * observable. Core does `if ( ! is_string( $src ) ) { $src = ''; }` on
	 * the filtered value, so returning anything but the input silently
	 * drops the module from the page: this callback appends to an array
	 * inside a `try`/`catch` and returns `$src` on every path.
	 *
	 * @param mixed  $src Module source URL (string in practice).
	 * @param mixed  $id  Module identifier.
	 * @return mixed The `$src` it was given, untouched.
	 */
	public function collect_module_src( $src, $id = '' ) {
		try {
			if ( is_string( $src ) && '' !== $src && is_string( $id ) && '' !== $id
				&& ! isset( $this->module_srcs[ $id ] )
			) {
				$this->module_srcs[ $id ] = $src;
			}
		} catch ( \Throwable $e ) {
			$this->error = $this->error ?? $e->getMessage();
		}

		return $src;
	}

	/**
	 * Print the "capture ran here" marker (full mode only).
	 */
	public function print_marker(): void {
		// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Fixed class constant, an HTML comment with no dynamic content.
		echo "\n" . self::MARKER . "\n";
	}

	/**
	 * `ob_start()` callback. Stores a copy of the response and returns the
	 * buffer **unchanged** - every path, including the failure paths.
	 *
	 * PHP passes only the newly produced content on each call, so chunks
	 * are appended rather than replaced.
	 *
	 * @param string $buffer Newly produced output.
	 * @param int    $phase  Output-buffer phase bitmask (unused).
	 * @return string `$buffer`, byte-for-byte.
	 */
	public function buffer_callback( string $buffer, int $phase = 0 ): string {
		unset( $phase );

		try {
			if ( ! $this->too_large ) {
				if ( strlen( $this->copy ) + strlen( $buffer ) > self::MAX_BUFFER_BYTES ) {
					$this->too_large = true;
					$this->copy      = '';
				} else {
					$this->copy .= $buffer;
				}
			}
		} catch ( \Throwable $e ) {
			$this->error     = $this->error ?? $e->getMessage();
			$this->too_large = true;
			$this->copy      = '';
		}

		return $buffer;
	}

	/**
	 * Snapshot the script registry into memory. No database writes here -
	 * they are deferred to `finish()`.
	 */
	public function snapshot_registry(): void {
		try {
			$this->pending = array_merge( $this->pending, $this->registry_snapshot() );
		} catch ( \Throwable $e ) {
			$this->error = $this->error ?? $e->getMessage();
		}
	}

	/**
	 * Everything WordPress's own registry knows it printed on this page:
	 * every done/queued classic script handle (its resolved src, plus its
	 * `data`/`before`/`after` inline blocks), and every enqueued script
	 * module.
	 *
	 * @return array<int,array<string,mixed>> Sighting arrays for `Script_Store::upsert_sighting()`.
	 */
	public function registry_snapshot(): array {
		global $wp_scripts;

		$home     = home_url( '/' );
		$redacted = Settings::redacted_params();
		$out      = array();

		if ( $wp_scripts instanceof \WP_Scripts ) {
			$handles = array_unique(
				array_merge(
					array_map( 'strval', (array) $wp_scripts->done ),
					array_map( 'strval', (array) $wp_scripts->queue )
				)
			);

			$admin_only = $this->exclude_admin_bar ? self::admin_bar_handles( $wp_scripts ) : array();

			foreach ( $handles as $handle ) {
				$registered = $wp_scripts->registered[ $handle ] ?? null;
				$raw_src    = ( $registered && is_string( $registered->src ) ) ? $registered->src : '';
				$owner      = null;

				if ( in_array( $handle, $admin_only, true ) ) {
					$this->exclude_handle( $handle, $raw_src, $wp_scripts, $home );

					continue;
				}

				if ( '' !== $raw_src ) {
					$resolved   = self::resolve_registry_src( $raw_src, $wp_scripts );
					$normalised = Url_Normaliser::normalise( $resolved, $home );

					if ( null !== $normalised ) {
						$owner = Attribution::attribute( $normalised, $home );
						$out[] = self::sighting_from_src( $normalised, 'script', $handle, $owner, $redacted );
					} elseif ( '' !== trim( $resolved ) ) {
						$out[] = self::sighting_from_unparsed( $resolved, 'script', $handle, $redacted );
					}
				}

				// The collector's own wp_localize_script() block is the plugin
				// talking to itself, and it carries the collector token, so
				// its real body is never read into a sighting. It is still
				// recorded - it is a script running on a payment page, and
				// leaving it out of the registry tier left the markup's copy
				// of it to be discovered as an unreviewed third-party block -
				// but from the fixed body above. Recorded by handle, which the
				// script registry controls, so nothing on the page can spoof
				// its way into this row by imitating it.
				if ( Collector::HANDLE === $handle ) {
					$out[] = self::sighting_from_inline( self::COLLECTOR_CONFIG_BODY, 'script', $handle, $owner, $home, 'data' );

					continue;
				}

				foreach ( array( 'data', 'before', 'after' ) as $position ) {
					$body = self::inline_body( $wp_scripts->get_data( $handle, $position ) );

					if ( '' === $body ) {
						continue;
					}

					$out[] = self::sighting_from_inline( $body, 'script', $handle, $owner, $home, $position );
				}

				$translations = self::translations_body( $handle, $wp_scripts );

				if ( '' !== $translations ) {
					$out[] = self::sighting_from_inline( $translations, 'script', $handle, $owner, $home, 'translations' );
				}
			}
		}

		// Two handles may register the same src, so the snapshot can carry
		// one key twice; first sighting of a key wins. Two inline blocks
		// cannot collide here - handles are unique and each position is read
		// once - so this only saves a redundant last_seen bump.
		return self::dedupe_by_key( array_merge( $out, $this->module_snapshot( $home, $redacted ) ), $home );
	}

	/**
	 * The admin bar's handle and every dependency of it that nothing else
	 * printed on the page needs - the scripts that are on the page only
	 * because an administrator is looking at it. A dependency the page
	 * itself also uses stays in: a shopper gets it too.
	 *
	 * @param \WP_Scripts $wp_scripts The scripts registry.
	 * @return array<int,string>
	 */
	public static function admin_bar_handles( \WP_Scripts $wp_scripts ): array {
		$printed = array_unique(
			array_merge(
				array_map( 'strval', (array) $wp_scripts->done ),
				array_map( 'strval', (array) $wp_scripts->queue )
			)
		);

		if ( ! in_array( 'admin-bar', $printed, true ) ) {
			return array();
		}

		$bar_tree = self::dependency_closure( 'admin-bar', $wp_scripts );
		$needed   = array();

		foreach ( $printed as $handle ) {
			if ( ! in_array( $handle, $bar_tree, true ) ) {
				$needed = array_merge( $needed, self::dependency_closure( $handle, $wp_scripts ) );
			}
		}

		return array_values( array_diff( $bar_tree, $needed ) );
	}

	/**
	 * A handle and everything it depends on, directly or not.
	 *
	 * @param string      $handle     Script handle.
	 * @param \WP_Scripts $wp_scripts The scripts registry.
	 * @return array<int,string>
	 */
	private static function dependency_closure( string $handle, \WP_Scripts $wp_scripts ): array {
		$seen  = array();
		$stack = array( $handle );

		while ( array() !== $stack ) {
			$current = (string) array_pop( $stack );

			if ( isset( $seen[ $current ] ) ) {
				continue;
			}

			$seen[ $current ] = true;
			$registered       = $wp_scripts->registered[ $current ] ?? null;

			foreach ( ( $registered && isset( $registered->deps ) ) ? (array) $registered->deps : array() as $dep ) {
				$stack[] = (string) $dep;
			}
		}

		return array_keys( $seen );
	}

	/**
	 * Remember every script key an admin-only handle would be recorded
	 * under - its src and each of its inline blocks - so the markup tier
	 * leaves the same scripts out.
	 *
	 * @param string      $handle     Script handle.
	 * @param string      $raw_src    Its registered src, or ''.
	 * @param \WP_Scripts $wp_scripts The scripts registry.
	 * @param string      $home       Home URL.
	 */
	private function exclude_handle( string $handle, string $raw_src, \WP_Scripts $wp_scripts, string $home ): void {
		if ( '' !== $raw_src ) {
			$resolved   = self::resolve_registry_src( $raw_src, $wp_scripts );
			$normalised = Url_Normaliser::normalise( $resolved, $home );

			$this->excluded_keys[ null !== $normalised ? Url_Normaliser::script_key( $normalised, null ) : Url_Normaliser::unparsed_key( $resolved ) ] = true;
		}

		foreach ( array( 'data', 'before', 'after', 'translations' ) as $position ) {
			$this->excluded_inline[ Url_Normaliser::inline_key( $handle, $position ) ] = self::inline_renderings( $handle, $position, $wp_scripts );
		}
	}

	/**
	 * The exact bodies WordPress prints for one of a handle's inline
	 * blocks, as strings to compare a parsed block with byte for byte.
	 *
	 * More than one because core's output has changed over versions: since
	 * WP 6.7 each block ends with a `//# sourceURL=` comment naming it
	 * (`print_extra_script()` and `get_inline_script_data()` return the
	 * block with it), while the raw registry data - what older cores
	 * printed, and what a concatenated `data` block holds - does not. Each
	 * is an exact rendering of the one registered block, not a pattern.
	 *
	 * @param string      $handle     Script handle.
	 * @param string      $position   `data`|`before`|`after`|`translations`.
	 * @param \WP_Scripts $wp_scripts The scripts registry.
	 * @return array<int,string> Non-empty exact bodies; empty when WordPress prints no such block.
	 */
	private static function inline_renderings( string $handle, string $position, \WP_Scripts $wp_scripts ): array {
		$renderings = array();

		if ( 'translations' === $position ) {
			$body = self::translations_body( $handle, $wp_scripts );

			if ( '' !== $body ) {
				$renderings[] = $body;
				$renderings[] = $body . "\n//# sourceURL=" . rawurlencode( "{$handle}-js-translations" );
			}

			return $renderings;
		}

		try {
			if ( 'data' === $position && method_exists( $wp_scripts, 'print_extra_script' ) ) {
				$printed = $wp_scripts->print_extra_script( $handle, false );
			} elseif ( 'data' !== $position && method_exists( $wp_scripts, 'get_inline_script_data' ) ) {
				$printed = $wp_scripts->get_inline_script_data( $handle, $position );
			} else {
				$printed = null;
			}
		} catch ( \Throwable $e ) {
			$printed = null;
		}

		if ( is_string( $printed ) ) {
			$renderings[] = trim( $printed );
		}

		$renderings[] = self::inline_body( $wp_scripts->get_data( $handle, $position ) );

		return array_values( array_filter( array_unique( $renderings ) ) );
	}

	/**
	 * Whether a parsed inline block is exactly one WordPress prints for the
	 * block it claims to be (see `inline_renderings()`).
	 *
	 * @param string            $body       Parsed block body, trimmed.
	 * @param array<int,string> $renderings Exact bodies for that block.
	 * @return bool
	 */
	private static function is_rendering_of( string $body, array $renderings ): bool {
		$parsed = self::without_cdata_wrapper( $body );

		foreach ( $renderings as $rendering ) {
			if ( hash_equals( $rendering, $parsed ) ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Leave out the inline customize-support script core prints right after
	 * the admin bar. It has no handle, so it is identified by printing it
	 * again here and keying it the way the markup tier keys any anonymous
	 * block.
	 *
	 * @param string $key Page key.
	 */
	private function exclude_customize_support( string $key ): void {
		if ( ! $this->exclude_admin_bar || ! function_exists( 'wp_customize_support_script' ) ) {
			return;
		}

		ob_start();

		try {
			wp_customize_support_script();
		} finally {
			$snippet = (string) ob_get_clean();
		}

		foreach ( self::sightings_from_html( $key, $snippet ) as $sighting ) {
			$this->excluded_keys[ (string) ( $sighting['script_key'] ?? '' ) ] = true;
		}
	}

	/**
	 * The `{handle}-js-translations` block WordPress would print for a
	 * handle, or '' when it has none. The registry has no `get_data()` slot
	 * for it: `WP_Scripts::print_translations()` builds the body from the
	 * handle's textdomain, and with `$display = false` it returns that body
	 * without printing anything.
	 *
	 * Third-party code filters the translation load, so a throwing filter is
	 * swallowed here rather than costing the whole snapshot its sightings.
	 *
	 * @param string      $handle     Script handle.
	 * @param \WP_Scripts $wp_scripts The scripts registry.
	 * @return string
	 */
	private static function translations_body( string $handle, \WP_Scripts $wp_scripts ): string {
		if ( ! method_exists( $wp_scripts, 'print_translations' ) ) {
			return '';
		}

		try {
			$body = $wp_scripts->print_translations( $handle, false );
		} catch ( \Throwable $e ) {
			return '';
		}

		return is_string( $body ) ? trim( $body ) : '';
	}

	/**
	 * Sightings for the script modules printed on this page.
	 *
	 * `script_module_loader_src` fires from `print_script_module()`,
	 * `print_script_module_preloads()` *and* `get_import_map()`, and the
	 * filter itself cannot tell those apart - so only ids that are actually
	 * in the enqueue queue are recorded here, as `kind = 'module'`.
	 * `modulepreload`/`importmap` rows come from `Html_Parser`, which reads
	 * the real markup and classifies them authoritatively. On WordPress
	 * before 6.9 (no `WP_Script_Modules::get_queue()`) every collected id is
	 * recorded as a module: over-recording is the safe direction for an
	 * inventory.
	 *
	 * @param string        $home     Site home URL.
	 * @param array<string> $redacted Query params to redact for display.
	 * @return array<int,array<string,mixed>>
	 */
	private function module_snapshot( string $home, array $redacted ): array {
		if ( empty( $this->module_srcs ) || ! function_exists( 'wp_script_modules' ) ) {
			return array();
		}

		$modules   = wp_script_modules();
		$has_queue = is_object( $modules ) && method_exists( $modules, 'get_queue' );
		$queue     = $has_queue ? array_map( 'strval', (array) $modules->get_queue() ) : array();
		$out       = array();

		foreach ( $this->module_srcs as $id => $src ) {
			if ( $has_queue && ! in_array( (string) $id, $queue, true ) ) {
				continue;
			}

			$normalised = Url_Normaliser::normalise( (string) $src, $home );

			if ( null === $normalised ) {
				if ( '' !== trim( (string) $src ) ) {
					$out[] = self::sighting_from_unparsed( (string) $src, 'module', (string) $id, $redacted );
				}

				continue;
			}

			$out[] = self::sighting_from_src(
				$normalised,
				'module',
				(string) $id,
				Attribution::attribute( $normalised, $home ),
				$redacted
			);
		}

		return $out;
	}

	/**
	 * Resolve a registered handle's raw src the same way `WP_Scripts::do_item()`
	 * does: a relative src is joined against `base_url`, unless it already
	 * starts with `content_url` (or is absolute/protocol-relative).
	 *
	 * @param string      $src        Raw registered src.
	 * @param \WP_Scripts $wp_scripts The scripts registry.
	 * @return string
	 */
	private static function resolve_registry_src( string $src, \WP_Scripts $wp_scripts ): string {
		$content_url = is_string( $wp_scripts->content_url ) ? $wp_scripts->content_url : '';

		if ( ! preg_match( '|^(https?:)?//|', $src )
			&& ! ( '' !== $content_url && 0 === strpos( $src, $content_url ) )
		) {
			return $wp_scripts->base_url . $src;
		}

		return $src;
	}

	/**
	 * Flatten a `WP_Scripts::get_data()` result (a string for `data`, an
	 * array of code fragments for `before`/`after`) into one body.
	 *
	 * @param mixed $data Raw `get_data()` return.
	 * @return string Trimmed body, or '' when there is nothing executable.
	 */
	private static function inline_body( $data ): string {
		if ( is_array( $data ) ) {
			$data = implode( "\n", array_filter( $data, 'is_string' ) );
		}

		if ( ! is_string( $data ) ) {
			return '';
		}

		return trim( $data );
	}

	/**
	 * Build a sighting for a script whose src `Url_Normaliser::normalise()`
	 * could not parse as an http(s) URL. It has no src to fetch or match a
	 * provider on, so none is stored: the row is keyed on the raw text and
	 * shows a short redacted copy of it, and the integrity check - which
	 * only ever reads `src` - never fetches it.
	 *
	 * @param string        $raw_src  The src exactly as given.
	 * @param string        $kind     `script`|`module`|`modulepreload`|`importmap`.
	 * @param string|null   $handle   WP handle / module id / specifier, if known.
	 * @param array<string> $redacted Query params to redact for display.
	 * @return array<string,mixed>
	 */
	private static function sighting_from_unparsed( string $raw_src, string $kind, ?string $handle, array $redacted ): array {
		return array(
			'script_key'         => Url_Normaliser::unparsed_key( $raw_src ),
			'kind'               => $kind,
			'src'                => null,
			'src_host'           => null,
			'src_display'        => Url_Normaliser::unparsed_display( $raw_src, $redacted ),
			'inline_fingerprint' => null,
			'inline_preview'     => null,
			'handle'             => $handle,
			'attribution'        => Attribution::UNPARSED,
		);
	}

	/**
	 * Build a sighting for a script with a src.
	 *
	 * @param string        $normalised  Normalised absolute src.
	 * @param string        $kind        `script`|`module`|`modulepreload`|`importmap`.
	 * @param string|null   $handle      WP handle / module id, if known.
	 * @param string        $attribution From `Attribution::attribute()`.
	 * @param array<string> $redacted    Query params to redact for display.
	 * @return array<string,mixed>
	 */
	private static function sighting_from_src( string $normalised, string $kind, ?string $handle, string $attribution, array $redacted ): array {
		return array(
			'script_key'         => Url_Normaliser::script_key( $normalised, null ),
			'kind'               => $kind,
			'src'                => $normalised,
			'src_host'           => Url_Normaliser::host( $normalised ),
			'src_display'        => Url_Normaliser::display( $normalised, $redacted ),
			'inline_fingerprint' => null,
			'inline_preview'     => null,
			'handle'             => $handle,
			'attribution'        => $attribution,
		);
	}

	/**
	 * Build a sighting for an inline script.
	 *
	 * A block WordPress printed for a registered handle is keyed on that
	 * handle and position, so the same block keeps one row as its content
	 * changes and both capture tiers converge on it. A block nobody
	 * registered has no handle to key on, so its identity stays its content
	 * fingerprint.
	 *
	 * @param string      $body     Inline script body.
	 * @param string      $kind     `script`|`module`.
	 * @param string|null $handle   Owning WP handle, if any.
	 * @param string|null $owner    Owning handle's attribution, if known.
	 * @param string      $home     Site home URL.
	 * @param string|null $position `data`|`before`|`after` when WordPress
	 *                              printed this block for `$handle`, else null.
	 * @return array<string,mixed>
	 */
	private static function sighting_from_inline( string $body, string $kind, ?string $handle, ?string $owner, string $home, ?string $position = null ): array {
		// Full mode parses the rendered HTML, where the collector's localized
		// config is just another anonymous inline script - there is no handle
		// left to skip it by. Redact the CURRENT token out of the body first,
		// before the preview is cut from it: preview() keeps only the first
		// 120 characters, so a str_replace on the preview would miss a token
		// that had been truncated mid-secret.
		$token = (string) get_option( Installer::TOKEN_OPTION, '' );

		if ( '' !== $token ) {
			$body = str_replace( $token, '[redacted]', $body );
		}

		// The str_replace above only catches the token that is current *now*.
		// A full-page cache can serve a checkout page rendered before the last
		// rotation, so its collector config still carries an OLD token - dead,
		// but still a secret-shaped string that must not land in the evidence
		// table an assessor reads. That block is identifiable by the
		// collector's own config variable name regardless of which token it
		// carries, so blanket-redact it before it is previewed. The fingerprint
		// is computed on the token-scrubbed body and is unaffected either way:
		// the token is a literal naming no location, which normalise()
		// collapses.
		$fingerprint = Inline_Fingerprint::fingerprint( $body );

		$keyed_on_handle = null !== $handle && '' !== $handle && null !== $position;

		return array(
			'script_key'                => $keyed_on_handle
				? Url_Normaliser::inline_key( (string) $handle, (string) $position )
				: Url_Normaliser::script_key( null, $fingerprint ),
			'kind'                      => $kind,
			'src'                       => null,
			'src_host'                  => null,
			'src_display'               => null,
			'inline_fingerprint'        => $fingerprint,
			// Read only by the store, to recognise a row fingerprinted by an
			// older release; see `Script_Store::upsert_sighting()`.
			'inline_legacy_fingerprint' => Inline_Fingerprint::legacy_fingerprint( $body ),
			// Read only by `dedupe_by_key()`, which removes it.
			'inline_raw_hash'           => Inline_Fingerprint::raw_hash( $body ),
			'inline_preview'            => Inline_Fingerprint::preview( self::scrub_collector_config( $body ) ),
			'handle'                    => $handle,
			'attribution'               => Attribution::attribute( null, $home, $owner ),
		);
	}

	/**
	 * Blanket-redact the collector's own localized config block so no token -
	 * current or a stale one surviving in a cached page - can be previewed
	 * into `dcg_scripts`. The block is detected by the config variable name
	 * (`Collector::CONFIG_OBJECT`), which is present whichever token it holds,
	 * so this catches the token the current-value `str_replace` in
	 * `sighting_from_inline()` cannot. A body that is not the collector config
	 * passes through untouched.
	 *
	 * @param string $body Inline body, already scrubbed of the current token.
	 * @return string The body, or a fixed placeholder if it is the collector config.
	 */
	private static function scrub_collector_config( string $body ): string {
		if ( false !== strpos( $body, Collector::CONFIG_OBJECT ) ) {
			return '[dragon-checkout-guard collector configuration redacted]';
		}

		return $body;
	}

	/**
	 * Flush deferred writes, parse the buffered copy in full mode, observe
	 * headers, and record the outcome. Never rethrows.
	 */
	public function finish(): void {
		if ( $this->finished || null === $this->page_key ) {
			return;
		}

		$this->finished = true;

		$key    = $this->page_key;
		$counts = array(
			'registry'            => 0,
			'html'                => 0,
			// Scripts, not sightings: a script the registry and the markup
			// both show is one script, and adding the two tiers together
			// would report a captured page as having twice as many scripts
			// on it as it has.
			'distinct'            => 0,
			'new'                 => 0,
			// Inline blocks whose content changed since the last sighting.
			// Counted per run, unlike the registry's cumulative `changed`
			// flag, so the check record can say what THIS check found.
			'fingerprint_changed' => 0,
		);

		// Script keys seen this run, used as a set.
		$distinct = array();

		// Ids of the scripts recorded this run, used as a set.
		$ids = array();

		try {
			$this->flush_own_buffer();

			if ( ! $this->response_is_ok() ) {
				// Not the page we meant to inventory - a redirect, a 404, an
				// error. Recording it would attribute someone else's scripts
				// and headers to this page key. Passive mode gives its
				// rate-limit slot back so the next real pageview is captured
				// rather than suppressed for the whole interval.
				if ( 'passive' === $this->mode ) {
					delete_transient( self::PASSIVE_TRANSIENT_PREFIX . $key );
				}

				return;
			}

			// The login form WooCommerce shows in place of a page that needs
			// a signed-in customer is not that page. Nothing from it - its
			// scripts, inline blocks or headers - belongs to this page key,
			// and a scan reports the page as needing a login, not read.
			if ( $this->answered_with_login( $key ) ) {
				if ( 'passive' === $this->mode ) {
					delete_transient( self::PASSIVE_TRANSIENT_PREFIX . $key );
				}

				return;
			}

			foreach ( $this->pending as $sighting ) {
				$result = Script_Store::upsert_sighting( $sighting, $key, 'registry' );

				// Id 0 means the store recorded nothing. Counting it would
				// put a script in the scan summary and the 11.6.1 check
				// record that is not in the inventory behind them.
				if ( (int) $result['id'] < 1 ) {
					$this->error = $this->error ?? __( 'A script seen on the page could not be recorded.', 'dragon-checkout-guard' );
					continue;
				}

				++$counts['registry'];
				$distinct[ (string) ( $sighting['script_key'] ?? '' ) ] = true;
				$ids[ (int) $result['id'] ]                             = true;

				if ( ! empty( $result['is_new'] ) ) {
					++$counts['new'];
				}

				if ( ! empty( $result['fingerprint_changed'] ) ) {
					++$counts['fingerprint_changed'];
				}

				// The plugin's own collector row is inserted as authorised
				// and self-authorises with an audit write. A refused write
				// leaves the row standing as authorised with nothing
				// evidencing it, which is exactly the kind of gap this
				// plugin exists to make visible.
				if ( Collector::HANDLE === (string) ( $sighting['handle'] ?? '' )
					&& ! empty( $result['is_new'] )
					&& false === $result['self_authorised']
				) {
					$this->error = $this->error ?? __( 'The collector\'s own authorisation record could not be written.', 'dragon-checkout-guard' );
				}
			}

			if ( 'full' === $this->mode && ! $this->too_large && '' !== $this->copy ) {
				$this->exclude_customize_support( $key );

				$html                           = self::ingest_html( $key, $this->copy, self::request_url(), array_keys( $this->excluded_keys ), $this->excluded_inline );
				$counts['html']                 = $html['scripts'];
				$counts['new']                 += $html['new'];
				$counts['fingerprint_changed'] += $html['fingerprint_changed'];

				if ( $html['failed'] > 0 ) {
					$this->error = $this->error ?? __( 'A script seen on the page could not be recorded.', 'dragon-checkout-guard' );
				}

				// Everything was recorded, so this is not a failure, but the
				// parse had to fall back to a raw scan and may over-report.
				if ( ! empty( $html['warnings'] ) ) {
					$counts['warnings'] = $html['warnings'];
				}

				foreach ( $html['keys'] as $html_key ) {
					$distinct[ $html_key ] = true;
				}

				foreach ( $html['ids'] as $html_id ) {
					$ids[ $html_id ] = true;
				}
			}

			$counts['distinct'] = count( $distinct );

			$this->observe_headers( $key );

			Events::record(
				'scan_run',
				null,
				array(
					'page_key'  => $key,
					'mode'      => $this->mode,
					'counts'    => $counts,
					'too_large' => $this->too_large,
				)
			);

			$capture = array(
				'mode'      => $this->mode,
				'counts'    => $counts,
				'too_large' => $this->too_large,
				'time'      => current_time( 'mysql', true ),
				'token'     => $this->token_hash,
			);

			// The scan that requested this page compares the scripts its
			// own read recorded with its previous read of the page, so a
			// complete full-mode capture keeps their ids. A shopper's
			// passive capture, or one that could not record every script,
			// keeps none.
			if ( 'full' === $this->mode && null === $this->error ) {
				$capture['ids'] = array_keys( $ids );
				sort( $capture['ids'] );
			}

			update_option( self::LAST_CAPTURE_OPTION_PREFIX . $key, $capture, false );

			if ( null !== $this->error ) {
				$this->fail( $key, $this->error );
			}
		} catch ( \Throwable $e ) {
			$this->fail( $key, $e->getMessage() );
		}
	}

	/**
	 * Parse a captured page body and record every executable script,
	 * modulepreload and importmap entry it contains as an `html` sighting.
	 *
	 * Shared by full mode's own shutdown pass and by `Scanner`'s fallback
	 * for a loopback response that came back without the marker (i.e. was
	 * served by a cache in front of PHP).
	 *
	 * @param string      $page_key Page key.
	 * @param string      $html     Raw page body.
	 * @param string|null $page_url URL the body was served at, for resolving
	 *                              relative script URLs; null means the home URL.
	 * @param array<int,string> $excluded_keys Script keys to leave out: the
	 *                              admin-only scripts the registry tier skipped.
	 * @param array<string,array<int,string>> $excluded_inline Inline blocks of
	 *                              those scripts, `inline_key()` => the exact
	 *                              bodies WordPress prints for each; see
	 *                              `sightings_from_html()`.
	 * @return array{scripts:int,new:int,fingerprint_changed:int,failed:int,keys:array<int,string>,ids:array<int,int>}
	 *         `keys` are the script keys this parse recorded, so a caller that
	 *         also recorded registry sightings can count the distinct scripts
	 *         behind both tiers rather than adding the two totals together;
	 *         `ids` are the ids of the scripts it recorded.
	 *         `failed` counts the sightings the store recorded nothing for,
	 *         which are in none of the other numbers. `warnings`, present only
	 *         when non-empty, carries the parser's warning codes (e.g.
	 *         'incomplete_parse').
	 */
	public static function ingest_html( string $page_key, string $html, ?string $page_url = null, array $excluded_keys = array(), array $excluded_inline = array() ): array {
		$counts = array(
			'scripts'             => 0,
			'new'                 => 0,
			'fingerprint_changed' => 0,
			'failed'              => 0,
			'keys'                => array(),
			'ids'                 => array(),
		);

		$sightings = self::sightings_from_html( $page_key, $html, $page_url, $excluded_inline );

		if ( array() !== self::$parse_warnings ) {
			$counts['warnings'] = self::$parse_warnings;
		}

		foreach ( $sightings as $sighting ) {
			if ( in_array( (string) ( $sighting['script_key'] ?? '' ), $excluded_keys, true ) ) {
				continue;
			}

			$result = Script_Store::upsert_sighting( $sighting, $page_key, 'html' );

			// Id 0 means the store recorded nothing, so this sighting is on
			// no record and counts towards none of the totals.
			if ( (int) $result['id'] < 1 ) {
				++$counts['failed'];
				continue;
			}

			++$counts['scripts'];
			$counts['keys'][] = (string) ( $sighting['script_key'] ?? '' );
			$counts['ids'][]  = (int) $result['id'];

			if ( ! empty( $result['is_new'] ) ) {
				++$counts['new'];
			}

			if ( ! empty( $result['fingerprint_changed'] ) ) {
				++$counts['fingerprint_changed'];
			}
		}

		return $counts;
	}

	/**
	 * The sightings a captured page body yields: every executable script,
	 * modulepreload and importmap entry it contains. Write-free - it parses
	 * and builds, reading the registry, settings and the home URL but
	 * storing nothing - so what identity each script is given can be
	 * asserted without a database.
	 *
	 * A relative src, modulepreload or importmap URL resolves against the
	 * page's first `<base href>` (itself resolved against `$page_url`) when
	 * the element comes after it, or against `$page_url` otherwise - what
	 * the browser does. Only a `<base>` a browser honours counts - never
	 * one in `<template>` content, in `<noscript>` (text while scripting is
	 * on), or an SVG/MathML one (see `Html_Parser::parse()`).
	 *
	 * @param string      $page_key Page key the sightings belong to. Not used in
	 *                              building them; kept so this and `ingest_html()`
	 *                              take the same arguments.
	 * @param string      $html     Raw page body.
	 * @param string|null $page_url URL the body was served at; null means the home URL.
	 * @param array<string,array<int,string>> $excluded_inline Admin-only handles' inline
	 *                              blocks to leave out, `inline_key()` => the exact
	 *                              bodies WordPress prints for each. A block printed
	 *                              under one of those ids with any other body is not
	 *                              WordPress's: it is recorded, keyed on its content.
	 * @return array<int,array<string,mixed>> Sighting arrays for `Script_Store::upsert_sighting()`.
	 */
	public static function sightings_from_html( string $page_key, string $html, ?string $page_url = null, array $excluded_inline = array() ): array {
		unset( $page_key );

		$parsed = Html_Parser::parse( $html );

		self::$parse_warnings = isset( $parsed['warnings'] ) && is_array( $parsed['warnings'] ) ? array_values( $parsed['warnings'] ) : array();

		$home     = home_url( '/' );
		$redacted = Settings::redacted_params();

		// Each element resolves against the `<base href>` in effect where it
		// sits: one before the first `<base>` was fetched against the page
		// URL, as a browser does.
		$bases   = array();
		$base_of = static function ( $href ) use ( &$bases, $page_url, $home ): string {
			$index = null === $href ? '' : (string) $href;

			if ( ! isset( $bases[ $index ] ) ) {
				$bases[ $index ] = self::document_base( $page_url, null === $href ? null : (string) $href, $home );
			}

			return $bases[ $index ];
		};

		$sightings = array();

		foreach ( $parsed['scripts'] as $script ) {
			$kind = ( isset( $script['kind'] ) && '' !== $script['kind'] ) ? (string) $script['kind'] : 'script';

			if ( isset( $script['src'] ) && is_string( $script['src'] ) && '' !== $script['src'] ) {
				$normalised = Url_Normaliser::normalise( $script['src'], $home, $base_of( $script['base'] ?? null ) );

				// A src no parser could agree on is still a script the
				// browser may have run (a `data:` URI always is), so it is
				// recorded under its raw text rather than skipped.
				if ( null === $normalised ) {
					if ( '' !== trim( $script['src'] ) ) {
						$sightings[] = self::sighting_from_unparsed( $script['src'], $kind, null, $redacted );
					}

					continue;
				}

				$sightings[] = self::sighting_from_src(
					$normalised,
					$kind,
					null,
					Attribution::attribute( $normalised, $home ),
					$redacted
				);
				continue;
			}

			$body = isset( $script['inline'] ) && is_string( $script['inline'] ) ? trim( $script['inline'] ) : '';

			if ( '' === $body ) {
				continue;
			}

			// WordPress prints a registered handle's own blocks with
			// `id="{handle}-js-extra|before|after|translations"` (`extra`
			// being the `data` position), which is the only thing in the
			// rendered markup that ties a block back to the handle the
			// registry tier keys it on. Anything else is a block nobody
			// registered.
			$element_id = isset( $script['id'] ) && is_string( $script['id'] ) ? $script['id'] : '';
			$handle     = null;
			$position   = null;
			$owner      = null;
			$matches    = array();

			if ( '' !== $element_id && 1 === preg_match( '/^(.+)-js-(extra|before|after|translations)$/', $element_id, $matches ) ) {
				$handle   = $matches[1];
				$position = 'extra' === $matches[2] ? 'data' : $matches[2];
				$owner    = self::registry_attribution( $handle, $home );
			}

			// The plugin's own config row belongs to the registry tier, which
			// page output cannot write to; the handle here comes from an
			// element id, which it can. The plugin's own block is therefore
			// dropped (the registry already recorded it, from a fixed body) -
			// but only when it really is the plugin's own, decided against
			// the registry's copy of it by `is_own_collector_config()` and
			// never against anything the page says about itself. Everything
			// else printing that id loses the handle and is recorded as the
			// anonymous inline script it is - keyed on its own content, so it
			// can neither hide behind the collector's authorised row nor show
			// up as drift on it.
			if ( Collector::HANDLE === $handle ) {
				if ( self::is_own_collector_config( $body ) ) {
					continue;
				}

				$handle   = null;
				$position = null;
				$owner    = null;
			}

			// An admin-only handle's block is left out only when it is
			// exactly what WordPress prints for it. The id is page markup:
			// `<script id="admin-bar-js-after">` injected into a checkout
			// would otherwise vanish from "Open & capture". Anything else
			// wearing the id loses the handle, as with the collector above,
			// so it is not credited to the handle's owner either.
			if ( null !== $handle && null !== $position ) {
				$inline_key = Url_Normaliser::inline_key( $handle, $position );

				if ( isset( $excluded_inline[ $inline_key ] ) ) {
					if ( self::is_rendering_of( $body, (array) $excluded_inline[ $inline_key ] ) ) {
						continue;
					}

					$handle   = null;
					$position = null;
					$owner    = null;
				}
			}

			$sightings[] = self::sighting_from_inline( $body, $kind, $handle, $owner, $home, $position );
		}

		foreach ( $parsed['modulepreloads'] as $index => $href ) {
			$normalised = Url_Normaliser::normalise( (string) $href, $home, $base_of( $parsed['modulepreload_bases'][ $index ] ?? null ) );

			if ( null !== $normalised ) {
				$sightings[] = self::sighting_from_src(
					$normalised,
					'modulepreload',
					null,
					Attribution::attribute( $normalised, $home ),
					$redacted
				);
			} elseif ( '' !== trim( (string) $href ) ) {
				$sightings[] = self::sighting_from_unparsed( (string) $href, 'modulepreload', null, $redacted );
			}
		}

		foreach ( $parsed['importmap']['imports'] as $specifier => $mapped ) {
			// An importmap is attacker-influenceable JSON: a nested array or
			// object here would raise a conversion error inside a shutdown
			// handler, so anything that isn't a plain string is dropped.
			if ( ! is_string( $mapped ) ) {
				continue;
			}

			$normalised = Url_Normaliser::normalise( $mapped, $home, $base_of( $parsed['importmap_base'] ?? null ) );

			if ( null !== $normalised ) {
				$sightings[] = self::sighting_from_src(
					$normalised,
					'importmap',
					(string) $specifier,
					Attribution::attribute( $normalised, $home ),
					$redacted
				);
			} elseif ( '' !== trim( $mapped ) ) {
				$sightings[] = self::sighting_from_unparsed( $mapped, 'importmap', (string) $specifier, $redacted );
			}
		}

		// One page element per script, not one row bump per element. Two
		// blocks can share an id - a concat or cache plugin duplicating one,
		// or a third-party block hardcoding an id that collides with a real
		// handle's - and upserting both would store one body's fingerprint
		// and then flag the other as drift, writing a pair of `changed`
		// events on every capture forever.
		return self::dedupe_by_key( $sightings, $home );
	}

	/**
	 * Whether an inline body printed under the collector's element id is the
	 * plugin's own configuration block.
	 *
	 * Decided by comparing it with what the registry prints for that block,
	 * byte for byte, and never by anything the body says about itself. The
	 * element id and the config variable name are both in the source of
	 * every page the plugin protects, so any test on page content is a test
	 * an injected script can pass simply by copying what it can already see
	 * - and passing it would mean never being inventoried at all.
	 *
	 * Exactly, rather than on a normalised fingerprint. A fingerprint
	 * collapses string literals, which is right for spotting the same script
	 * across requests but wrong here: it cannot tell the real block from one
	 * with the endpoint swapped for an attacker's, nor from one whose
	 * "string" is a backtick template literal, where everything inside
	 * `${...}` runs. Both wear the block's exact shape, and both would have
	 * been dropped. Any comparison loose enough to forgive a rotated token is
	 * loose enough to forgive those.
	 *
	 * The cost is that the only body dropped is the one this request's
	 * registry is printing right now. A cached page carrying the token from
	 * before the last rotation, a page a full-page cache served with no
	 * WordPress request behind it, and the scanner's re-ingest of a response
	 * body (`Scanner::scan_key()`, which parses without a front-end registry)
	 * all record the plugin's own config block as an unreviewed inline
	 * script instead. An extra row to review is a much smaller price than a
	 * hole any injected script could climb through by printing the
	 * collector's id.
	 *
	 * @param string $body Inline body from the parsed markup.
	 * @return bool
	 */
	private static function is_own_collector_config( string $body ): bool {
		global $wp_scripts;

		if ( ! $wp_scripts instanceof \WP_Scripts ) {
			return false;
		}

		// The printed block is `wp_json_encode()` output assigned to a var,
		// and that encoder never emits a backtick. One here means a template
		// literal, which executes what is inside `${...}`, so this is not
		// our block whatever else it looks like.
		if ( false !== strpos( $body, '`' ) ) {
			return false;
		}

		$parsed = self::without_cdata_wrapper( $body );

		foreach ( self::own_collector_renderings( $wp_scripts ) as $rendering ) {
			if ( hash_equals( $rendering, $parsed ) ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * The exact bodies WordPress prints for the collector's own config
	 * block, as strings to match a parsed block against.
	 *
	 * Two, because core prints the block two ways and both are ours:
	 * `print_extra_script()` returns what it actually writes into the page,
	 * which since WP 6.7 ends with a `//# sourceURL=` comment naming the
	 * handle (and omits it while script concatenation is on), and
	 * `get_data()` returns the block alone, which is what lands in the page
	 * when concatenation is on and what older cores printed. Each is
	 * compared byte for byte, so offering both loosens nothing: they are two
	 * exact renderings of the same registered block, not a pattern.
	 *
	 * @param \WP_Scripts $wp_scripts The script registry.
	 * @return array<int,string> Non-empty exact bodies, in no particular order.
	 */
	private static function own_collector_renderings( \WP_Scripts $wp_scripts ): array {
		$renderings = array();

		if ( method_exists( $wp_scripts, 'print_extra_script' ) ) {
			try {
				$printed = $wp_scripts->print_extra_script( Collector::HANDLE, false );
			} catch ( \Throwable $e ) {
				$printed = null;
			}

			if ( is_string( $printed ) ) {
				$renderings[] = trim( $printed );
			}
		}

		$renderings[] = self::inline_body( $wp_scripts->get_data( Collector::HANDLE, 'data' ) );

		return array_values( array_filter( array_unique( $renderings ) ) );
	}

	/**
	 * A printed inline block with WordPress's CDATA comment wrapper removed.
	 *
	 * `WP_Scripts::print_extra_script()` wraps a localized block in
	 * `/* <![CDATA[ * /` ... `/* ]]> * /` before printing it. That wrapper
	 * belongs to the printer, not to the block, so it is taken off before
	 * the block is compared with the registry's copy - which has never seen
	 * it. Only the wrapper and surrounding whitespace go: everything between
	 * them is left exactly as the page printed it.
	 *
	 * @param string $body Inline body from the parsed markup.
	 * @return string
	 */
	private static function without_cdata_wrapper( string $body ): string {
		$stripped = preg_replace(
			array( '#^\s*/\*\s*<!\[CDATA\[\s*\*/#', '#/\*\s*\]\]>\s*\*/\s*$#' ),
			'',
			$body
		);

		// A PCRE failure must not silently turn the body into something else:
		// the original is compared instead, which at worst misses a match and
		// records a row for review.
		return trim( null === $stripped ? $body : $stripped );
	}

	/**
	 * Collapse sightings that share a `script_key`, first occurrence wins -
	 * except for a second, different body under a handle-keyed block's id.
	 *
	 * WordPress prints one block per handle and position, so a second
	 * `<script id="wc-checkout-js-extra">` with another body is not
	 * WordPress's: dropping it would leave a script running on the payment
	 * page that is never inventoried. It loses the handle and is recorded
	 * on its own content, as an anonymous inline block, the same way a
	 * block wearing the collector's or an admin-only handle's id is. Only a
	 * byte-identical copy (a concat or cache plugin repeating the block) is
	 * merged.
	 *
	 * @param array<int,array<string,mixed>> $sightings Sightings to filter.
	 * @param string                         $home      Site home URL.
	 * @return array<int,array<string,mixed>>
	 */
	private static function dedupe_by_key( array $sightings, string $home = '' ): array {
		$seen = array();
		$out  = array();

		foreach ( $sightings as $sighting ) {
			$key = (string) ( $sighting['script_key'] ?? '' );
			$raw = isset( $sighting['inline_raw_hash'] ) ? (string) $sighting['inline_raw_hash'] : '';

			unset( $sighting['inline_raw_hash'] );

			if ( isset( $seen[ $key ] ) ) {
				$fingerprint  = isset( $sighting['inline_fingerprint'] ) ? (string) $sighting['inline_fingerprint'] : '';
				$content_key  = Url_Normaliser::script_key( null, $fingerprint );
				$handle_keyed = '' !== $fingerprint && $key !== $content_key;

				if ( ! $handle_keyed || '' === $raw || $seen[ $key ] === $raw ) {
					continue;
				}

				$sighting['script_key']  = $content_key;
				$sighting['handle']      = null;
				$sighting['attribution'] = Attribution::attribute( null, $home );
				$key                     = $content_key;

				if ( isset( $seen[ $key ] ) ) {
					continue;
				}
			}

			$seen[ $key ] = $raw;
			$out[]        = $sighting;
		}

		return $out;
	}

	/**
	 * The attribution of a handle's registered src, for an inline block
	 * printed under that handle. Falls back to null when the registry is
	 * not loaded or the handle has no usable src - `sighting_from_inline()`
	 * then attributes the block as plain `inline`.
	 *
	 * @param string $handle Script handle.
	 * @param string $home   Site home URL.
	 * @return string|null
	 */
	private static function registry_attribution( string $handle, string $home ): ?string {
		global $wp_scripts;

		if ( ! $wp_scripts instanceof \WP_Scripts ) {
			return null;
		}

		$registered = $wp_scripts->registered[ $handle ] ?? null;
		$raw_src    = ( $registered && is_string( $registered->src ) ) ? $registered->src : '';

		if ( '' === $raw_src ) {
			return null;
		}

		$normalised = Url_Normaliser::normalise( self::resolve_registry_src( $raw_src, $wp_scripts ), $home );

		return null === $normalised ? null : Attribution::attribute( $normalised, $home );
	}

	/**
	 * Record this request's monitored response headers, where this request
	 * is the only view of them there is.
	 *
	 * `headers_list()` holds only the headers PHP set. Whatever the web
	 * server, a proxy or a CDN adds or rewrites - HSTS and CSP very often -
	 * is not in it, so it is not what a shopper's browser receives. Every
	 * page a scan can fetch therefore gets its header evidence from the
	 * scan's own untouched HTTP response (`Scanner::observe_probe_headers()`)
	 * and nothing is recorded here: two sources that disagree about a
	 * server-set header would flip it between "present" and "removed" on
	 * every scan and every pageview.
	 *
	 * A page the last scan could not reach is the exception: the order-pay
	 * page (it needs an order), or a checkout WooCommerce redirected away
	 * because the scan had no product for its in-memory cart. There a shopper's pageview is
	 * the only view available, so it is used - but a header missing from
	 * `headers_list()` is carried forward at its stored value rather than
	 * read as removed, since its absence proves nothing. Only a logged-out
	 * pageview counts: a logged-in one carries WordPress's own `no-store`
	 * cache-control, which is not what shoppers receive. Full mode (an
	 * administrator's "Open & capture") is logged in by definition and
	 * sets two of these headers itself.
	 *
	 * @param string $key Page key.
	 */
	private function observe_headers( string $key ): void {
		if ( 'passive' !== $this->mode || is_user_logged_in() || self::scan_reaches( $key ) ) {
			return;
		}

		$source   = $this->header_source ?? 'headers_list';
		$existing = Headers::for_page( $key );
		$current  = Headers::fill_absent( Headers::extract( (array) call_user_func( $source ) ), $existing );

		$this->note_header_write( Headers::observe( $key, $current, array(), $existing ) );
	}

	/**
	 * The URL a page's relative script URLs resolve against: its first
	 * `<base href>` resolved against the page URL, else the page URL, else
	 * the home URL.
	 *
	 * @param string|null $page_url  URL the page was served at.
	 * @param string|null $base_href The page's first `<base href>`, if any.
	 * @param string      $home      Home URL.
	 * @return string
	 */
	private static function document_base( ?string $page_url, ?string $base_href, string $home ): string {
		$document = null !== $page_url && '' !== trim( $page_url ) ? Url_Normaliser::normalise( $page_url, $home ) : null;
		$document = $document ?? $home;

		if ( null !== $base_href && '' !== trim( $base_href ) ) {
			$resolved = Url_Normaliser::normalise( $base_href, $home, $document );

			if ( null !== $resolved ) {
				return $resolved;
			}
		}

		return $document;
	}

	/**
	 * The URL this request was served at, for resolving the page's relative
	 * script URLs: the home URL's scheme, host and port, followed by the
	 * request path and query. Null outside a web request.
	 *
	 * The request line is never read as a URL on its own: a request for
	 * `//js.stripe.com/?page_id=5` is a path on this site, and read alone it
	 * would resolve every relative src on the page against js.stripe.com.
	 * The Host header is not used either - it is whatever the client sent.
	 *
	 * @return string|null
	 */
	private static function request_url(): ?string {
		if ( ! isset( $_SERVER['REQUEST_URI'] ) ) {
			return null;
		}

		$uri    = esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ) );
		$origin = Url_Normaliser::origin( home_url( '/' ) );

		if ( '' === $uri || '/' !== $uri[0] || null === $origin ) {
			return null;
		}

		return $origin . $uri;
	}

	/**
	 * Whether the last scan fetched this page itself, and so recorded its
	 * headers from the response a browser gets.
	 *
	 * @param string $key Page key.
	 * @return bool
	 */
	private static function scan_reaches( string $key ): bool {
		$summary = get_option( Scanner::LAST_SCAN_OPTION, array() );
		$status  = is_array( $summary ) && isset( $summary['keys'][ $key ]['status'] ) ? (string) $summary['keys'][ $key ]['status'] : '';

		return in_array( $status, array( 'captured', 'parsed' ), true );
	}

	/**
	 * Record a refused header write as this capture's error, so `finish()`
	 * reports it instead of the capture finishing as though the page's
	 * header evidence had been stored. First error wins: the first thing
	 * that went wrong is the one worth chasing.
	 *
	 * @param bool $written What `Headers::observe()` returned.
	 */
	private function note_header_write( bool $written ): void {
		if ( ! $written ) {
			$this->error = $this->error ?? __( 'Response headers could not be recorded.', 'dragon-checkout-guard' );
		}
	}

	/**
	 * Whether this response is the login form in place of the page.
	 *
	 * Full mode holds a copy of the body and asks the scanner's own test of
	 * it, so the capture and the scan agree. Without a copy (passive mode,
	 * or a copy that could not be kept) the answer comes from the request:
	 * WooCommerce answers Add Payment Method with the login form for every
	 * logged-out visitor, and Checkout too when the store requires an
	 * account to buy.
	 *
	 * @param string $key Page key.
	 * @return bool
	 */
	private function answered_with_login( string $key ): bool {
		if ( 'full' === $this->mode && ! $this->too_large && '' !== $this->copy ) {
			return Scanner::answered_with_login( $key, $this->copy );
		}

		$requires_account = 'checkout' === $key && (bool) call_user_func( $this->account_source ?? array( self::class, 'checkout_requires_account' ) );

		return self::needs_login( $key, is_user_logged_in(), $requires_account );
	}

	/**
	 * Whether a page is always answered with the login form for a visitor
	 * in this state, so a response to them is never the page. Pure.
	 *
	 * @param string $key                       Page key.
	 * @param bool   $logged_in                 Whether the visitor is signed in.
	 * @param bool   $checkout_requires_account Whether the store requires an account to check out.
	 * @return bool
	 */
	public static function needs_login( string $key, bool $logged_in, bool $checkout_requires_account = false ): bool {
		if ( $logged_in ) {
			return false;
		}

		return 'add_payment_method' === $key || ( 'checkout' === $key && $checkout_requires_account );
	}

	/**
	 * Whether WooCommerce shows a logged-out visitor a login prompt instead
	 * of Checkout: an account is required and cannot be created on the
	 * checkout page itself (WooCommerce's own test in its checkout
	 * shortcode). False without WooCommerce.
	 *
	 * @return bool
	 */
	public static function checkout_requires_account(): bool {
		if ( ! function_exists( 'WC' ) ) {
			return false;
		}

		$checkout = WC()->checkout();

		if ( ! is_object( $checkout ) || ! method_exists( $checkout, 'is_registration_required' ) || ! method_exists( $checkout, 'is_registration_enabled' ) ) {
			return false;
		}

		return (bool) $checkout->is_registration_required() && ! $checkout->is_registration_enabled();
	}

	/**
	 * Whether this request is still going to answer 200.
	 *
	 * A page can be in scope at `template_redirect` and still end up a
	 * redirect or an error by the time output finishes - anything that
	 * happens after our hook runs. `http_response_code()` is unavailable
	 * (returns false) outside a web request, which is treated as OK: the
	 * only callers there are tests and WP-CLI, which never arm capture.
	 *
	 * @return bool
	 */
	private function response_is_ok(): bool {
		$status = http_response_code();

		return ! is_int( $status ) || 200 === $status;
	}

	/**
	 * Belt-and-braces: end our own output buffer if it somehow survived
	 * core's `wp_ob_end_flush_all()` at `shutdown` priority 1. Normally a
	 * no-op, because by then `ob_get_level()` is already 0.
	 */
	private function flush_own_buffer(): void {
		if ( 'full' !== $this->mode || $this->ob_level < 1 ) {
			return;
		}

		$guard = 0;

		while ( ob_get_level() >= $this->ob_level && $guard < 50 ) {
			// phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- A buffer opened by other code may be non-removable; a notice here would be printed into the response we are trying to protect.
			if ( ! @ob_end_flush() ) {
				break;
			}

			++$guard;
		}
	}

	/**
	 * Record a capture failure. Swallows its own errors: this is the last
	 * line of defence and must never propagate.
	 *
	 * @param string $key     Page key.
	 * @param string $message Failure detail.
	 */
	private function fail( string $key, string $message ): void {
		try {
			Events::record(
				'scan_failed',
				null,
				array(
					'page_key' => $key,
					'mode'     => $this->mode,
					'message'  => $message,
				)
			);

			/**
			 * Fires when a capture or scan of a page fails. Extension hook
			 * for add-ons.
			 *
			 * @param string $key     Page key.
			 * @param string $message Failure detail.
			 */
			do_action( 'dragoncheckoutguard_scan_failed', $key, $message );
		} catch ( \Throwable $e ) {
			return;
		}
	}
}
