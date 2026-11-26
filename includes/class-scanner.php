<?php
/**
 * On-demand and scheduled scans of every in-scope page.
 *
 * @package DragonCheckoutGuard
 */

namespace DragonCheckoutGuard;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * A scan loops back over each enabled page key. The loopback request itself
 * carries a capture token, so the *serving* request records the page's
 * scripts through `Server_Capture`'s full mode and leaves the marker comment
 * behind. When the marker comes back the scanner simply reads the counts
 * that request wrote to its `dragoncheckoutguard_last_capture_<key>` option;
 * when it doesn't - a full-page cache answered in front of PHP - the scanner
 * parses the returned body itself and observes the response's headers, so a
 * cached site still gets an inventory.
 */
class Scanner {

	/**
	 * Option holding live progress, polled by the admin UI.
	 */
	const PROGRESS_OPTION = 'dragoncheckoutguard_scan_progress';

	/**
	 * Option holding the most recent scan summary.
	 */
	const LAST_SCAN_OPTION = 'dragoncheckoutguard_last_scan';

	/**
	 * Option used as a mutual-exclusion lock around a run.
	 */
	const LOCK_OPTION = 'dragoncheckoutguard_scan_lock';

	/**
	 * Result `code` for a page that answered the logged-out scan with the
	 * login form.
	 */
	const NEEDS_LOGIN_CODE = 'dragoncheckoutguard_needs_login';

	/**
	 * How long a held lock stays believable. Past this it is assumed to
	 * belong to a run that died without releasing it (a fatal, a killed
	 * worker) and is taken over.
	 *
	 * It has to exceed the worst-case run: one loopback per enabled page
	 * plus the integrity pass, which is itself capped at
	 * `Integrity::REFRESH_MAX_SECONDS`. At the old 300 a slow site's own
	 * scan looked abandoned to the next trigger, which then started a
	 * second concurrent run over the same pages.
	 */
	const LOCK_TTL = 900;

	/**
	 * Run a scan.
	 *
	 * @param array<int,string> $keys    Page keys to scan; empty means every enabled key.
	 * @param string            $trigger What started the scan (`manual`, `cron`, …).
	 * @return array{keys:array<string,array<string,mixed>>,started:string,finished:string,trigger:string,status?:string}
	 *         `status` is present **only** on the two paths that scan
	 *         nothing and write nothing: `locked` (another run holds the
	 *         lock) and `nothing` (no requested key is an enabled in-scope
	 *         page). On both, `keys` is empty and neither the progress nor the
	 *         last-scan option was written. A run that actually happened omits
	 *         the key entirely, so a consumer should test
	 *         `( $summary['status'] ?? '' )` rather than treating its absence
	 *         as a failure. A run that happened describes itself only: its
	 *         `keys` are the keys it scanned, and `partial` says whether
	 *         other enabled pages went untouched.
	 */
	public static function run( array $keys = array(), string $trigger = 'manual' ): array {
		/*
		 * A scan is a loopback per page plus the integrity pass, which
		 * outlasts a default max_execution_time on a slow site. Hosts that
		 * forbid this list set_time_limit in `disable_functions`, which
		 * removes it from the function table outright, so function_exists()
		 * is the whole check: no silenced call, and nothing to warn about.
		 */
		if ( function_exists( 'set_time_limit' ) ) {
			set_time_limit( 0 );
		}

		$started = current_time( 'mysql', true );

		if ( ! self::acquire_lock() ) {
			// Another run holds the lock. Return without touching progress or
			// last_scan - overwriting either would make the running scan look
			// like it had finished.
			return array(
				'keys'     => array(),
				'started'  => $started,
				'finished' => $started,
				'trigger'  => $trigger,
				'status'   => 'locked',
			);
		}

		try {
			return self::run_locked( $keys, $trigger, $started );
		} finally {
			self::release_lock();
		}
	}

	/**
	 * The scan itself, with the run lock already held.
	 *
	 * @param array<int,string> $keys    Page keys to scan; empty means every enabled key.
	 * @param string            $trigger What started the scan.
	 * @param string            $started UTC timestamp the run began.
	 * @return array{keys:array<string,array<string,mixed>>,started:string,finished:string,trigger:string,status?:string}
	 *         This run's own results. What is *stored* is those results
	 *         merged over the previous summary (see `merge_summary()`), so
	 *         the admin screens still know about pages this run skipped;
	 *         `partial` is true when the two differ.
	 */
	private static function run_locked( array $keys, string $trigger, string $started ): array {
		$enabled = array_keys( Scope::enabled_keys() );

		if ( empty( $keys ) ) {
			$keys = $enabled;
		} else {
			$keys = array_values( array_intersect( array_map( 'strval', $keys ), $enabled ) );
		}

		if ( empty( $keys ) ) {
			/*
			 * Nothing in scope to scan: either no page is enabled, or every
			 * requested key was filtered out by the intersection above. The
			 * last-scan option is left alone - an empty summary stored over
			 * it would erase the fleet's known state on a single typo'd
			 * `--page=` - and no scan event is recorded, because no scan
			 * happened.
			 *
			 * Progress is still cleared. It has no staleness guard, so a
			 * `running` marker left behind by a run that died mid-scan would
			 * otherwise keep the admin poller spinning; and this path is only
			 * reached with the run lock held, so it can never contradict a
			 * scan that is genuinely in progress.
			 */
			self::progress( $trigger, 0, 0, null, false );

			return array(
				'keys'     => array(),
				'started'  => $started,
				'finished' => $started,
				'trigger'  => $trigger,
				'status'   => 'nothing',
			);
		}

		self::prime_alerts();

		// No completed check before this one: its alert is worded as the
		// site's first check.
		$first_check = array() === get_option( self::LAST_SCAN_OPTION, array() );

		// Page key => ids of the scripts this run's own read recorded, for
		// the alert. Kept out of the summary, which is stored and logged.
		$seen = array();

		$summary = array(
			'keys'     => array(),
			'started'  => $started,
			'finished' => '',
			'trigger'  => $trigger,
		);

		$total = count( $keys );
		$done  = 0;

		self::progress( $trigger, $total, $done, null, true );

		foreach ( $keys as $key ) {
			self::progress( $trigger, $total, $done, $key, true );

			$result       = self::scan_key( $key );
			$seen[ $key ] = isset( $result['ids'] ) && is_array( $result['ids'] ) ? $result['ids'] : null;

			unset( $result['ids'] );

			$summary['keys'][ $key ] = $result;

			++$done;
			self::progress( $trigger, $total, $done, $key, true );
		}

		// Integrity is Task F9; guarded so the scanner works standalone.
		$integrity = array();

		if ( class_exists( __NAMESPACE__ . '\Integrity' ) && method_exists( __NAMESPACE__ . '\Integrity', 'refresh_pending' ) ) {
			try {
				$integrity = Integrity::refresh_pending();
			} catch ( \Throwable $e ) {
				Events::record( 'scan_failed', null, array( 'message' => $e->getMessage() ) );
			}
		}

		$unrecorded = (int) ( $integrity['unrecorded'] ?? 0 );

		if ( $unrecorded > 0 ) {
			/*
			 * The database did not take what the pass learned about these
			 * rows: either a new hash could not be stored (so the row still
			 * holds the old one and the next pass reports the same change
			 * again) or the reason it could not be hashed could not be
			 * stored. Silence here would mean a script changed, or stopped
			 * being checkable, under a broken write and nobody was told.
			 */
			$message = sprintf(
				/* translators: %s: number of integrity results. */
				_n( '%s integrity result could not be recorded.', '%s integrity results could not be recorded.', $unrecorded, 'dragon-checkout-guard' ),
				number_format_i18n( $unrecorded )
			);

			Events::record( 'scan_failed', null, array( 'message' => $message ) );

			/**
			 * This action is documented in includes/class-server-capture.php.
			 * The page key is empty here: the integrity pass walks the whole
			 * registry rather than one page.
			 */
			do_action( 'dragoncheckoutguard_scan_failed', '', $message );
		}

		// Recount `changed` after the integrity pass, which is what sets the
		// content_hash_changed flag in the first place.
		foreach ( $summary['keys'] as $key => $result ) {
			if ( 'skipped' === $result['status'] ) {
				continue;
			}

			$summary['keys'][ $key ]['changed'] = Script_Store::count(
				array(
					'page_key' => $key,
					'changed'  => true,
				)
			);
		}

		/*
		 * Site-wide count of scripts currently flagged as changed. The
		 * per-key `changed` numbers above overlap: one script served on both
		 * the cart and the checkout counts once per page, so summing them
		 * over-reports. This is the number to show a user.
		 */
		$summary['changed_total'] = Script_Store::count( array( 'changed' => true ) );

		/*
		 * Inline blocks whose content changed during THIS run, summed from
		 * the per-key capture counts. Distinct from `changed_total`, which
		 * is the cumulative backlog of scripts still flagged as changed.
		 */
		$fingerprint_changed_total = 0;

		foreach ( $summary['keys'] as $result ) {
			$fingerprint_changed_total += (int) ( $result['fingerprint_changed'] ?? 0 );
		}

		$summary['fingerprint_changed_total'] = $fingerprint_changed_total;

		/*
		 * Monitored headers THIS run found added, removed or changed
		 * against their baseline. Distinct from `Headers::changed_count()`,
		 * the backlog of headers still flagged.
		 */
		$headers_changed_total = 0;

		foreach ( $summary['keys'] as $result ) {
			$headers_changed_total += (int) ( $result['headers_changed'] ?? 0 );
		}

		$summary['headers_changed_total'] = $headers_changed_total;

		$summary['integrity'] = array(
			'checked'     => (int) ( $integrity['checked'] ?? 0 ),
			'changed'     => (int) ( $integrity['changed'] ?? 0 ),
			'skipped'     => (int) ( $integrity['skipped'] ?? 0 ),
			'unrecorded'  => $unrecorded,
			'budget_left' => (int) ( $integrity['budget_left'] ?? 0 ),
		);

		$summary['finished'] = current_time( 'mysql', true );

		/*
		 * The option carries the fleet-wide picture, merged so a one-page
		 * run does not blank every other page. Everything that reports on
		 * THIS run - the event, the hook, the return the CLI prints - gets
		 * the run's own results: an append-only forensic trail must assert
		 * only what happened, and a caller told "cart: captured" for a page
		 * this run never requested would be misled (and, in the CLI's case,
		 * would exit 0 on a run in which every page it asked for failed).
		 */
		$merged = self::merge_summary( (array) get_option( self::LAST_SCAN_OPTION, array() ), $summary, $enabled );

		$summary['partial'] = $merged['partial'];

		update_option( self::LAST_SCAN_OPTION, $merged, false );
		self::progress( $trigger, $total, $done, null, false );

		Events::record(
			'scan_run',
			null,
			array(
				'trigger' => $trigger,
				'source'  => 'scanner',
				'summary' => $summary,
			)
		);

		$summary['alert'] = self::send_alert( $summary, $seen, $first_check );

		self::record_evidence( $trigger, $summary );

		/**
		 * Fires once a scan has finished. Extension hook for add-ons.
		 *
		 * @param array<string,mixed> $summary The scan summary.
		 */
		do_action( 'dragoncheckoutguard_scan_finished', $summary );

		return $summary;
	}

	/**
	 * Store the alert cursor before the first scan that could alert. An
	 * alert problem must never stop a scan, so a failure is only recorded.
	 */
	private static function prime_alerts(): void {
		try {
			Alerts::prime();
		} catch ( \Throwable $e ) {
			Events::record( 'scan_failed', null, array( 'message' => $e->getMessage() ) );
		}
	}

	/**
	 * Email the alert for this run and return its outcome for the check
	 * record. An alert problem must never cost the run its check record, so
	 * anything thrown is recorded and reported as a failed alert.
	 *
	 * @param array<string,mixed>               $summary This run's own summary.
	 * @param array<string,array<int,int>|null> $seen    Page key => ids this run's own read recorded.
	 * @param bool                              $first   Whether no check had completed before.
	 * @return string One of `Alerts::OUTCOMES`.
	 */
	private static function send_alert( array $summary, array $seen, bool $first ): string {
		try {
			return Alerts::after_check( $summary, $seen, $first );
		} catch ( \Throwable $e ) {
			Events::record( 'scan_failed', null, array( 'message' => $e->getMessage() ) );

			return 'failed';
		}
	}

	/**
	 * Record the run as one line of the 11.6.1 check record: a dated,
	 * append-only note that the payment pages were checked and what the
	 * check found. `evidence` is deliberately absent from
	 * `Events::PRUNABLE_EVENTS`: retention must never age out the record
	 * an assessor asks for.
	 *
	 * A scan that found nothing is exactly as evidential as one that found
	 * something, so this is written after every completed run, not only
	 * after a run with findings. A run that could not read a page is
	 * written too, marked `incomplete`: a missing line would hide that the
	 * check was attempted, and a "no change" line would claim a check that
	 * did not happen.
	 *
	 * @param string              $trigger What started the scan (`cron`, `cli`, `admin`).
	 * @param array<string,mixed> $summary This run's own summary.
	 */
	private static function record_evidence( string $trigger, array $summary ): void {
		$recorded = Events::record( 'evidence', null, self::evidence_payload( $trigger, $summary, Headers::changed_count() ) );

		if ( $recorded ) {
			return;
		}

		/*
		 * The check ran but the record of it did not land, so the evidence
		 * export will be missing a week that an assessor will ask about.
		 * Reported the same way an unrecordable integrity result is, rather
		 * than left for somebody to notice as a gap months later.
		 */
		$message = __( 'The evidence record for this scan could not be written.', 'dragon-checkout-guard' );

		Events::record( 'scan_failed', null, array( 'message' => $message ) );

		/**
		 * This action is documented in includes/class-server-capture.php.
		 * The page key is empty here: the record covers the whole run.
		 */
		do_action( 'dragoncheckoutguard_scan_failed', '', $message );
	}

	/**
	 * The `evidence` event's payload for one run. Pure.
	 *
	 * Two different numbers, and a reader of the record has to be able to
	 * tell them apart:
	 *
	 * `changed_detected` is what THIS check found - content hashes that
	 * moved during the integrity pass, plus inline blocks whose content
	 * changed during this run's captures. `headers_detected` is the same
	 * for monitored response headers: the ones this run found added,
	 * removed or changed against their baseline.
	 *
	 * `outstanding_changes` and `headers_outstanding` are backlog: rows
	 * still flagged as changed and waiting for somebody to review them,
	 * however long ago the change was first seen. They are taken whole,
	 * never summed from the per-key numbers, which count one script once
	 * per page it appears on.
	 *
	 * The record also says what the run actually read: `page_status` (see
	 * `page_record_status()`) for every page in the run, `pages_read`, and
	 * `hashes_checked`, the script hashes the integrity pass verified. A
	 * run that read no page is not a check of the pages, and `outcome`
	 * says so (`incomplete`) rather than reporting "no change" for pages
	 * nobody looked at. Records written before these keys existed have
	 * none of them, and every reader treats their absence as the old
	 * meaning.
	 *
	 * `alert` is the outcome of the email alert sent for the run (see
	 * `Alerts::OUTCOMES`), empty for a record written before alerts
	 * existed.
	 *
	 * @param string              $trigger             What started the scan.
	 * @param array<string,mixed> $summary             This run's own summary.
	 * @param int                 $headers_outstanding Headers still flagged as changed.
	 * @return array<string,mixed>
	 */
	public static function evidence_payload( string $trigger, array $summary, int $headers_outstanding ): array {
		$scripts     = 0;
		$new         = 0;
		$page_status = array();

		foreach ( (array) ( $summary['keys'] ?? array() ) as $key => $result ) {
			if ( ! is_array( $result ) ) {
				continue;
			}

			$scripts += (int) ( $result['scripts'] ?? 0 );
			$new     += (int) ( $result['new'] ?? 0 );

			$page_status[ (string) $key ] = self::page_record_status( $result );
		}

		$changed_detected = (int) ( $summary['integrity']['changed'] ?? 0 )
			+ (int) ( $summary['fingerprint_changed_total'] ?? 0 );
		$headers_detected = (int) ( $summary['headers_changed_total'] ?? 0 );

		$pages_read = count(
			array_filter(
				$page_status,
				static fn( $status ) => in_array( $status, Export::READ_PAGE_STATUSES, true )
			)
		);

		return array(
			'trigger'             => $trigger,
			'pages'               => array_keys( (array) ( $summary['keys'] ?? array() ) ),
			'scripts'             => $scripts,
			'new'                 => $new,
			'changed_detected'    => $changed_detected,
			'outstanding_changes' => (int) ( $summary['changed_total'] ?? 0 ),
			'headers_outstanding' => $headers_outstanding,
			'page_status'         => $page_status,
			'pages_read'          => $pages_read,
			'hashes_checked'      => (int) ( $summary['integrity']['checked'] ?? 0 ),
			'headers_detected'    => $headers_detected,
			'outcome'             => Export::check_outcome( $new, $changed_detected, $page_status, $headers_detected ),
			'alert'               => (string) ( $summary['alert'] ?? '' ),
		);
	}

	/**
	 * What the check record says about one page of a run. Pure.
	 *
	 * - `read`: the page came back and everything on it was recorded.
	 * - `read_incomplete`: the page came back, but some of what it carried
	 *   (its headers, or some of its scripts) could not be recorded.
	 * - `skipped`: the run does not request this page (Order Pay needs a
	 *   real order). Not a failure.
	 * - `needs_login`: the page answered a logged-out request with the
	 *   login form (Add Payment Method always does). The page was not read,
	 *   and like `skipped` it is not a failure of the scan.
	 * - `redirected_to_cart`: the page sent the scan to the cart, which is
	 *   what WooCommerce does with an empty-cart checkout. The page itself
	 *   was not read.
	 * - `redirected`: the page redirected somewhere else and was not read.
	 * - `not_read`: the request failed or the page could not be used.
	 *
	 * A result without `read` (a summary built before the field existed)
	 * is read when it was captured or parsed.
	 *
	 * @param array<string,mixed> $result One key's scan result.
	 * @return string One of the codes above.
	 */
	public static function page_record_status( array $result ): string {
		$status = (string) ( $result['status'] ?? '' );

		if ( self::NEEDS_LOGIN_CODE === (string) ( $result['code'] ?? '' ) ) {
			return 'needs_login';
		}

		if ( 'skipped' === $status ) {
			return 'skipped';
		}

		$read = array_key_exists( 'read', $result )
			? (bool) $result['read']
			: in_array( $status, array( 'captured', 'parsed' ), true );

		if ( $read ) {
			return 'error' === $status ? 'read_incomplete' : 'read';
		}

		if ( 'dragoncheckoutguard_redirected' === (string) ( $result['code'] ?? '' ) ) {
			return 'cart' === (string) ( $result['redirect'] ?? '' ) ? 'redirected_to_cart' : 'redirected';
		}

		return 'not_read';
	}

	/**
	 * Overlay a run's results onto the stored fleet-wide summary.
	 *
	 * The last-scan option is what the Inventory and Pages tabs read for
	 * every in-scope page, but a run can legitimately cover one page
	 * (`--page=checkout`, a single-page rescan). Storing that run's summary
	 * straight would leave every other page looking as though it had never
	 * been scanned, so a run's keys replace their own entries and leave the
	 * rest of the stored set alone.
	 *
	 * Pure by design: the caller does the reading and writing, so the merge
	 * rules are testable without WordPress.
	 *
	 * Rules:
	 * - A key this run covered takes the run's result, wholesale.
	 * - A key it did not cover keeps the stored result, provided the key is
	 *   still enabled. A page taken out of scope is dropped rather than
	 *   carried forever as a stale issue.
	 * - `started`, `finished` and `trigger` always describe the latest run.
	 * - `partial` says whether any enabled key went uncovered, so a reader
	 *   knows the timestamps do not apply to every key present.
	 *
	 * @param array<string,mixed> $stored  The stored summary (any shape; a dead
	 *                                     worker can leave it malformed).
	 * @param array<string,mixed> $fresh   This run's summary.
	 * @param array<int,string>   $enabled Currently enabled page keys.
	 * @return array<string,mixed>
	 */
	public static function merge_summary( array $stored, array $fresh, array $enabled ): array {
		$fresh_keys = isset( $fresh['keys'] ) && is_array( $fresh['keys'] ) ? $fresh['keys'] : array();
		$kept       = array();

		if ( isset( $stored['keys'] ) && is_array( $stored['keys'] ) ) {
			foreach ( $stored['keys'] as $key => $result ) {
				$key = (string) $key;

				if ( isset( $fresh_keys[ $key ] ) || ! in_array( $key, $enabled, true ) || ! is_array( $result ) ) {
					continue;
				}

				$kept[ $key ] = $result;
			}
		}

		$merged            = $fresh;
		$merged['keys']    = array_merge( $kept, $fresh_keys );
		$merged['partial'] = array() !== array_diff( $enabled, array_keys( $fresh_keys ) );

		return $merged;
	}

	/**
	 * Scan one page key.
	 *
	 * @param string $key Page key.
	 * @return array{status:string,scripts:int,new:int,changed:int,fingerprint_changed:int,error:?string}
	 */
	private static function scan_key( string $key ): array {
		if ( 'order_pay' === $key ) {
			return self::result( 'skipped', 0, 0, 'needs_order' );
		}

		$response = Loopback::fetch( $key );

		if ( is_wp_error( $response ) ) {
			$message = $response->get_error_message();
			$data    = $response->get_error_data();
			$failed  = self::result( 'error', 0, 0, $message );

			$failed['code'] = (string) $response->get_error_code();

			if ( 'dragoncheckoutguard_redirected' === $failed['code'] && is_array( $data ) ) {
				$failed['redirect'] = self::redirect_target( (string) ( $data['location'] ?? '' ), Scope::url_for( 'cart' ) );
			}

			Events::record(
				'scan_failed',
				null,
				array(
					'page_key' => $key,
					'message'  => $message,
				)
			);

			/** This action is documented in includes/class-server-capture.php */
			do_action( 'dragoncheckoutguard_scan_failed', $key, $message );

			return $failed;
		}

		return self::scan_response( $key, $response );
	}

	/**
	 * Record a page whose loopback came back, unless what came back is the
	 * login form in place of the page.
	 *
	 * @param string              $key      Page key.
	 * @param array<string,mixed> $response `Loopback::fetch()` result.
	 * @return array<string,mixed> See `result()`.
	 */
	private static function scan_response( string $key, array $response ): array {
		// A logged-out request for a page that needs a signed-in customer
		// comes back as the login form. That is not the payment page, so it
		// is not recorded as read and its body is not inventoried.
		if ( self::answered_with_login( $key, (string) ( $response['body'] ?? '' ) ) ) {
			$result         = self::result( 'skipped', 0, 0, 'needs_login' );
			$result['code'] = self::NEEDS_LOGIN_CODE;

			return $result;
		}

		// From here on the page itself came back and its body is recorded,
		// whatever else about the key goes wrong.
		return self::mark_read( self::scan_body( $key, $response ) );
	}

	/**
	 * Whether a loopback response for a WooCommerce payment page is the
	 * login form WooCommerce shows a logged-out visitor instead of the page.
	 *
	 * True only when the response carries WooCommerce's login form (its
	 * `woocommerce-form-login` class or its `woocommerce-login-nonce`
	 * field) and none of the page's own form markers. Add Payment Method
	 * always needs a signed-in customer; Checkout does when the store
	 * requires an account to buy. Other pages have no known form to look
	 * for and are never flagged. Pure.
	 *
	 * @param string $key  Page key.
	 * @param string $body Response body.
	 * @return bool
	 */
	public static function answered_with_login( string $key, string $body ): bool {
		$page_markers = array(
			'add_payment_method' => array(
				'/<(?i:form)\b[^>]*(?<=[\s"\'])(?i:id)\s*=\s*["\']?add_payment_method(?=["\'\s>\/])/',
				'/(?<=[\s"\'])(?i:name)\s*=\s*["\']?woocommerce-add-payment-method-nonce(?=["\'\s>\/])/',
			),
			'checkout'           => array(
				'/<(?i:form)\b[^>]*(?<=[\s"\'])(?i:name)\s*=\s*["\']?checkout(?=["\'\s>\/])/',
				'/<(?i:form)\b[^>]*(?<=[\s"\'])(?i:class)\s*=\s*["\'][^"\']*(?<=[\s"\'])woocommerce-checkout(?=[\s"\'])/',
				'/(?<=[\s"\'])wp-block-woocommerce-checkout(?=[\s"\'])/',
				'/(?<=[\s"\'])(?i:name)\s*=\s*["\']?woocommerce-process-checkout-nonce(?=["\'\s>\/])/',
			),
		);

		if ( ! isset( $page_markers[ $key ] ) || '' === $body ) {
			return false;
		}

		$login_markers = array(
			'/<(?i:form)\b[^>]*(?<=[\s"\'])(?i:class)\s*=\s*["\'][^"\']*(?<=[\s"\'])woocommerce-form-login(?=[\s"\'])/',
			'/(?<=[\s"\'])(?i:name)\s*=\s*["\']?woocommerce-login-nonce(?=["\'\s>\/])/',
		);

		$has_login = false;

		foreach ( $login_markers as $pattern ) {
			if ( 1 === preg_match( $pattern, $body ) ) {
				$has_login = true;
				break;
			}
		}

		if ( ! $has_login ) {
			return false;
		}

		foreach ( $page_markers[ $key ] as $pattern ) {
			// A pattern that errors is not evidence the form is missing.
			if ( 0 !== preg_match( $pattern, $body ) ) {
				return false;
			}
		}

		return true;
	}

	/**
	 * Record a page whose loopback came back with a body.
	 *
	 * @param string              $key      Page key.
	 * @param array<string,mixed> $response `Loopback::fetch()` result.
	 * @return array<string,mixed> See `result()`.
	 */
	private static function scan_body( string $key, array $response ): array {
		$body = (string) $response['body'];

		if ( Loopback::captured( $response ) ) {
			$capture = self::capture_read( $key, (string) $response['token'] );
			$counts  = null !== $capture ? $capture['counts'] : null;

			if ( null !== $capture ) {
				// A script both tiers saw is one script. Captures written
				// before this count existed have no `distinct`, so the two
				// tiers added together remains the fallback.
				$scripts = isset( $counts['distinct'] )
					? (int) $counts['distinct']
					: (int) ( $counts['registry'] ?? 0 ) + (int) ( $counts['html'] ?? 0 );

				$result = self::result(
					'captured',
					$scripts,
					(int) ( $counts['new'] ?? 0 ),
					null,
					(int) ( $counts['fingerprint_changed'] ?? 0 )
				);

				// The parser had to fall back to a raw scan of the page.
				if ( ! empty( $counts['warnings'] ) ) {
					$result['warnings'] = $counts['warnings'];
				}

				$result['ids'] = $capture['ids'];
			} else {
				// The serving process has not written its counts yet - it
				// does so at shutdown, which can land after its response
				// reached us - or the option still holds an earlier scan's
				// numbers. Re-ingest the body instead of reporting someone
				// else's totals; upserts are dedup-safe, so this costs
				// nothing but the parse.
				// The ids are left out: this re-read sees only the HTML, so
				// its ids cannot be compared with a captured read's and the
				// page keeps its stored entry for the removal check.
				$ingested = Server_Capture::ingest_html( $key, $body, Scope::url_for( $key ) );
				$result   = self::ingest_result( $key, $ingested );
			}

			// This response is full mode's own: it carries the
			// Cache-Control/Referrer-Policy that request set for itself, and
			// the serving process could only see the headers PHP set, not
			// what the web server or a CDN added. The page's headers are
			// therefore read from a second, untouched request - the response
			// a shopper's browser gets.
			$headers_detected = 0;
			$header_error     = self::observe_probe_headers( $key, Loopback::fetch( $key, false ), $headers_detected );

			$result['headers_changed'] = $headers_detected;

			if ( null === $header_error || 'error' === $result['status'] ) {
				return $result;
			}

			Events::record(
				'scan_failed',
				null,
				array(
					'page_key' => $key,
					'message'  => $header_error,
				)
			);

			/** This action is documented in includes/class-server-capture.php */
			do_action( 'dragoncheckoutguard_scan_failed', $key, $header_error );

			return self::result( 'error', $result['scripts'], $result['new'], $header_error, $result['fingerprint_changed'] );
		}

		// Neither the capture header nor the body marker came back, so full
		// mode did not produce this response - and it cannot be a stored copy
		// of one either: every full-mode response is sent with
		// nocache_headers() and answers a URL carrying a single-use token, so
		// there is nothing for a cache to key on and replay. Whatever did
		// serve it (a page cache, a CDN, an origin that never reached our
		// hooks) left the headers exactly as the site sends them, so they are
		// safe to observe - and this is the only path that gives a fully
		// cached site any header baseline at all.
		$counts = Server_Capture::ingest_html( $key, $body, Scope::url_for( $key ) );

		// The two headers full mode writes for itself are adoptable here
		// on a page whose baseline predates untouched responses (see
		// `Headers::adoptable_for()`): it has no row for them, and this is
		// their first sighting rather than a header that appeared out of
		// nowhere.
		$headers_detected = 0;
		$headers_written  = Headers::observe( $key, Headers::extract( (array) $response['headers'] ), Headers::adoptable_for( $key ), null, $headers_detected );

		if ( $headers_written ) {
			Headers::settle_legacy( $key );
		}

		// The scripts are recorded either way, but this page's header
		// evidence for this scan was lost, and the only place an operator
		// would see that is the scan's own report. It is reported as a
		// failed key, since that is what the screens and WP-CLI surface;
		// the counts it did record ride along rather than being discarded.
		if ( ! $headers_written ) {
			$message = __( 'Response headers could not be recorded.', 'dragon-checkout-guard' );

			Events::record(
				'scan_failed',
				null,
				array(
					'page_key' => $key,
					'message'  => $message,
				)
			);

			/** This action is documented in includes/class-server-capture.php */
			do_action( 'dragoncheckoutguard_scan_failed', $key, $message );

			return self::result( 'error', $counts['scripts'], $counts['new'], $message, $counts['fingerprint_changed'] );
		}

		$result                    = self::ingest_result( $key, $counts );
		$result['headers_changed'] = $headers_detected;
		$result['ids']             = $counts['ids'];

		return $result;
	}

	/**
	 * Record a page's monitored headers from an untouched loopback response
	 * - one fetched without a capture token, so nothing of this plugin's
	 * set any of its headers.
	 *
	 * The HTTP response is the only view that includes what the web server,
	 * a proxy or a CDN adds, so it is the one source of a scanned page's
	 * header evidence: a header missing from it is a header the browser did
	 * not get. The two headers full mode writes for itself are adoptable
	 * only on a page first baselined while those were held out (see
	 * `Headers::adoptable_for()`); anywhere else one of them appearing is
	 * flagged as added.
	 *
	 * @param string                    $key      Page key.
	 * @param array<string,mixed>|mixed $probe    `Loopback::fetch( $key, false )` result, or a `WP_Error`.
	 * @param int|null                  $detected Set to how many headers this observation
	 *                                            found added, removed or changed.
	 * @return string|null Null once the headers are recorded; otherwise why
	 *                     this scan has no header evidence for the page.
	 */
	public static function observe_probe_headers( string $key, $probe, ?int &$detected = null ): ?string {
		$detected = 0;

		if ( is_wp_error( $probe ) ) {
			return sprintf(
				/* translators: %s: why the request failed. */
				__( 'Response headers could not be read: %s', 'dragon-checkout-guard' ),
				$probe->get_error_message()
			);
		}

		$headers = is_array( $probe ) && isset( $probe['headers'] ) && is_array( $probe['headers'] ) ? $probe['headers'] : array();

		if ( ! Headers::observe( $key, Headers::extract( $headers ), Headers::adoptable_for( $key ), null, $detected ) ) {
			return __( 'Response headers could not be recorded.', 'dragon-checkout-guard' );
		}

		Headers::settle_legacy( $key );

		return null;
	}

	/**
	 * What a re-ingest of a response body amounts to for this page key.
	 *
	 * `Server_Capture::ingest_html()` counts the sightings the store
	 * recorded nothing for, and those are in none of its other numbers. A
	 * page that lost some of them has an incomplete record for this check -
	 * and the record is what the whole scan exists to produce - so it is
	 * reported as a failed key with a plain reason, the same answer the
	 * capture side gives for the same loss. The counts it did record ride
	 * along rather than being discarded.
	 *
	 * @param string $key    Page key.
	 * @param array{scripts:int,new:int,fingerprint_changed:int,failed:int} $counts What the ingest recorded.
	 * @return array<string,mixed> See `result()`, plus the ingest's parser
	 *                             `warnings` when there are any.
	 */
	public static function ingest_result( string $key, array $counts ): array {
		$scripts             = (int) ( $counts['scripts'] ?? 0 );
		$new_count           = (int) ( $counts['new'] ?? 0 );
		$fingerprint_changed = (int) ( $counts['fingerprint_changed'] ?? 0 );

		if ( (int) ( $counts['failed'] ?? 0 ) < 1 ) {
			$result = self::result( 'parsed', $scripts, $new_count, null, $fingerprint_changed );

			if ( ! empty( $counts['warnings'] ) ) {
				$result['warnings'] = $counts['warnings'];
			}

			return $result;
		}

		$message = __( 'Some scripts on the page could not be recorded.', 'dragon-checkout-guard' );

		Events::record(
			'scan_failed',
			null,
			array(
				'page_key' => $key,
				'message'  => $message,
			)
		);

		/** This action is documented in includes/class-server-capture.php */
		do_action( 'dragoncheckoutguard_scan_failed', $key, $message );

		return self::result( 'error', $scripts, $new_count, $message, $fingerprint_changed );
	}

	/**
	 * What this scan's own capture of a page wrote, read back from the
	 * last-capture option: its counts, and the ids of the scripts it
	 * recorded. Null when the option holds another request's capture (a
	 * different token) or nothing usable.
	 *
	 * `ids` is null when they are not known: a capture cut short because
	 * the page was too large, one that could not record every script, or
	 * one written before ids were stored.
	 *
	 * @param string $key   Page key.
	 * @param string $token The raw capture token this scan sent.
	 * @return array{counts:array<string,mixed>,ids:array<int,int>|null}|null
	 */
	public static function capture_read( string $key, string $token ): ?array {
		if ( '' === $token ) {
			return null;
		}

		$capture = get_option( Server_Capture::LAST_CAPTURE_OPTION_PREFIX . $key );

		if ( ! is_array( $capture )
			|| ! isset( $capture['token'], $capture['counts'] )
			|| ! is_string( $capture['token'] )
			|| ! is_array( $capture['counts'] )
		) {
			return null;
		}

		if ( ! hash_equals( $capture['token'], hash( 'sha256', $token ) ) ) {
			return null;
		}

		$ids = null;

		if ( empty( $capture['too_large'] ) && isset( $capture['ids'] ) && is_array( $capture['ids'] ) ) {
			$ids = array_values( array_unique( array_map( 'intval', $capture['ids'] ) ) );
			sort( $ids );
		}

		return array(
			'counts' => $capture['counts'],
			'ids'    => $ids,
		);
	}

	/**
	 * Take the run lock, atomically.
	 *
	 * `INSERT IGNORE` against the options table's UNIQUE key on `option_name`
	 * is the primitive: exactly one of any number of concurrent callers gets
	 * an affected-row count of 1, and every other caller gets 0.
	 *
	 * `add_option()` cannot be used for this. Core implements it as
	 * `INSERT ... ON DUPLICATE KEY UPDATE` (wp-includes/option.php) and
	 * returns true on any non-zero affected-row count, so a second caller
	 * *updates* the existing row and is told it succeeded. That it appears to
	 * work at all is an accident of the lock value: two callers landing in the
	 * same second write an identical value, which MySQL reports as 0 changed
	 * rows: straddle a second boundary and both callers acquire the lock.
	 *
	 * The row is written raw, so the object cache is invalidated by hand - a
	 * cached `notoptions` entry from an earlier miss would otherwise make the
	 * lock invisible to `get_option()` elsewhere. Every read below goes to the
	 * database for the same reason.
	 *
	 * @return bool Whether the lock is now held by this run.
	 */
	private static function acquire_lock(): bool {
		global $wpdb;

		$now = time();

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Atomic lock acquire; add_option() is INSERT ... ON DUPLICATE KEY UPDATE and cannot express this (see docblock). Deliberately uncached.
		$inserted = $wpdb->query(
			$wpdb->prepare(
				'INSERT IGNORE INTO %i ( option_name, option_value, autoload ) VALUES ( %s, %s, %s )',
				$wpdb->options,
				self::LOCK_OPTION,
				(string) $now,
				'off'
			)
		);

		self::flush_lock_cache();

		if ( 1 === (int) $inserted ) {
			return true;
		}

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Must see another process's write, so this deliberately bypasses the object cache.
		$held = $wpdb->get_var(
			$wpdb->prepare(
				'SELECT option_value FROM %i WHERE option_name = %s',
				$wpdb->options,
				self::LOCK_OPTION
			)
		);

		if ( null === $held ) {
			// Released between the insert and this read. Don't try again here:
			// the caller simply misses this round rather than racing a holder
			// that may be mid-acquire.
			return false;
		}

		if ( ( $now - (int) $held ) < self::LOCK_TTL ) {
			return false;
		}

		// Stale - the holder died without releasing. Take it over with an
		// UPDATE guarded on the exact value just read, so that of several
		// processes seeing the same stale lock only the one whose WHERE still
		// matches gets a changed row.
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Conditional takeover of a stale lock; the WHERE on the previously-read value is what makes it atomic. Deliberately uncached.
		$stolen = $wpdb->query(
			$wpdb->prepare(
				'UPDATE %i SET option_value = %s WHERE option_name = %s AND option_value = %s',
				$wpdb->options,
				(string) $now,
				self::LOCK_OPTION,
				(string) $held
			)
		);

		self::flush_lock_cache();

		return 1 === (int) $stolen;
	}

	/**
	 * Release the run lock.
	 */
	private static function release_lock(): void {
		delete_option( self::LOCK_OPTION );
		self::flush_lock_cache();
	}

	/**
	 * Drop every object-cache entry that could answer for the lock option.
	 *
	 * `notoptions` matters most: a persistent object cache that recorded "this
	 * option does not exist" before the row was written raw would keep serving
	 * that answer, making a held lock invisible.
	 */
	private static function flush_lock_cache(): void {
		wp_cache_delete( self::LOCK_OPTION, 'options' );
		wp_cache_delete( 'notoptions', 'options' );
		wp_cache_delete( 'alloptions', 'options' );
	}

	/**
	 * Build a per-key result row.
	 *
	 * `read` says whether the page's own response came back and was
	 * recorded. It is separate from `status`: an `error` key can still have
	 * been read (its headers or some of its scripts could not be stored),
	 * and a `skipped` key was never requested. `code` carries the loopback's
	 * error code when the page did not come back, and `redirect` is `cart`
	 * when that was a redirect to the cart page.
	 *
	 * @param string      $status              `captured`|`parsed`|`skipped`|`error`.
	 * @param int         $scripts             Scripts recorded for this page.
	 * @param int         $new_count           Previously unseen scripts.
	 * @param string|null $error               Error/skip reason.
	 * @param int         $fingerprint_changed Inline blocks whose content changed on this run.
	 * @return array{status:string,scripts:int,new:int,changed:int,fingerprint_changed:int,error:?string,read:bool,code:string}
	 */
	private static function result( string $status, int $scripts, int $new_count, ?string $error, int $fingerprint_changed = 0 ): array {
		return array(
			'status'              => $status,
			'scripts'             => $scripts,
			'new'                 => $new_count,
			'changed'             => 0,
			'fingerprint_changed' => $fingerprint_changed,
			'error'               => $error,
			'read'                => false,
			'code'                => '',
		);
	}

	/**
	 * Flag a per-key result as coming from a page that was read.
	 *
	 * @param array<string,mixed> $result See `result()`.
	 * @return array<string,mixed>
	 */
	private static function mark_read( array $result ): array {
		$result['read'] = true;

		return $result;
	}

	/**
	 * Where a redirected loopback was sent, as far as the check record
	 * cares: `cart` when it is the cart page (WooCommerce sends an
	 * empty-cart checkout there), otherwise ''.
	 *
	 * Pure. A relative `Location` is compared on its path alone; an
	 * absolute one on host and path. Hosts compare case-insensitively,
	 * paths case-sensitively, and a trailing slash is not a difference.
	 *
	 * @param string      $location The redirect's `Location` header.
	 * @param string|null $cart_url The cart page URL, or null without one.
	 * @return string `cart` or ''.
	 */
	public static function redirect_target( string $location, ?string $cart_url ): string {
		$location = trim( $location );

		if ( '' === $location || null === $cart_url || '' === $cart_url ) {
			return '';
		}

		$to   = wp_parse_url( $location );
		$cart = wp_parse_url( $cart_url );

		if ( ! is_array( $to ) || ! is_array( $cart ) ) {
			return '';
		}

		$to_host   = strtolower( (string) ( $to['host'] ?? '' ) );
		$cart_host = strtolower( (string) ( $cart['host'] ?? '' ) );

		if ( '' !== $to_host && $to_host !== $cart_host ) {
			return '';
		}

		$to_path   = rtrim( (string) ( $to['path'] ?? '' ), '/' );
		$cart_path = rtrim( (string) ( $cart['path'] ?? '' ), '/' );

		return $to_path === $cart_path ? 'cart' : '';
	}

	/**
	 * Update the progress option the admin UI polls.
	 *
	 * @param string      $trigger What started the scan.
	 * @param int         $total   Total keys to scan.
	 * @param int         $done    Keys completed.
	 * @param string|null $current Key currently being scanned.
	 * @param bool        $running Whether the scan is still in progress.
	 */
	private static function progress( string $trigger, int $total, int $done, ?string $current, bool $running ): void {
		update_option(
			self::PROGRESS_OPTION,
			array(
				'trigger' => $trigger,
				'total'   => $total,
				'done'    => $done,
				'current' => $current,
				'running' => $running,
				'updated' => current_time( 'mysql', true ),
			),
			false
		);
	}
}
