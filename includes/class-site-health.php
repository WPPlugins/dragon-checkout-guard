<?php
/**
 * Site Health tests.
 *
 * @package DragonCheckoutGuard
 */

namespace DragonCheckoutGuard;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Three answers on Tools > Site Health, for the three questions a payment
 * page owner is asked at assessment time: are the pages still being
 * checked, is anything running on them that nobody has reviewed or that has
 * changed since they did, and have the security headers moved since they
 * were baselined.
 *
 * Site Health is where a site owner looks when nothing is visibly broken,
 * which makes it the right surface for a check that has quietly stopped
 * running: the scan is a cron job, and a site with a broken WP-Cron shows
 * no other symptom.
 *
 * The three verdicts are pure functions of a timestamp or a count, kept
 * free of database and WordPress calls (beyond translation and escaping) so
 * every branch is unit tested without a WordPress bootstrap. The
 * `test_*()` wrappers are the impure half: they read the numbers and
 * resolve the admin URLs, then hand both to an evaluator.
 */
class Site_Health {

	/**
	 * Test id for the "was this site checked recently" verdict.
	 */
	const TEST_WEEKLY = 'dragoncheckoutguard_weekly_check';

	/**
	 * Test id for the unreviewed-scripts verdict.
	 */
	const TEST_UNAUTHORISED = 'dragoncheckoutguard_unauthorised';

	/**
	 * Test id for the header-drift verdict.
	 */
	const TEST_HEADERS = 'dragoncheckoutguard_headers';

	/**
	 * How old the last recorded check may be before the weekly test flags
	 * it. The scan runs weekly, so a strict seven days would flag every
	 * site whose cron slipped by an hour; eight days leaves a day of slack
	 * and still catches a check that has stopped running.
	 */
	const MAX_CHECK_AGE = 8 * DAY_IN_SECONDS;

	/**
	 * How many of the newest `evidence` events are searched for the last
	 * run that read a page.
	 */
	const CHECK_LOOKBACK = 200;

	/**
	 * Register this plugin's direct tests.
	 *
	 * Nothing is registered when no page is in scope: a site that has not
	 * configured its payment pages has no check to be behind on, and three
	 * "recommended" rows on Site Health would be noise rather than news.
	 *
	 * @param array<string,mixed> $tests Site Health tests, as core assembles them.
	 * @return array<string,mixed>
	 */
	public static function register( array $tests ): array {
		if ( ! Scope::has_any() ) {
			return $tests;
		}

		if ( ! isset( $tests['direct'] ) || ! is_array( $tests['direct'] ) ) {
			$tests['direct'] = array();
		}

		$tests['direct'][ self::TEST_WEEKLY ] = array(
			'label' => __( 'Payment page check record', 'dragon-checkout-guard' ),
			'test'  => array( __CLASS__, 'test_weekly' ),
		);

		$tests['direct'][ self::TEST_UNAUTHORISED ] = array(
			'label' => __( 'Scripts on your payment pages', 'dragon-checkout-guard' ),
			'test'  => array( __CLASS__, 'test_unauthorised' ),
		);

		$tests['direct'][ self::TEST_HEADERS ] = array(
			'label' => __( 'Payment page response headers', 'dragon-checkout-guard' ),
			'test'  => array( __CLASS__, 'test_headers' ),
		);

		return $tests;
	}

	/**
	 * Run the weekly-check test.
	 *
	 * @return array<string,mixed>
	 */
	public static function test_weekly(): array {
		$latest = self::latest_check(
			Events::query(
				array(
					'event'    => 'evidence',
					'per_page' => self::CHECK_LOOKBACK,
				)
			)
		);

		return self::evaluate_weekly(
			$latest['check'],
			time(),
			Admin::url( array( 'tab' => 'inventory' ) ),
			$latest['attempt']
		);
	}

	/**
	 * Run the unreviewed-scripts test.
	 *
	 * @return array<string,mixed>
	 */
	public static function test_unauthorised(): array {
		$counts = Script_Store::counts();

		return self::evaluate_unauthorised(
			(int) ( $counts['new'] ?? 0 ),
			// The authorised ones only: this test says a script changed since
			// it was authorised, which is not true of a script nobody has
			// authorised yet.
			(int) ( $counts['changed_authorised'] ?? 0 ),
			Admin::url(
				array(
					'tab'    => 'inventory',
					'status' => 'new',
				)
			),
			Admin::url(
				array(
					'tab'    => 'inventory',
					'status' => 'changed',
				)
			)
		);
	}

	/**
	 * Run the header-drift test.
	 *
	 * @return array<string,mixed>
	 */
	public static function test_headers(): array {
		return self::evaluate_headers(
			Headers::changed_count(),
			Admin::url( array( 'tab' => 'headers' ) )
		);
	}

	/**
	 * When the last completed check was recorded, as a Unix timestamp: the
	 * newest `evidence` event that read at least one page (see
	 * `Export::counts_as_check()`), among the newest `CHECK_LOOKBACK`.
	 *
	 * @return int|null Timestamp, or null when no check has been recorded.
	 */
	public static function last_check_timestamp(): ?int {
		return self::latest_check(
			Events::query(
				array(
					'event'    => 'evidence',
					'per_page' => self::CHECK_LOOKBACK,
				)
			)
		)['check'];
	}

	/**
	 * The newest check that read a page, and the newest run of any kind,
	 * from `evidence` events ordered newest first. Pure.
	 *
	 * `created_at` is stored in UTC, so it is parsed as UTC rather than in
	 * the server's timezone. `strtotime()` answers false for anything it
	 * cannot parse, and false must not become 0: a zero would read as
	 * "checked in 1970" and flag the site for the wrong reason.
	 *
	 * A run that read no page (every loopback failed or was redirected) is
	 * not a check of the pages: it is the `attempt`, never the `check`.
	 *
	 * @param array<int,array<string,mixed>> $events `evidence` events, newest first, payloads decoded.
	 * @return array{check:?int,attempt:?int}
	 */
	public static function latest_check( array $events ): array {
		$check   = null;
		$attempt = null;

		foreach ( $events as $event ) {
			if ( ! is_array( $event ) ) {
				continue;
			}

			$created_at = isset( $event['created_at'] ) ? (string) $event['created_at'] : '';
			$timestamp  = '' === $created_at ? false : strtotime( $created_at . ' UTC' );

			if ( false === $timestamp ) {
				continue;
			}

			if ( null === $attempt ) {
				$attempt = (int) $timestamp;
			}

			$payload = isset( $event['payload'] ) && is_array( $event['payload'] ) ? $event['payload'] : array();

			if ( Export::counts_as_check( $payload ) ) {
				$check = (int) $timestamp;
				break;
			}
		}

		return array(
			'check'   => $check,
			'attempt' => $attempt,
		);
	}

	/**
	 * Verdict on how recently the payment pages were checked.
	 *
	 * A future timestamp (the database clock running ahead of PHP) counts
	 * as recent rather than overdue: skew is not a missed check.
	 *
	 * @param int|null $last_check_ts When the last check was recorded, or null if never.
	 * @param int      $now           Current Unix timestamp.
	 * @param string   $url           Admin URL the action links to; omitted when empty.
	 * @return array<string,mixed>
	 */
	public static function evaluate_weekly( ?int $last_check_ts, int $now, string $url = '', ?int $last_attempt_ts = null ): array {
		if ( null !== $last_check_ts && ( $now - $last_check_ts ) <= self::MAX_CHECK_AGE ) {
			return self::result(
				self::TEST_WEEKLY,
				'good',
				__( 'Your payment pages were checked within the last eight days', 'dragon-checkout-guard' ),
				sprintf(
					/* translators: %s: date and time of the last recorded check, in UTC. */
					__( 'The last check of your payment pages was recorded on %s UTC. Each completed check is kept as a dated record of what was running on the pages at the time.', 'dragon-checkout-guard' ),
					self::format_timestamp( $last_check_ts )
				),
				$url,
				__( 'Review the script inventory', 'dragon-checkout-guard' )
			);
		}

		$failed_since = null !== $last_attempt_ts && ( null === $last_check_ts || $last_attempt_ts > $last_check_ts );

		if ( $failed_since ) {
			$description = sprintf(
				/* translators: %s: date and time of the most recent scan, in UTC. */
				__( 'Scans are running, most recently on %s UTC, but none of the recent ones could read a payment page: each request failed or was redirected (WooCommerce sends an empty-cart checkout to the cart when the scan has no published, in-stock product with a price to put in its cart). Those runs are on the record as incomplete, not as checks. Check the Pages tab for the reason, or use Open & capture with an item in your cart.', 'dragon-checkout-guard' ),
				self::format_timestamp( $last_attempt_ts )
			);
		} else {
			$description = null === $last_check_ts
				? __( 'No completed check has been recorded yet, so there is nothing on file showing what runs on your payment pages. Run a scan to start the record.', 'dragon-checkout-guard' )
				: sprintf(
					/* translators: %s: date and time of the last recorded check, in UTC. */
					__( 'The last check of your payment pages was recorded on %s UTC, more than eight days ago. The weekly scan may have stopped running: check that WP-Cron is working on this site, or run a scan now.', 'dragon-checkout-guard' ),
					self::format_timestamp( $last_check_ts )
				);
		}

		return self::result(
			self::TEST_WEEKLY,
			'recommended',
			__( 'Your payment pages have not been checked recently', 'dragon-checkout-guard' ),
			$description,
			$url,
			__( 'Run a scan now', 'dragon-checkout-guard' )
		);
	}

	/**
	 * Verdict on scripts nobody has reviewed yet, and on scripts whose
	 * content has changed since somebody did.
	 *
	 * Both are findings on the same question - what is running on the
	 * payment pages that nobody has accounted for - and both can be true at
	 * once, in which case both are said.
	 *
	 * @param int    $new_count     Scripts in the `new` state.
	 * @param int    $changed_count Scripts flagged as changed since they were authorised.
	 * @param string $new_url       Admin URL for the unreviewed scripts; omitted when empty.
	 * @param string $changed_url   Admin URL for the changed scripts; omitted when empty.
	 * @return array<string,mixed>
	 */
	public static function evaluate_unauthorised( int $new_count, int $changed_count, string $new_url = '', string $changed_url = '' ): array {
		if ( $new_count <= 0 && $changed_count <= 0 ) {
			return self::result(
				self::TEST_UNAUTHORISED,
				'good',
				__( 'Every script on your payment pages has been reviewed', 'dragon-checkout-guard' ),
				__( 'No script seen on your payment pages is waiting for review, and none has changed since it was authorised. A newly seen script is listed here until you authorise or ignore it.', 'dragon-checkout-guard' ),
				$new_url,
				__( 'Review the script inventory', 'dragon-checkout-guard' )
			);
		}

		$sentences = array();

		if ( $new_count > 0 ) {
			$sentences[] = sprintf(
				/* translators: %s: number of scripts awaiting review. */
				__( 'Scripts awaiting review: %s. Check what each one is and why it loads on a payment page, then authorise it or ignore it.', 'dragon-checkout-guard' ),
				number_format_i18n( $new_count )
			);
		}

		if ( $changed_count > 0 ) {
			$sentences[] = sprintf(
				/* translators: %s: number of scripts whose content changed since authorisation. */
				__( 'Scripts that have changed since they were authorised: %s. Check what changed, then re-authorise each one or put the version you authorised back.', 'dragon-checkout-guard' ),
				number_format_i18n( $changed_count )
			);
		}

		if ( $new_count > 0 && $changed_count > 0 ) {
			$label = __( 'Scripts on your payment pages need your attention', 'dragon-checkout-guard' );
		} elseif ( $new_count > 0 ) {
			$label = __( 'Scripts on your payment pages are waiting for review', 'dragon-checkout-guard' );
		} else {
			$label = __( 'Scripts on your payment pages have changed since they were authorised', 'dragon-checkout-guard' );
		}

		// The link goes where the bigger job is: unreviewed scripts if there
		// are any, the changed ones otherwise. The changed filter lists every
		// row carrying the drift flag, which is a superset of the authorised
		// ones this count is about, so the label says "every" rather than
		// promising the list matches the number above it.
		$url          = $new_count > 0 ? $new_url : $changed_url;
		$action_label = $new_count > 0
			? __( 'Review the new scripts', 'dragon-checkout-guard' )
			: __( 'Review every changed script', 'dragon-checkout-guard' );

		return self::result(
			self::TEST_UNAUTHORISED,
			'recommended',
			$label,
			implode( ' ', $sentences ),
			$url,
			$action_label
		);
	}

	/**
	 * Verdict on response headers that have moved since their baseline.
	 *
	 * @param int    $changed Header rows flagged as changed.
	 * @param string $url     Admin URL the action links to; omitted when empty.
	 * @return array<string,mixed>
	 */
	public static function evaluate_headers( int $changed, string $url = '' ): array {
		if ( $changed <= 0 ) {
			return self::result(
				self::TEST_HEADERS,
				'good',
				__( 'Your payment page headers match their baseline', 'dragon-checkout-guard' ),
				__( 'No monitored response header on your payment pages has changed since its baseline was recorded.', 'dragon-checkout-guard' ),
				$url,
				__( 'Review the recorded headers', 'dragon-checkout-guard' )
			);
		}

		return self::result(
			self::TEST_HEADERS,
			'recommended',
			__( 'Your payment page headers have changed', 'dragon-checkout-guard' ),
			sprintf(
				/* translators: %s: number of headers that have changed since their baseline. */
				__( 'Headers changed since their baseline: %s. A moved Content-Security-Policy or missing security header can widen what a payment page is allowed to load, so check each change and confirm the new value or put the old one back.', 'dragon-checkout-guard' ),
				number_format_i18n( $changed )
			),
			$url,
			__( 'Review the header changes', 'dragon-checkout-guard' )
		);
	}

	/**
	 * A timestamp as a fixed UTC date and time.
	 *
	 * Deliberately UTC rather than the site's timezone: the value is stored
	 * in UTC and the string says so, which keeps the evaluators pure and the
	 * record unambiguous. `wp_date()` so the site's locale still applies.
	 *
	 * @param int $timestamp Unix timestamp.
	 * @return string
	 */
	private static function format_timestamp( int $timestamp ): string {
		return wp_date( 'Y-m-d H:i', $timestamp, new \DateTimeZone( 'UTC' ) );
	}

	/**
	 * Assemble one test result in the shape core's Site Health expects.
	 *
	 * Everything variable is escaped here, at the point it enters markup:
	 * the description and the action label as text, the URL as an
	 * attribute. An empty URL drops the action entirely rather than
	 * rendering a link to nowhere.
	 *
	 * @param string $test_id      Test id this result is reported under.
	 * @param string $status       `good` or `recommended`.
	 * @param string $label        Headline shown on the Site Health row.
	 * @param string $description  Plain-text description; wrapped and escaped here.
	 * @param string $url          Admin URL for the action link.
	 * @param string $action_label Link text for the action.
	 * @return array<string,mixed>
	 */
	private static function result( string $test_id, string $status, string $label, string $description, string $url, string $action_label ): array {
		$actions = '' === $url
			? ''
			: '<p><a href="' . esc_url( $url ) . '">' . esc_html( $action_label ) . '</a></p>';

		return array(
			'label'       => $label,
			'status'      => $status,
			'badge'       => array(
				'label' => __( 'Payments', 'dragon-checkout-guard' ),
				'color' => 'blue',
			),
			'description' => '<p>' . esc_html( $description ) . '</p>',
			'actions'     => $actions,
			'test'        => $test_id,
		);
	}
}
