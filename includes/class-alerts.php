<?php
/**
 * Email alerts after a check that found changes on the payment pages.
 *
 * @package DragonCheckoutGuard
 */

namespace DragonCheckoutGuard;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * One email per completed scan, listing what changed since the previous
 * check: new scripts, scripts whose content changed (with the plain-language
 * reason the inventory shows), scripts that two scan reads of a page in a
 * row did not see, and response-header drift.
 *
 * What changed is read back from `dcg_events` past a stored event-id cursor
 * rather than collected from in-request actions: a scan's own page loads
 * run in a separate request (the loopback), and passive capture between
 * scans records discoveries in shoppers' requests, so only the table sees
 * all of them. The cursor is stored when the plugin starts (`prime()`), so
 * the first check reports what was recorded before it. It moves on after
 * every check whatever the outcome, so a change is reported once; a failed
 * send is recorded (option, event and the check record) and shown on the
 * plugin's screen instead.
 *
 * `Scanner::run_locked()` calls `prime()` before a run and `after_check()`
 * before it writes the run's check record, so the record can say whether
 * the alert went out.
 */
class Alerts {

	/**
	 * Option holding the id of the last `dcg_events` row an alert covered.
	 */
	const CURSOR_OPTION = 'dragoncheckoutguard_alert_cursor';

	/**
	 * Option holding, per page key, the script ids scan reads of that page
	 * have seen (`ids`) and, for each id the latest reads did not see, how
	 * many in a row missed it (`misses`).
	 */
	const SNAPSHOT_OPTION = 'dragoncheckoutguard_alert_page_scripts';

	/**
	 * Option holding the ids of events past the cursor that an alert has
	 * already covered.
	 */
	const REPORTED_OPTION = 'dragoncheckoutguard_alert_reported';

	/**
	 * Seconds after which an event row counts as settled: any row with a
	 * lower id that is still not visible by then is taken as never coming.
	 */
	const SETTLE_SECONDS = 60;

	/**
	 * Scan reads in a row that must miss a script before it is reported as
	 * removed from a page.
	 */
	const MISSES_TO_REPORT = 2;

	/**
	 * Option holding the outcome of the last alert send.
	 */
	const LAST_OPTION = 'dragoncheckoutguard_last_alert';

	/**
	 * The add-on class whose presence means alerts are left to the add-on.
	 */
	const ADDON_CLASS = 'DragonCheckoutGuardPro\Plugin';

	/**
	 * Event types an alert reports.
	 */
	const EVENT_TYPES = array( 'discovered', 'changed', 'headers_changed' );

	/**
	 * Most events read for one alert. Anything past it is reported by the
	 * next check, since the cursor only moves past what was read.
	 */
	const MAX_EVENTS = 500;

	/**
	 * Most lines listed per section of the email; the rest are counted.
	 */
	const MAX_LINES = 25;

	/**
	 * Longest text kept from a script name or reason in one email line.
	 */
	const MAX_LINE_LENGTH = 300;

	/**
	 * Check-record codes for an alert: emailed to every recipient, to some,
	 * to none, nothing to report, alerts switched off, left to the add-on,
	 * or no valid address to send to.
	 */
	const OUTCOMES = array( 'sent', 'partial', 'failed', 'none', 'off', 'addon', 'no_recipients' );

	/**
	 * Outcomes the plugin's screen shows as a problem until it is resolved.
	 */
	const PROBLEM_OUTCOMES = array( 'partial', 'failed', 'no_recipients' );

	/**
	 * Whether the separate add-on is active, in which case this class sends
	 * no alerts and leaves them to the add-on.
	 *
	 * @return bool
	 */
	public static function addon_active(): bool {
		return class_exists( self::ADDON_CLASS );
	}

	/**
	 * The addresses alerts go to: the stored list, or the site admin email
	 * when the list is empty. Pure.
	 *
	 * @param mixed  $stored      The `alert_emails` setting.
	 * @param string $admin_email The site admin email.
	 * @return array<int,string>
	 */
	public static function recipients( $stored, string $admin_email ): array {
		$emails = array();

		foreach ( is_array( $stored ) ? $stored : array() as $email ) {
			if ( is_string( $email ) && '' !== $email && is_email( $email ) ) {
				$emails[] = $email;
			}
		}

		if ( array() === $emails && '' !== $admin_email && is_email( $admin_email ) ) {
			$emails[] = $admin_email;
		}

		return array_values( array_unique( $emails ) );
	}

	/**
	 * Script ids in the previous snapshot of a page that this scan did not
	 * see. Pure.
	 *
	 * @param array<int,mixed> $previous Ids seen by the previous full read.
	 * @param array<int,mixed> $current  Ids seen by this one.
	 * @return array<int,int>
	 */
	public static function removed_ids( array $previous, array $current ): array {
		$previous = array_map( 'intval', $previous );
		$current  = array_map( 'intval', $current );

		return array_values( array_diff( array_unique( $previous ), $current ) );
	}

	/**
	 * A page's next stored entry after a scan read it in full, and the
	 * script ids now reported as removed from it. Pure.
	 *
	 * A script the read did not see is reported only once
	 * `MISSES_TO_REPORT` reads in a row have missed it, and is then dropped
	 * from the entry, so it is reported once. Until then it stays in the
	 * entry with its miss count; a read that sees it again forgets the
	 * misses.
	 *
	 * @param mixed            $previous The stored entry: `ids` and `misses`, a plain id
	 *                                   list, or null for a page not read before.
	 * @param array<int,mixed> $current  Ids this read recorded.
	 * @return array{entry:array{ids:array<int,int>,misses:array<int,int>},removed:array<int,int>}
	 */
	public static function next_snapshot( $previous, array $current ): array {
		$current = self::id_list( $current );

		if ( ! is_array( $previous ) ) {
			return array(
				'entry'   => array(
					'ids'    => $current,
					'misses' => array(),
				),
				'removed' => array(),
			);
		}

		if ( isset( $previous['ids'] ) && is_array( $previous['ids'] ) ) {
			$previous_ids = $previous['ids'];
			$misses       = isset( $previous['misses'] ) && is_array( $previous['misses'] ) ? $previous['misses'] : array();
		} else {
			$previous_ids = $previous;
			$misses       = array();
		}

		$ids         = $current;
		$next_misses = array();
		$removed     = array();

		foreach ( self::removed_ids( self::id_list( $previous_ids ), $current ) as $id ) {
			$count = (int) ( $misses[ $id ] ?? 0 ) + 1;

			if ( $count >= self::MISSES_TO_REPORT ) {
				$removed[] = $id;
				continue;
			}

			$ids[]              = $id;
			$next_misses[ $id ] = $count;
		}

		sort( $ids );
		ksort( $next_misses );

		return array(
			'entry'   => array(
				'ids'    => $ids,
				'misses' => $next_misses,
			),
			'removed' => $removed,
		);
	}

	/**
	 * Where the event cursor moves after a read, and which ids past it have
	 * been reported. Pure.
	 *
	 * The cursor moves only up to `$settled`, the newest event old enough
	 * that no row below it can still be waiting to commit: a shopper's
	 * request can take an id, and commit it, after a later row is already
	 * visible. Events read past that point are reported now and their ids
	 * kept, so the next check skips them while still reading any row that
	 * committed late below them. A truncated read never moves the cursor
	 * past its last row. With no settled point (the read failed) the
	 * cursor moves past everything read.
	 *
	 * @param int              $cursor    The stored cursor.
	 * @param int|null         $settled   Newest event id older than `SETTLE_SECONDS`, or null.
	 * @param array<int,mixed> $read_ids  Ids of the events this check read.
	 * @param bool             $truncated Whether the read stopped at its limit.
	 * @param array<int,mixed> $reported  Ids past the cursor already reported.
	 * @return array{cursor:int,reported:array<int,int>}
	 */
	public static function advance( int $cursor, ?int $settled, array $read_ids, bool $truncated, array $reported ): array {
		$read_ids = self::id_list( $read_ids );
		$last     = array() === $read_ids ? $cursor : (int) max( $read_ids );

		if ( null === $settled ) {
			$target = $last;
		} else {
			$target = $truncated ? min( $settled, $last ) : $settled;
		}

		$next = max( $cursor, $target );
		$kept = array();

		foreach ( self::id_list( array_merge( $reported, $read_ids ) ) as $id ) {
			if ( $id > $next ) {
				$kept[] = $id;
			}
		}

		return array(
			'cursor'   => $next,
			'reported' => array_slice( $kept, -2 * self::MAX_EVENTS ),
		);
	}

	/**
	 * The alert report: what changed, grouped by kind. Pure apart from the
	 * label helpers it calls.
	 *
	 * Each section is keyed so a script counts once however many events it
	 * has (a page's headers by page key, keeping the newest diff). A
	 * `changed` event that only records the 1.0.7 fingerprint format
	 * upgrade is not a change to the script and is left out.
	 *
	 * @param array<int,array<string,mixed>> $events  `dcg_events` rows, oldest first, payloads decoded.
	 * @param array<string,array<int,int>>   $removed Page key => script ids no longer seen there.
	 * @param callable                       $row_for Script id => `dcg_scripts` row or null.
	 * @return array{new:array<int,array<string,string>>,changed:array<int,array<string,string>>,removed:array<int,array<string,string>>,headers:array<string,array<string,mixed>>}
	 */
	public static function build( array $events, array $removed, callable $row_for ): array {
		$report = array(
			'new'     => array(),
			'changed' => array(),
			'removed' => array(),
			'headers' => array(),
		);

		foreach ( $events as $event ) {
			if ( ! is_array( $event ) ) {
				continue;
			}

			$type      = (string) ( $event['event'] ?? '' );
			$payload   = isset( $event['payload'] ) && is_array( $event['payload'] ) ? $event['payload'] : array();
			$script_id = (int) ( $event['script_id'] ?? 0 );

			if ( 'headers_changed' === $type ) {
				$page_key = (string) ( $payload['page_key'] ?? '' );
				$diff     = isset( $payload['diff'] ) && is_array( $payload['diff'] ) ? $payload['diff'] : array();

				if ( '' === $page_key ) {
					continue;
				}

				$report['headers'][ $page_key ] = array(
					'page'    => self::clean( Admin::page_label( $page_key ) ),
					'added'   => self::header_names( $diff['added'] ?? array() ),
					'removed' => self::header_names( $diff['removed'] ?? array() ),
					'changed' => self::header_names( $diff['changed'] ?? array() ),
				);
				continue;
			}

			if ( $script_id < 1 ) {
				continue;
			}

			if ( 'discovered' === $type && ! isset( $report['new'][ $script_id ] ) ) {
				$row = $row_for( $script_id );

				$report['new'][ $script_id ] = array(
					'script' => self::script_name( is_array( $row ) ? $row : array(), (string) ( $payload['src_display'] ?? '' ) ),
					'page'   => self::clean( Admin::page_label( (string) ( $payload['page_key'] ?? '' ) ) ),
				);
				continue;
			}

			if ( 'changed' === $type ) {
				if ( 'fingerprint_upgrade' === ( $payload['reason'] ?? '' ) ) {
					continue;
				}

				$row    = $row_for( $script_id );
				$row    = is_array( $row ) ? $row : array();
				$reason = Admin::change_explanation( $payload, $row, (string) ( $event['created_at'] ?? '' ) );

				$report['changed'][ $script_id ] = array(
					'script' => self::script_name( $row, '' ),
					'reason' => self::clean( '' !== $reason ? $reason : Admin::event_label( 'changed', $payload ) ),
				);
			}
		}

		foreach ( $removed as $page_key => $ids ) {
			foreach ( (array) $ids as $id ) {
				$id = (int) $id;

				if ( $id < 1 || isset( $report['removed'][ $id ] ) ) {
					continue;
				}

				$row = $row_for( $id );

				if ( ! is_array( $row ) ) {
					continue;
				}

				$report['removed'][ $id ] = array(
					'script' => self::script_name( $row, '' ),
					'page'   => self::clean( Admin::page_label( (string) $page_key ) ),
				);
			}
		}

		return $report;
	}

	/**
	 * Whether a report has nothing in it. Pure.
	 *
	 * @param array<string,array<mixed>> $report See `build()`.
	 * @return bool
	 */
	public static function is_empty( array $report ): bool {
		foreach ( array( 'new', 'changed', 'removed', 'headers' ) as $section ) {
			if ( ! empty( $report[ $section ] ) ) {
				return false;
			}
		}

		return true;
	}

	/**
	 * The plain-text email for a report. Pure apart from translation.
	 *
	 * Script names and reasons come from the payment pages, which this
	 * plugin does not control, so none of them goes into the subject, and
	 * every line has control characters (line breaks included) removed and
	 * its length capped by `build()`.
	 *
	 * @param array<string,array<mixed>> $report     See `build()`.
	 * @param string                     $site       Site name.
	 * @param string                     $checked_at When the check finished, UTC `Y-m-d H:i:s`.
	 * @param string                     $link       Plugin screen URL.
	 * @param bool                       $first      Whether this is the first check on the site.
	 * @return array{subject:string,body:string}
	 */
	public static function render( array $report, string $site, string $checked_at, string $link, bool $first = false ): array {
		$new     = count( $report['new'] ?? array() );
		$changed = count( $report['changed'] ?? array() );
		$removed = count( $report['removed'] ?? array() );
		$headers = count( $report['headers'] ?? array() );

		$parts = array();

		if ( $new > 0 ) {
			/* translators: %s: number of scripts. */
			$parts[] = sprintf( _n( '%s new script', '%s new scripts', $new, 'dragon-checkout-guard' ), number_format_i18n( $new ) );
		}

		if ( $changed > 0 ) {
			/* translators: %s: number of scripts. */
			$parts[] = sprintf( _n( '%s changed script', '%s changed scripts', $changed, 'dragon-checkout-guard' ), number_format_i18n( $changed ) );
		}

		if ( $removed > 0 ) {
			/* translators: %s: number of scripts. */
			$parts[] = sprintf( _n( '%s removed script', '%s removed scripts', $removed, 'dragon-checkout-guard' ), number_format_i18n( $removed ) );
		}

		if ( $headers > 0 ) {
			/* translators: %s: number of payment pages. */
			$parts[] = sprintf( _n( 'header changes on %s page', 'header changes on %s pages', $headers, 'dragon-checkout-guard' ), number_format_i18n( $headers ) );
		}

		$summary = implode( wp_get_list_item_separator(), $parts );

		if ( $first ) {
			$subject = sprintf(
				/* translators: 1: site name, 2: list of what the check found, e.g. "12 new scripts". */
				__( '[%1$s] First payment page check: %2$s', 'dragon-checkout-guard' ),
				self::clean( $site ),
				$summary
			);
			$intro = __( 'This is the first check Dragon Checkout Guard has run on this site. Below are the scripts recorded on your payment pages since the plugin started: review and authorise the ones you expect, and investigate any you do not.', 'dragon-checkout-guard' );
		} else {
			$subject = sprintf(
				/* translators: 1: site name, 2: list of what changed, e.g. "2 new scripts, 1 changed script". */
				__( '[%1$s] Payment page changes found: %2$s', 'dragon-checkout-guard' ),
				self::clean( $site ),
				$summary
			);
			$intro = __( 'Dragon Checkout Guard found changes on the payment pages of this site since the previous check. Review each one: authorise it if you expected it, and investigate it if you did not.', 'dragon-checkout-guard' );
		}

		$lines = array( $intro, '' );

		if ( $new > 0 ) {
			/* translators: %s: number of scripts. */
			$lines[] = sprintf( _n( '%s new script:', '%s new scripts:', $new, 'dragon-checkout-guard' ), number_format_i18n( $new ) );
			$lines   = array_merge( $lines, self::section_lines( $report['new'], 'page' ) );
		}

		if ( $changed > 0 ) {
			/* translators: %s: number of scripts. */
			$lines[] = sprintf( _n( '%s changed script:', '%s changed scripts:', $changed, 'dragon-checkout-guard' ), number_format_i18n( $changed ) );
			$lines   = array_merge( $lines, self::section_lines( $report['changed'], 'reason' ) );
		}

		if ( $removed > 0 ) {
			/* translators: %s: number of scripts. */
			$lines[] = sprintf( _n( '%s script not seen by the last two checks of a page where an earlier check found it:', '%s scripts not seen by the last two checks of a page where an earlier check found them:', $removed, 'dragon-checkout-guard' ), number_format_i18n( $removed ) );
			$lines   = array_merge( $lines, self::section_lines( $report['removed'], 'page' ) );
		}

		if ( $headers > 0 ) {
			$lines[] = __( 'Response headers that differ from the accepted baseline:', 'dragon-checkout-guard' );
			$lines   = array_merge( $lines, self::header_lines( $report['headers'] ) );
		}

		$timestamp = strtotime( $checked_at . ' UTC' );

		if ( false !== $timestamp ) {
			$lines[] = sprintf(
				/* translators: %s: date and time in UTC. */
				__( 'Check finished: %s UTC', 'dragon-checkout-guard' ),
				wp_date( 'Y-m-d H:i', $timestamp, new \DateTimeZone( 'UTC' ) )
			);
		}

		$lines[] = sprintf(
			/* translators: %s: URL of the plugin screen. */
			__( 'Review the changes: %s', 'dragon-checkout-guard' ),
			$link
		);

		return array(
			'subject' => $subject,
			'body'    => implode( "\n", $lines ),
		);
	}

	/**
	 * The test email. Pure apart from translation.
	 *
	 * @param string $site Site name.
	 * @param string $link Plugin screen URL.
	 * @return array{subject:string,body:string}
	 */
	public static function render_test( string $site, string $link ): array {
		return array(
			'subject' => sprintf(
				/* translators: %s: site name. */
				__( '[%s] Test alert from Dragon Checkout Guard', 'dragon-checkout-guard' ),
				self::clean( $site )
			),
			'body'    => implode(
				"\n",
				array(
					__( 'This is a test alert from Dragon Checkout Guard. Change alerts for this site\'s payment pages are sent to this address after any check that finds a new, changed or removed script, or a response header change.', 'dragon-checkout-guard' ),
					'',
					$link,
				)
			),
		);
	}

	/**
	 * A send's outcome code. Pure.
	 *
	 * @param int $delivered  Recipients `wp_mail()` accepted.
	 * @param int $recipients Recipients tried.
	 * @return string `sent`, `partial`, `failed` or `no_recipients`.
	 */
	public static function outcome( int $delivered, int $recipients ): string {
		if ( $recipients < 1 ) {
			return 'no_recipients';
		}

		if ( $delivered >= $recipients ) {
			return 'sent';
		}

		return $delivered > 0 ? 'partial' : 'failed';
	}

	/**
	 * Store the cursor when there is none, at the newest event so far: on
	 * activation and on `init` (see `Installer`), and before a scan as a
	 * fallback. The first alert then covers what was recorded from that
	 * moment, shoppers' pageviews included, and not the whole event history
	 * of a site that ran an earlier version.
	 *
	 * The option is autoloaded, so the check `init` makes is free once it
	 * exists.
	 */
	public static function prime(): void {
		if ( false !== get_option( self::CURSOR_OPTION, false ) ) {
			return;
		}

		$max = Events::max_id();

		if ( null !== $max ) {
			update_option( self::CURSOR_OPTION, $max, true );
		}
	}

	/**
	 * Build and send the alert for a completed check.
	 *
	 * The cursor and the page snapshots move on whether or not an email
	 * goes out (alerts off, the add-on active, or nothing to report), so
	 * turning alerts back on never sends a backlog. A check with nothing to
	 * report, or a send that reaches every recipient, ends the screen's
	 * warning about an earlier failed send.
	 *
	 * @param array<string,mixed>          $summary The run's own summary (`keys`, `finished`).
	 * @param array<string,array<int,int>|null> $seen Page key => ids of the scripts the
	 *                                               scan's own read of that page recorded,
	 *                                               or null when they are not known.
	 * @param bool                         $first   Whether no check had completed on the site before.
	 * @param callable|null                $mailer  Mail function with `wp_mail()`'s signature; tests only.
	 * @return string One of `OUTCOMES`.
	 */
	public static function after_check( array $summary, array $seen = array(), bool $first = false, ?callable $mailer = null ): string {
		$removed = self::refresh_snapshots( $summary, $seen );
		$events  = self::new_events();

		if ( self::addon_active() ) {
			return 'addon';
		}

		if ( empty( Settings::get( 'alerts_enabled' ) ) ) {
			return 'off';
		}

		$report = self::build( $events, $removed, array( Script_Store::class, 'get' ) );

		if ( self::is_empty( $report ) ) {
			self::resolve_problem();

			return 'none';
		}

		$message = self::render( $report, self::site_name(), (string) ( $summary['finished'] ?? '' ), self::link(), $first );
		$result  = self::deliver( $message, $mailer );
		$outcome = self::outcome( $result['delivered'], $result['recipients'] );

		$counts = array(
			'new'     => count( $report['new'] ),
			'changed' => count( $report['changed'] ),
			'removed' => count( $report['removed'] ),
			'headers' => count( $report['headers'] ),
		);

		update_option(
			self::LAST_OPTION,
			array(
				'at'         => current_time( 'mysql', true ),
				'outcome'    => $outcome,
				'delivered'  => $result['delivered'],
				'recipients' => $result['recipients'],
				'error'      => $result['error'],
				'counts'     => $counts,
			),
			false
		);

		Events::record(
			'sent' === $outcome ? 'alert_sent' : 'alert_failed',
			null,
			array_merge(
				$counts,
				array(
					'outcome'    => $outcome,
					'delivered'  => $result['delivered'],
					'recipients' => $result['recipients'],
					'error'      => $result['error'],
				)
			)
		);

		return $outcome;
	}

	/**
	 * Send the test email to every recipient.
	 *
	 * @param callable|null $mailer Mail function with `wp_mail()`'s signature; tests only.
	 * @return array{delivered:int,recipients:int,error:string}
	 */
	public static function send_test( ?callable $mailer = null ): array {
		$result = self::deliver( self::render_test( self::site_name(), self::link() ), $mailer );

		if ( 'sent' === self::outcome( $result['delivered'], $result['recipients'] ) ) {
			self::resolve_problem();
		}

		return $result;
	}

	/**
	 * Mark a stored failed or partial send as resolved, so the plugin's
	 * screen stops warning about it. The record itself is kept: the Settings
	 * tab still shows that send, and the check record of the check it
	 * belonged to still says the alert was not delivered.
	 */
	private static function resolve_problem(): void {
		$last = get_option( self::LAST_OPTION, array() );

		if ( ! is_array( $last )
			|| ! in_array( $last['outcome'] ?? '', self::PROBLEM_OUTCOMES, true )
			|| '' !== (string) ( $last['resolved'] ?? '' )
		) {
			return;
		}

		$last['resolved'] = current_time( 'mysql', true );

		update_option( self::LAST_OPTION, $last, false );
	}

	/**
	 * The last alert send, normalised, or null when none has been tried.
	 * `resolved` is when a later check or test alert ended the warning about
	 * a failed or partial send, or empty.
	 *
	 * @return array{at:string,outcome:string,delivered:int,recipients:int,error:string,resolved:string}|null
	 */
	public static function last(): ?array {
		$last = get_option( self::LAST_OPTION, array() );

		if ( ! is_array( $last ) || ! isset( $last['outcome'] ) || ! in_array( $last['outcome'], self::OUTCOMES, true ) ) {
			return null;
		}

		return array(
			'at'         => (string) ( $last['at'] ?? '' ),
			'outcome'    => (string) $last['outcome'],
			'delivered'  => (int) ( $last['delivered'] ?? 0 ),
			'recipients' => (int) ( $last['recipients'] ?? 0 ),
			'error'      => (string) ( $last['error'] ?? '' ),
			'resolved'   => (string) ( $last['resolved'] ?? '' ),
		);
	}

	/**
	 * Email one message to each recipient separately, so no recipient sees
	 * the others' addresses, and count how many `wp_mail()` accepted. The
	 * first failure reason core reports through `wp_mail_failed` is kept. A
	 * send that throws (a mail plugin or a `phpmailer_init` callback) counts
	 * as not delivered, with its message as the reason, and the remaining
	 * recipients are still tried.
	 *
	 * @param array{subject:string,body:string} $message Rendered message.
	 * @param callable|null                     $mailer  Mail function; `wp_mail` when null.
	 * @return array{delivered:int,recipients:int,error:string}
	 */
	private static function deliver( array $message, ?callable $mailer ): array {
		$mailer     = $mailer ?? 'wp_mail';
		$recipients = self::recipients( Settings::get( 'alert_emails' ), (string) get_option( 'admin_email', '' ) );
		$delivered  = 0;
		$error      = '';

		$capture = static function ( $wp_error ) use ( &$error ): void {
			if ( '' === $error && is_object( $wp_error ) && method_exists( $wp_error, 'get_error_message' ) ) {
				$error = self::clean( wp_strip_all_tags( (string) $wp_error->get_error_message() ) );
			}
		};

		add_action( 'wp_mail_failed', $capture );

		try {
			foreach ( $recipients as $email ) {
				try {
					if ( call_user_func( $mailer, $email, $message['subject'], $message['body'], array( 'Content-Type: text/plain; charset=UTF-8' ) ) ) {
						++$delivered;
					}
				} catch ( \Throwable $e ) {
					if ( '' === $error ) {
						$error = self::clean( wp_strip_all_tags( $e->getMessage() ) );
					}

					if ( '' === $error ) {
						$error = __( 'The email could not be sent.', 'dragon-checkout-guard' );
					}
				}
			}
		} finally {
			remove_action( 'wp_mail_failed', $capture );
		}

		return array(
			'delivered'  => $delivered,
			'recipients' => count( $recipients ),
			'error'      => $error,
		);
	}

	/**
	 * The detection events past the cursor that no alert has covered yet,
	 * with the cursor and the covered ids moved on (see `advance()`). A
	 * failed read returns nothing and leaves both, so the next check
	 * reports them.
	 *
	 * @return array<int,array<string,mixed>>
	 */
	private static function new_events(): array {
		$cursor = get_option( self::CURSOR_OPTION, false );

		if ( ! is_numeric( $cursor ) ) {
			self::prime();
			return array();
		}

		$cursor   = (int) $cursor;
		$stored   = get_option( self::REPORTED_OPTION, array() );
		$reported = self::id_list( is_array( $stored ) ? $stored : array() );
		$settled  = Events::max_id_before( gmdate( 'Y-m-d H:i:s', time() - self::SETTLE_SECONDS ) );
		$limit    = self::MAX_EVENTS + count( $reported );
		$events   = Events::since( $cursor, self::EVENT_TYPES, $limit );

		if ( null === $events ) {
			return array();
		}

		$read_ids = array();
		$fresh    = array();

		foreach ( $events as $event ) {
			$id         = (int) ( $event['id'] ?? 0 );
			$read_ids[] = $id;

			if ( ! in_array( $id, $reported, true ) ) {
				$fresh[] = $event;
			}
		}

		$next = self::advance( $cursor, $settled, $read_ids, count( $events ) >= $limit, $reported );

		if ( $next['cursor'] !== $cursor ) {
			update_option( self::CURSOR_OPTION, $next['cursor'], true );
		}

		if ( array() === $next['reported'] ) {
			if ( array() !== $reported ) {
				delete_option( self::REPORTED_OPTION );
			}
		} elseif ( $next['reported'] !== $reported ) {
			update_option( self::REPORTED_OPTION, $next['reported'], false );
		}

		return $fresh;
	}

	/**
	 * Compare the scripts this check's own read of each page recorded with
	 * that page's stored entry, store the new entry, and return the ids now
	 * reported as removed (see `next_snapshot()`).
	 *
	 * Only the scan's own reads count. Shoppers' pageviews are left out:
	 * a script only some visitors load (signed in, a full cart) would
	 * otherwise come and go between checks. Only a page read in full with a
	 * known script list counts too: a page that was skipped, redirected or
	 * read in part says nothing about which scripts left it, and keeps its
	 * entry. The first full read of a page only records it.
	 *
	 * @param array<string,mixed>               $summary The run's own summary.
	 * @param array<string,array<int,int>|null> $seen    See `after_check()`.
	 * @return array<string,array<int,int>> Page key => removed script ids.
	 */
	private static function refresh_snapshots( array $summary, array $seen ): array {
		$stored    = get_option( self::SNAPSHOT_OPTION, array() );
		$snapshots = is_array( $stored ) ? $stored : array();
		$removed   = array();
		$touched   = false;

		foreach ( (array) ( $summary['keys'] ?? array() ) as $page_key => $result ) {
			$page_key = (string) $page_key;
			$current  = $seen[ $page_key ] ?? null;

			if ( ! is_array( $result ) || 'read' !== Scanner::page_record_status( $result ) || ! is_array( $current ) ) {
				continue;
			}

			$next = self::next_snapshot( $snapshots[ $page_key ] ?? null, $current );

			if ( array() !== $next['removed'] ) {
				$removed[ $page_key ] = $next['removed'];
			}

			$snapshots[ $page_key ] = $next['entry'];
			$touched                = true;
		}

		$in_scope = array_intersect_key( $snapshots, Scope::enabled_keys() );

		if ( $touched || count( $in_scope ) !== count( $snapshots ) ) {
			update_option( self::SNAPSHOT_OPTION, $in_scope, false );
		}

		return $removed;
	}

	/**
	 * Positive integer ids, unique and sorted. Pure.
	 *
	 * @param array<int,mixed> $ids Ids.
	 * @return array<int,int>
	 */
	private static function id_list( array $ids ): array {
		$list = array();

		foreach ( $ids as $id ) {
			if ( is_numeric( $id ) && (int) $id > 0 ) {
				$list[] = (int) $id;
			}
		}

		$list = array_values( array_unique( $list ) );
		sort( $list );

		return $list;
	}

	/**
	 * A script's name for an email line.
	 *
	 * @param array<string,mixed> $row      `dcg_scripts` row, or empty.
	 * @param string              $fallback Name to use when there is no row.
	 * @return string
	 */
	private static function script_name( array $row, string $fallback ): string {
		$name = array() !== $row ? Export::script_label( $row ) : $fallback;

		return self::clean( '' !== $name ? $name : __( 'Unknown script', 'dragon-checkout-guard' ) );
	}

	/**
	 * The header names in one part of a header diff.
	 *
	 * @param mixed $part Header name => value map.
	 * @return array<int,string>
	 */
	private static function header_names( $part ): array {
		$names = array();

		foreach ( array_keys( is_array( $part ) ? $part : array() ) as $name ) {
			$names[] = self::clean( (string) $name );
		}

		return $names;
	}

	/**
	 * Lines for a script section, capped at `MAX_LINES` with a count of the
	 * rest.
	 *
	 * @param array<int,array<string,string>> $items  Section items.
	 * @param string                          $detail `page` or `reason`.
	 * @return array<int,string>
	 */
	private static function section_lines( array $items, string $detail ): array {
		$lines = array();

		foreach ( array_slice( $items, 0, self::MAX_LINES ) as $item ) {
			if ( 'reason' === $detail ) {
				$lines[] = sprintf(
					/* translators: 1: script name or address, 2: why it counts as changed. */
					_x( '- %1$s: %2$s', 'alert email line: script and reason', 'dragon-checkout-guard' ),
					$item['script'],
					$item['reason']
				);
				continue;
			}

			$lines[] = '' === $item['page'] ? '- ' . $item['script'] : sprintf(
				/* translators: 1: script name or address, 2: payment page name. */
				__( '- %1$s (page: %2$s)', 'dragon-checkout-guard' ),
				$item['script'],
				$item['page']
			);
		}

		$lines   = array_merge( $lines, self::more_line( count( $items ) ) );
		$lines[] = '';

		return $lines;
	}

	/**
	 * Lines for the header section.
	 *
	 * @param array<string,array<string,mixed>> $pages Page key => header drift.
	 * @return array<int,string>
	 */
	private static function header_lines( array $pages ): array {
		$lines = array();

		foreach ( array_slice( $pages, 0, self::MAX_LINES ) as $page ) {
			$parts = array();

			if ( ! empty( $page['added'] ) ) {
				/* translators: %s: list of header names. */
				$parts[] = sprintf( __( 'added %s', 'dragon-checkout-guard' ), implode( wp_get_list_item_separator(), $page['added'] ) );
			}

			if ( ! empty( $page['removed'] ) ) {
				/* translators: %s: list of header names. */
				$parts[] = sprintf( __( 'removed %s', 'dragon-checkout-guard' ), implode( wp_get_list_item_separator(), $page['removed'] ) );
			}

			if ( ! empty( $page['changed'] ) ) {
				/* translators: %s: list of header names. */
				$parts[] = sprintf( __( 'changed %s', 'dragon-checkout-guard' ), implode( wp_get_list_item_separator(), $page['changed'] ) );
			}

			$lines[] = sprintf(
				/* translators: 1: payment page name, 2: what changed, e.g. "added x-frame-options; changed content-security-policy". */
				_x( '- %1$s: %2$s', 'alert email line: page and header changes', 'dragon-checkout-guard' ),
				$page['page'],
				array() === $parts ? __( 'back to the accepted baseline', 'dragon-checkout-guard' ) : implode( '; ', $parts )
			);
		}

		$lines   = array_merge( $lines, self::more_line( count( $pages ) ) );
		$lines[] = '';

		return $lines;
	}

	/**
	 * The "...and N more" line for a section longer than `MAX_LINES`.
	 *
	 * @param int $total Items in the section.
	 * @return array<int,string>
	 */
	private static function more_line( int $total ): array {
		$rest = $total - self::MAX_LINES;

		if ( $rest < 1 ) {
			return array();
		}

		return array(
			sprintf(
				/* translators: %s: number of further items not listed. */
				_n( '...and %s more', '...and %s more', $rest, 'dragon-checkout-guard' ),
				number_format_i18n( $rest )
			),
		);
	}

	/**
	 * Text for one line of a plain-text email: control characters (line
	 * breaks included) replaced, spaces collapsed, length capped.
	 *
	 * @param string $text Text.
	 * @return string
	 */
	private static function clean( string $text ): string {
		$text = trim( (string) preg_replace( '/[\x00-\x1F\x7F]+/', ' ', $text ) );
		$text = (string) preg_replace( '/ {2,}/', ' ', $text );

		if ( mb_strlen( $text ) > self::MAX_LINE_LENGTH ) {
			$text = mb_substr( $text, 0, self::MAX_LINE_LENGTH ) . '...';
		}

		return $text;
	}

	/**
	 * The site's name for the subject line, decoded (core stores it
	 * HTML-escaped and a subject is plain text), or its host when empty.
	 *
	 * @return string
	 */
	private static function site_name(): string {
		$name = trim( wp_specialchars_decode( (string) get_bloginfo( 'name' ), ENT_QUOTES ) );

		if ( '' !== $name ) {
			return $name;
		}

		$host = wp_parse_url( home_url( '/' ), PHP_URL_HOST );

		return is_string( $host ) ? $host : '';
	}

	/**
	 * The plugin screen URL an alert links to.
	 *
	 * @return string
	 */
	private static function link(): string {
		return Admin::url( array( 'tab' => 'inventory' ) );
	}
}
