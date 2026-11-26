<?php
/**
 * Assessor-ready exports: the script inventory, the check record, and the
 * CSV writer they share.
 *
 * @package DragonCheckoutGuard
 */

namespace DragonCheckoutGuard;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Turns what the plugin has recorded into the two documents an assessor asks
 * for: the inventory of scripts on the payment pages (PCI DSS 6.4.3) and the
 * record of the checks that were run over them (11.6.1).
 *
 * The row builders (`inventory_rows()`, `evidence_rows()`, `csv()`) are pure:
 * every database read and every user/page lookup happens in the collectors
 * below and is handed in, so the shape of the evidence is unit tested and the
 * printable report, the CSVs and WP-CLI all render from the same rows.
 *
 * `type`, `party` and `outcome` are deliberately untranslated: they are
 * machine-stable values in a file that is filed as evidence and read months
 * later, possibly on a site whose admin language has changed since.
 */
class Export {

	/**
	 * Inventory columns, in output order. The CSV header is built from a
	 * row's keys, so this is also the header.
	 */
	const INVENTORY_COLUMNS = array(
		'script',
		'type',
		'party',
		'pages',
		'source',
		'provider',
		'owner',
		'business_purpose',
		'justification',
		'status',
		'changed_since_authorised',
		'authorised_by',
		'authorised_at',
		'integrity_method',
		'current_hash',
		'last_checked',
		'review_due',
		'first_seen',
		'last_seen',
		'integrity_error',
	);

	/**
	 * Every `outcome` a check-record row can carry.
	 */
	const OUTCOMES = array(
		'no change',
		'changes recorded',
		'header changes recorded',
		'script and header changes recorded',
		'incomplete',
	);

	/**
	 * Check-record columns, in output order.
	 */
	const EVIDENCE_COLUMNS = array(
		'checked_at',
		'trigger',
		'pages_checked',
		'scripts_checked',
		'new_scripts',
		'changes_detected',
		'outstanding_changes',
		'headers_outstanding',
		'outcome',
		'pages_read',
		'pages_not_read',
		'hashes_checked',
		'alert',
	);

	/**
	 * `page_status` codes (see `Scanner::page_record_status()`) that mean
	 * the page's own response was read.
	 */
	const READ_PAGE_STATUSES = array( 'read', 'read_incomplete' );

	/**
	 * `page_status` codes that are neither read nor a failure: a page a
	 * loopback scan cannot reach by design (Order Pay needs a real order,
	 * Add Payment Method a signed-in customer).
	 */
	const PASSIVE_PAGE_STATUSES = array( 'skipped', 'needs_login' );

	/**
	 * How many days of check record the evidence export covers by default.
	 */
	const EVIDENCE_DAYS = 90;

	/**
	 * Rows fetched per database round trip while collecting an export.
	 */
	const PAGE_SIZE = 500;

	/**
	 * Hard ceiling on rows in one export. An export that silently stopped
	 * short would be worse than one that stops and says so, so every caller
	 * of the collectors below reports the `truncated` flag they return.
	 */
	const MAX_ROWS = 5000;

	/**
	 * Build the 6.4.3 inventory rows.
	 *
	 * Pure: `$scripts` is what `Script_Store::query()` returned, `$pages_for`
	 * what `Script_Store::pages_for()` returned, and the two maps carry the
	 * lookups that would otherwise need a database.
	 *
	 * With `$machine` set the rows are for the CSV: every coded column
	 * (pages, source, status, integrity method, integrity error) carries
	 * its raw stored code, so the file reads the same on every site
	 * whatever its language. Without it the coded columns carry the
	 * translated labels the printable report and the Pro pack display.
	 *
	 * @param array<int,array<string,mixed>>                 $scripts     `dcg_scripts` rows.
	 * @param array<int,array<string,array<int,string>>>     $pages_for   Script id => page key => source types.
	 * @param array<int,string>                              $user_names  User id => display name.
	 * @param array<string,string>                           $page_labels Page key => label.
	 * @param bool                                           $machine     Raw codes for the CSV instead of labels.
	 * @return array<int,array<string,string>>
	 */
	public static function inventory_rows( array $scripts, array $pages_for, array $user_names = array(), array $page_labels = array(), bool $machine = false ): array {
		$rows = array();

		foreach ( $scripts as $script ) {
			if ( ! is_array( $script ) ) {
				continue;
			}

			$id          = (int) ( $script['id'] ?? 0 );
			$src         = (string) ( $script['src'] ?? '' );
			$attribution = (string) ( $script['attribution'] ?? '' );
			$error       = (string) ( $script['integrity_error'] ?? '' );

			$pages = array();

			foreach ( array_keys( $pages_for[ $id ] ?? array() ) as $page_key ) {
				$page_key = (string) $page_key;
				$pages[]  = $machine ? $page_key : (string) ( $page_labels[ $page_key ] ?? $page_key );
			}

			// Revoking and ignoring move the status and leave the
			// authorisation columns where they are, because the authorise
			// form prefills from them. None of it is true of the row any
			// more, so the whole record is gated on the current status: an
			// evidence document that printed a justification, an owner and a
			// review date beside "New" would contradict itself, and
			// "Changed since authorised: no" on a script nobody authorised
			// reads as one that was reviewed and has not moved.
			$authorised = self::is_authorised( $script );

			$rows[] = array(
				'script'                   => self::script_label( $script ),
				'type'                     => Attribution::UNPARSED === $attribution ? 'unparsed' : ( '' === $src ? 'inline' : 'external' ),
				// A src that could not be read names no origin, so it is
				// never vouched for as the site's own.
				'party'                    => 0 === strpos( $attribution, 'external:' ) || Attribution::UNPARSED === $attribution ? 'third-party' : 'first-party',
				'pages'                    => implode( $machine ? ', ' : wp_get_list_item_separator(), $pages ),
				'source'                   => '' === $attribution || $machine ? $attribution : Attribution::label( $attribution ),
				'provider'                 => $authorised ? self::text( $script['provider'] ?? '' ) : '',
				'owner'                    => $authorised ? self::text( $script['owner'] ?? '' ) : '',
				'business_purpose'         => $authorised ? self::text( $script['business_purpose'] ?? '' ) : '',
				'justification'            => $authorised ? self::text( $script['justification'] ?? '' ) : '',
				'status'                   => $machine ? (string) ( $script['status'] ?? '' ) : Admin::status_label( (string) ( $script['status'] ?? '' ) ),
				'changed_since_authorised' => $authorised ? ( empty( $script['content_hash_changed'] ) ? 'no' : 'yes' ) : '',
				'authorised_by'            => self::authoriser( $script, $user_names ),
				'authorised_at'            => $authorised ? self::moment( $script['authorised_at'] ?? '' ) : '',
				'integrity_method'         => $authorised ? ( $machine ? (string) ( $script['integrity_method'] ?? '' ) : Admin::integrity_label( (string) ( $script['integrity_method'] ?? '' ) ) ) : '',
				'current_hash'             => self::text( $script['content_hash'] ?? '' ),
				'last_checked'             => self::moment( $script['integrity_checked_at'] ?? '' ),
				'review_due'               => $authorised ? self::day( $script['review_due_at'] ?? '' ) : '',
				'first_seen'               => self::moment( $script['first_seen'] ?? '' ),
				'last_seen'                => self::moment( $script['last_seen'] ?? '' ),
				'integrity_error'          => '' === $error || $machine ? $error : Admin::integrity_error_label( $error ),
			);
		}

		return $rows;
	}

	/**
	 * Build the 11.6.1 check-record rows from `evidence` events.
	 *
	 * Pure: `$events` is what `Events::query()` returned, payloads already
	 * decoded.
	 *
	 * @param array<int,array<string,mixed>> $events `dcg_events` rows of type `evidence`.
	 * @return array<int,array<string,string>>
	 */
	public static function evidence_rows( array $events ): array {
		$rows = array();

		foreach ( $events as $event ) {
			if ( ! is_array( $event ) ) {
				continue;
			}

			$payload     = isset( $event['payload'] ) && is_array( $event['payload'] ) ? $event['payload'] : array();
			$pages       = isset( $payload['pages'] ) && is_array( $payload['pages'] ) ? $payload['pages'] : array();
			$page_status = self::page_status( $payload );

			$new = (int) ( $payload['new'] ?? 0 );

			// What this check found, versus the backlog it found waiting.
			// The older payload keys are still read, so a record written
			// before the two were separated still renders.
			$detected    = (int) ( $payload['changed_detected'] ?? 0 );
			$outstanding = (int) ( $payload['outstanding_changes'] ?? $payload['changed_total'] ?? 0 );
			$headers     = (int) ( $payload['headers_outstanding'] ?? $payload['headers_changed'] ?? 0 );

			// Header changes found by this check. A record written before
			// they were counted has none and keeps its old outcome.
			$headers_detected = (int) ( $payload['headers_detected'] ?? 0 );

			$rows[] = array(
				'checked_at'          => self::moment( $event['created_at'] ?? '' ),
				'trigger'             => self::text( $payload['trigger'] ?? '' ),
				'pages_checked'       => (string) count( $pages ),
				'scripts_checked'     => (string) (int) ( $payload['scripts'] ?? 0 ),
				'new_scripts'         => (string) $new,
				'changes_detected'    => (string) $detected,
				'outstanding_changes' => (string) $outstanding,
				'headers_outstanding' => (string) $headers,
				// The outcome is about THIS check: a backlog nobody has
				// reviewed yet does not make every later check read as
				// though it found something new.
				'outcome'             => self::check_outcome( $new, $detected, $page_status, $headers_detected ),
				// Empty for a record written before pages were tracked one
				// by one: what it read was never stored, and a guess here
				// would be a claim the record does not make.
				'pages_read'          => null === $page_status ? '' : (string) count( array_intersect( $page_status, self::READ_PAGE_STATUSES ) ),
				'pages_not_read'      => null === $page_status ? '' : self::pages_not_read( $page_status ),
				'hashes_checked'      => isset( $payload['hashes_checked'] ) && is_numeric( $payload['hashes_checked'] ) ? (string) (int) $payload['hashes_checked'] : '',
				// Empty for a record written before alerts existed.
				'alert'               => isset( $payload['alert'] ) && in_array( $payload['alert'], Alerts::OUTCOMES, true ) ? (string) $payload['alert'] : '',
			);
		}

		return $rows;
	}

	/**
	 * A check's outcome. Pure.
	 *
	 * - `incomplete`: no page was read, or a page in the run could not be
	 *   read (or read in full) and the run found nothing new. "No change"
	 *   would be a claim about pages nobody looked at.
	 * - `changes recorded`: the run found a new script or a changed one.
	 * - `header changes recorded`: the run found a monitored response
	 *   header added, removed or changed, and no script change.
	 * - `script and header changes recorded`: both.
	 * - `no change`: every page in the run was read and nothing moved.
	 *
	 * A skipped page (Order Pay, which only exists for a real order) or one
	 * that needs a signed-in customer (Add Payment Method) is neither read
	 * nor failed. `$page_status` is null for a record written
	 * before pages were tracked one by one, which keeps its old outcome.
	 *
	 * @param int                       $new_count        New scripts found by the run.
	 * @param int                       $detected         Script changes found by the run.
	 * @param array<string,string>|null $page_status      Page key => `page_status` code, or null.
	 * @param int                       $headers_detected Header changes found by the run.
	 * @return string One of `OUTCOMES`.
	 */
	public static function check_outcome( int $new_count, int $detected, ?array $page_status, int $headers_detected = 0 ): string {
		$scripts = 0 !== $new_count || 0 !== $detected;
		$headers = 0 !== $headers_detected;

		if ( $scripts && $headers ) {
			$found = 'script and header changes recorded';
		} elseif ( $headers ) {
			$found = 'header changes recorded';
		} elseif ( $scripts ) {
			$found = 'changes recorded';
		} else {
			$found = null;
		}

		if ( null === $page_status ) {
			return $found ?? 'no change';
		}

		if ( array() === array_intersect( $page_status, self::READ_PAGE_STATUSES ) ) {
			return 'incomplete';
		}

		if ( null !== $found ) {
			return $found;
		}

		foreach ( $page_status as $status ) {
			if ( 'read' !== $status && ! in_array( $status, self::PASSIVE_PAGE_STATUSES, true ) ) {
				return 'incomplete';
			}
		}

		return 'no change';
	}

	/**
	 * Whether an `evidence` payload records a check of the pages: at least
	 * one page was read. A record written before pages were tracked one by
	 * one counts, as it always did. Pure.
	 *
	 * @param array<string,mixed> $payload `evidence` event payload.
	 * @return bool
	 */
	public static function counts_as_check( array $payload ): bool {
		$page_status = self::page_status( $payload );

		return null === $page_status || array() !== array_intersect( $page_status, self::READ_PAGE_STATUSES );
	}

	/**
	 * The per-page statuses a payload carries, or null for a record written
	 * before they were stored.
	 *
	 * @param array<string,mixed> $payload `evidence` event payload.
	 * @return array<string,string>|null
	 */
	private static function page_status( array $payload ): ?array {
		if ( ! isset( $payload['page_status'] ) || ! is_array( $payload['page_status'] ) ) {
			return null;
		}

		$statuses = array();

		foreach ( $payload['page_status'] as $key => $status ) {
			if ( is_scalar( $status ) ) {
				$statuses[ (string) $key ] = (string) $status;
			}
		}

		return $statuses;
	}

	/**
	 * The CSV cell listing each page the run did not read in full, as
	 * `key:status` pairs separated by spaces (e.g.
	 * `checkout:redirected_to_cart order_pay:skipped`).
	 *
	 * @param array<string,string> $page_status Page key => `page_status` code.
	 * @return string
	 */
	private static function pages_not_read( array $page_status ): string {
		$pairs = array();

		foreach ( $page_status as $key => $status ) {
			if ( 'read' !== $status ) {
				$pairs[] = $key . ':' . $status;
			}
		}

		return implode( ' ', $pairs );
	}

	/**
	 * The printable form of a `pages_not_read` cell: each page's label and
	 * what happened to it, as a list.
	 *
	 * @param string               $cell        The cell, as `pages_not_read` wrote it.
	 * @param array<string,string> $page_labels Page key => label.
	 * @return string Already-localised plain text; escape it at the echo site.
	 */
	public static function pages_not_read_label( string $cell, array $page_labels = array() ): string {
		$parts = array();

		foreach ( (array) preg_split( '/\s+/', trim( $cell ), -1, PREG_SPLIT_NO_EMPTY ) as $pair ) {
			$split  = strrpos( $pair, ':' );
			$key    = false === $split ? $pair : substr( $pair, 0, $split );
			$status = false === $split ? '' : substr( $pair, $split + 1 );

			$parts[] = sprintf(
				/* translators: 1: page name, 2: what happened to the page during the check. */
				_x( '%1$s: %2$s', 'check record: page and what happened to it', 'dragon-checkout-guard' ),
				$page_labels[ $key ] ?? $key,
				self::page_status_label( $status )
			);
		}

		return implode( wp_get_list_item_separator(), $parts );
	}

	/**
	 * The human wording of one `page_status` code.
	 *
	 * @param string $status `page_status` code.
	 * @return string Already-localised plain text; escape it at the echo site.
	 */
	public static function page_status_label( string $status ): string {
		$labels = array(
			'read'               => __( 'read', 'dragon-checkout-guard' ),
			'read_incomplete'    => __( 'read, but not everything on it could be recorded', 'dragon-checkout-guard' ),
			'skipped'            => __( 'skipped, it only exists for a real order', 'dragon-checkout-guard' ),
			'needs_login'        => __( 'not read, it needs a signed-in customer and the scan is logged out', 'dragon-checkout-guard' ),
			'redirected_to_cart' => __( 'not read, it redirected to the cart (an empty cart)', 'dragon-checkout-guard' ),
			'redirected'         => __( 'not read, it redirected elsewhere', 'dragon-checkout-guard' ),
			'not_read'           => __( 'not read, the request failed', 'dragon-checkout-guard' ),
		);

		return $labels[ $status ] ?? $status;
	}

	/**
	 * Render rows as CSV, every cell neutralised against spreadsheet formula
	 * injection: every value here originated outside the site.
	 *
	 * The header is the first row's keys, so it can never disagree with the
	 * cells beneath it. `$columns` is the header used when there are no rows
	 * at all, so an empty export is still a readable file.
	 *
	 * @param array<int,array<string,string>> $rows    Rows, all sharing one key set.
	 * @param array<int,string>               $columns Header to fall back on when `$rows` is empty.
	 * @return string
	 */
	public static function csv( array $rows, array $columns = array() ): string {
		$first  = reset( $rows );
		$header = is_array( $first ) ? array_keys( $first ) : array_values( $columns );

		if ( empty( $header ) ) {
			return '';
		}

		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- In-memory stream, not a filesystem write.
		$out = fopen( 'php://temp', 'r+' );

		if ( false === $out ) {
			return '';
		}

		// The escape character is passed explicitly: PHP's proprietary
		// backslash escaping is deprecated, and an empty escape is the
		// RFC 4180 behaviour every spreadsheet expects.
		fputcsv( $out, array_map( array( Csv::class, 'neutralise' ), $header ), ',', '"', '' );

		foreach ( $rows as $row ) {
			if ( ! is_array( $row ) ) {
				continue;
			}

			$cells = array();

			foreach ( $header as $column ) {
				$value   = $row[ $column ] ?? '';
				$cells[] = Csv::neutralise( is_scalar( $value ) ? (string) $value : '' );
			}

			fputcsv( $out, $cells, ',', '"', '' );
		}

		rewind( $out );
		$csv = stream_get_contents( $out );

		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Closing the in-memory stream opened above.
		fclose( $out );

		return false === $csv ? '' : $csv;
	}

	/**
	 * Human headings for the inventory columns, for the printable report.
	 *
	 * @return array<string,string> Column => heading.
	 */
	public static function inventory_labels(): array {
		return array(
			'script'                   => __( 'Script', 'dragon-checkout-guard' ),
			'type'                     => __( 'Type', 'dragon-checkout-guard' ),
			'party'                    => __( 'Party', 'dragon-checkout-guard' ),
			'pages'                    => __( 'Pages', 'dragon-checkout-guard' ),
			'source'                   => __( 'Source', 'dragon-checkout-guard' ),
			'provider'                 => __( 'Provider', 'dragon-checkout-guard' ),
			'owner'                    => __( 'Owner', 'dragon-checkout-guard' ),
			'business_purpose'         => __( 'Business purpose', 'dragon-checkout-guard' ),
			'justification'            => __( 'Justification', 'dragon-checkout-guard' ),
			'status'                   => __( 'Status', 'dragon-checkout-guard' ),
			'changed_since_authorised' => __( 'Changed since authorised', 'dragon-checkout-guard' ),
			'authorised_by'            => __( 'Authorised by', 'dragon-checkout-guard' ),
			'authorised_at'            => __( 'Authorised at', 'dragon-checkout-guard' ),
			'integrity_method'         => __( 'Integrity method', 'dragon-checkout-guard' ),
			'current_hash'             => __( 'Current hash', 'dragon-checkout-guard' ),
			'last_checked'             => __( 'Last checked', 'dragon-checkout-guard' ),
			'review_due'               => __( 'Review due', 'dragon-checkout-guard' ),
			'first_seen'               => __( 'First seen', 'dragon-checkout-guard' ),
			'last_seen'                => __( 'Last seen', 'dragon-checkout-guard' ),
			'integrity_error'          => __( 'Why no hash', 'dragon-checkout-guard' ),
		);
	}

	/**
	 * The human name for a check's trigger, for the printable report.
	 *
	 * The same words the Pro add-on prints for the same values, so a site
	 * running both does not call one run "cli" on one page and "Command
	 * line" on another. A trigger nothing knows about - an add-on calling
	 * `Scanner::run()` with its own word - is shown as that word, since a
	 * guessed English rewrite of it would not translate. The CSV keeps the raw value: it is filed as evidence and read
	 * back by machines.
	 *
	 * @param string $trigger Trigger as `Scanner::run()` was called with it.
	 * @return string Already-localised plain text; escape it at the echo site.
	 */
	public static function trigger_label( string $trigger ): string {
		if ( '' === $trigger ) {
			return '';
		}

		$labels = array(
			'weekly'    => __( 'Weekly', 'dragon-checkout-guard' ),
			'manual'    => __( 'Manual', 'dragon-checkout-guard' ),
			'cli'       => __( 'Command line', 'dragon-checkout-guard' ),
			'scheduled' => __( 'Scheduled', 'dragon-checkout-guard' ),
		);

		return $labels[ $trigger ] ?? $trigger;
	}

	/**
	 * The human name for an inventory row's `type`, for the printable
	 * report. The CSV keeps the raw value, like trigger_label()'s.
	 *
	 * @param string $type 'inline', 'external' or 'unparsed'.
	 * @return string Already-localised plain text; escape it at the echo site.
	 */
	public static function type_label( string $type ): string {
		$labels = array(
			'inline'   => __( 'Inline', 'dragon-checkout-guard' ),
			'external' => __( 'External', 'dragon-checkout-guard' ),
			'unparsed' => __( 'Unreadable URL', 'dragon-checkout-guard' ),
		);

		return $labels[ $type ] ?? $type;
	}

	/**
	 * The human name for an inventory row's `party`, for the printable
	 * report.
	 *
	 * @param string $party 'first-party' or 'third-party'.
	 * @return string Already-localised plain text; escape it at the echo site.
	 */
	public static function party_label( string $party ): string {
		$labels = array(
			'first-party' => __( 'First-party', 'dragon-checkout-guard' ),
			'third-party' => __( 'Third-party', 'dragon-checkout-guard' ),
		);

		return $labels[ $party ] ?? $party;
	}

	/**
	 * The human name for a check-record row's `outcome`, for the printable
	 * report.
	 *
	 * @param string $outcome One of `OUTCOMES`.
	 * @return string Already-localised plain text; escape it at the echo site.
	 */
	public static function outcome_label( string $outcome ): string {
		$labels = array(
			'no change'                          => __( 'No change', 'dragon-checkout-guard' ),
			'changes recorded'                   => __( 'Changes recorded', 'dragon-checkout-guard' ),
			'header changes recorded'            => __( 'Change detected: security headers', 'dragon-checkout-guard' ),
			'script and header changes recorded' => __( 'Changes detected: scripts and security headers', 'dragon-checkout-guard' ),
			'incomplete'                         => __( 'Incomplete: not every page was read', 'dragon-checkout-guard' ),
		);

		return $labels[ $outcome ] ?? $outcome;
	}

	/**
	 * A stored justification for display. The two the plugin writes onto
	 * its own collector rows are kept in English in the database (see
	 * `Script_Store::COLLECTOR_JUSTIFICATION`) and translated here; anything
	 * a person typed is returned as typed.
	 *
	 * @param string $justification Stored justification.
	 * @return string Already-localised plain text; escape it at the echo site.
	 */
	public static function justification_label( string $justification ): string {
		$labels = array(
			Script_Store::COLLECTOR_JUSTIFICATION        => __( "Dragon Checkout Guard browser collector: part of this site's script-integrity monitoring control", 'dragon-checkout-guard' ),
			Script_Store::COLLECTOR_CONFIG_JUSTIFICATION => __( "Dragon Checkout Guard browser collector configuration: part of this site's script-integrity monitoring control", 'dragon-checkout-guard' ),
		);

		return $labels[ $justification ] ?? $justification;
	}

	/**
	 * Human headings for the check-record columns.
	 *
	 * @return array<string,string> Column => heading.
	 */
	public static function evidence_labels(): array {
		return array(
			'checked_at'          => __( 'Checked at (UTC)', 'dragon-checkout-guard' ),
			'trigger'             => __( 'Trigger', 'dragon-checkout-guard' ),
			'pages_checked'       => __( 'Pages in run', 'dragon-checkout-guard' ),
			'scripts_checked'     => __( 'Scripts seen', 'dragon-checkout-guard' ),
			'new_scripts'         => __( 'New scripts', 'dragon-checkout-guard' ),
			'changes_detected'    => __( 'Changes found by this check', 'dragon-checkout-guard' ),
			'outstanding_changes' => __( 'Scripts still flagged', 'dragon-checkout-guard' ),
			'headers_outstanding' => __( 'Headers still flagged', 'dragon-checkout-guard' ),
			'outcome'             => __( 'Outcome', 'dragon-checkout-guard' ),
			'pages_read'          => __( 'Pages read', 'dragon-checkout-guard' ),
			'pages_not_read'      => __( 'Pages not read in full', 'dragon-checkout-guard' ),
			'hashes_checked'      => __( 'Script hashes verified', 'dragon-checkout-guard' ),
			'alert'               => __( 'Email alert', 'dragon-checkout-guard' ),
		);
	}

	/**
	 * The printable label for a check record's `alert` code.
	 *
	 * @param string $code One of `Alerts::OUTCOMES`, or '' for a record written before alerts existed.
	 * @return string
	 */
	public static function alert_label( string $code ): string {
		$labels = array(
			'sent'          => __( 'Sent', 'dragon-checkout-guard' ),
			'partial'       => __( 'Sent to some recipients only', 'dragon-checkout-guard' ),
			'failed'        => __( 'Could not be sent', 'dragon-checkout-guard' ),
			'none'          => __( 'Nothing to report', 'dragon-checkout-guard' ),
			'off'           => __( 'Alerts switched off', 'dragon-checkout-guard' ),
			'addon'         => __( 'Left to the add-on', 'dragon-checkout-guard' ),
			'no_recipients' => __( 'No valid recipient', 'dragon-checkout-guard' ),
		);

		return $labels[ $code ] ?? $code;
	}

	/**
	 * Collect the inventory: every registry row, with the page map, the page
	 * labels and the authorising users resolved.
	 *
	 * @param bool $machine Raw codes for the CSV; see inventory_rows().
	 * @return array{rows:array<int,array<string,string>>,total:int,truncated:bool}
	 */
	public static function inventory( bool $machine = false ): array {
		$scripts = array();
		$paged   = 1;

		do {
			$batch = Script_Store::query(
				array(
					'per_page' => self::PAGE_SIZE,
					// Ordered by the unique primary key, not by a timestamp:
					// rows discovered in the same second share a `first_seen`,
					// and a non-unique sort makes LIMIT/OFFSET paging repeat
					// or skip rows between batches.
					'paged'    => $paged,
					'orderby'  => 'id ASC',
				)
			);

			$scripts = array_merge( $scripts, $batch );
			++$paged;

			$batch_size = count( $batch );
			$collected  = count( $scripts );
			$more       = self::PAGE_SIZE === $batch_size && $collected < self::MAX_ROWS;
		} while ( $more );

		$scripts = array_slice( $scripts, 0, self::MAX_ROWS );
		$total   = Script_Store::count();

		$ids = array();

		foreach ( $scripts as $script ) {
			$ids[] = (int) ( $script['id'] ?? 0 );
		}

		return array(
			'rows'      => self::inventory_rows(
				$scripts,
				Script_Store::pages_for( $ids ),
				self::user_names( $scripts ),
				Scope::page_keys(),
				$machine
			),
			'total'     => $total,
			'truncated' => $total > count( $scripts ),
		);
	}

	/**
	 * Collect the check record: every `evidence` event inside the window.
	 *
	 * @param int $days Window in days. Defaults to `EVIDENCE_DAYS`.
	 * @return array{rows:array<int,array<string,string>>,since:string,truncated:bool}
	 */
	public static function evidence( int $days = self::EVIDENCE_DAYS ): array {
		$days   = max( 1, $days );
		$cutoff = gmdate( 'Y-m-d H:i:s', time() - ( $days * DAY_IN_SECONDS ) );

		$events    = array();
		$paged     = 1;
		$truncated = false;

		// The walk ends on its own when a batch runs short, when an event
		// older than the window turns up, or at the row ceiling, but the
		// page number is bounded as well, so termination does not depend on
		// how the store happens to order or page its rows.
		$last_page = (int) max( 1, self::MAX_ROWS / self::PAGE_SIZE );

		do {
			$batch = Events::query(
				array(
					'event'    => 'evidence',
					'per_page' => self::PAGE_SIZE,
					'paged'    => $paged,
				)
			);

			$exhausted = count( $batch ) < self::PAGE_SIZE;

			foreach ( $batch as $event ) {
				$created_at = self::moment( $event['created_at'] ?? '' );

				// A row with no usable timestamp cannot be placed in the
				// window. It is skipped, never treated as the end of the
				// walk: an empty string sorts before any cutoff, and ending
				// here would drop every older event behind one bad row.
				if ( '' === $created_at ) {
					continue;
				}

				// Newest first, so the first event older than the window
				// ends the walk. Both sides are zero-padded `Y-m-d H:i:s`,
				// which compares correctly as a string.
				if ( $created_at < $cutoff ) {
					$exhausted = true;
					break;
				}

				if ( count( $events ) >= self::MAX_ROWS ) {
					$truncated = true;
					$exhausted = true;
					break;
				}

				$events[] = $event;
			}

			++$paged;
		} while ( ! $exhausted && $paged <= $last_page );

		// Stopped at the page ceiling with more to read: same silent-gap
		// problem as the row ceiling, so it is reported the same way.
		if ( ! $exhausted ) {
			$truncated = true;
		}

		return array(
			'rows'      => self::evidence_rows( $events ),
			'since'     => $cutoff,
			'truncated' => $truncated,
		);
	}

	/**
	 * The backlog a reader of the report should know about: rows still
	 * flagged as changed and waiting for somebody to review them.
	 *
	 * Read live rather than taken from the newest check record, so a site
	 * with a backlog and an empty check record still says so.
	 *
	 * @return array{scripts:int,headers:int}
	 */
	public static function outstanding(): array {
		return array(
			'scripts' => Script_Store::count( array( 'changed' => true ) ),
			'headers' => Headers::changed_count(),
		);
	}

	/**
	 * The report's one-line summary of the backlog an assessor is looking
	 * at: how many scripts and how many response headers are still flagged
	 * as changed and waiting for somebody to look at them.
	 *
	 * Each half is only mentioned when it has something to say, so a site
	 * with drifted headers and no drifted scripts does not open on "0
	 * scripts". Two nouns and a verb all have to agree with their own
	 * number, and a compound subject takes the plural verb whatever the two
	 * numbers are, which is why the joined form is a sentence of its own
	 * rather than the two halves glued together.
	 *
	 * Pure, so every shape that can print is testable.
	 *
	 * @param int $scripts Scripts still flagged as changed.
	 * @param int $headers Response headers still flagged as changed.
	 * @return string The sentence, or '' when there is no backlog to report.
	 */
	public static function outstanding_summary( int $scripts, int $headers ): string {
		if ( $scripts < 1 && $headers < 1 ) {
			return '';
		}

		$script_phrase = sprintf(
			/* translators: %s: number of scripts still flagged as changed. */
			_n( '%s script', '%s scripts', $scripts, 'dragon-checkout-guard' ),
			number_format_i18n( $scripts )
		);

		$header_phrase = sprintf(
			/* translators: %s: number of response headers still flagged as changed. */
			_n( '%s header', '%s headers', $headers, 'dragon-checkout-guard' ),
			number_format_i18n( $headers )
		);

		if ( $scripts > 0 && $headers > 0 ) {
			return sprintf(
				/* translators: 1: a script count phrase such as "2 scripts", 2: a header count phrase such as "1 header". */
				__( '%1$s and %2$s are still flagged as changed and awaiting review.', 'dragon-checkout-guard' ),
				$script_phrase,
				$header_phrase
			);
		}

		$only  = $scripts > 0 ? $script_phrase : $header_phrase;
		$count = $scripts > 0 ? $scripts : $headers;

		return sprintf(
			/* translators: %s: a count phrase such as "2 scripts" or "1 header". */
			_n( '%s is still flagged as changed and awaiting review.', '%s are still flagged as changed and awaiting review.', $count, 'dragon-checkout-guard' ),
			$only
		);
	}

	/**
	 * The last row of a truncated CSV: an export that stopped short has to
	 * say so inside the file, because the file is what gets filed, and a
	 * short one otherwise reads as a complete one.
	 *
	 * @param array<int,string> $columns Column list the row must match.
	 * @param int               $omitted Rows left out, or 0 when unknown.
	 * @return array<string,string>
	 */
	public static function truncation_row( array $columns, int $omitted ): array {
		$row = array_fill_keys( $columns, '' );

		$first = reset( $columns );

		if ( false === $first ) {
			return $row;
		}

		$row[ $first ] = $omitted > 0
			? sprintf(
				/* translators: %s: number of rows left out of the export. */
				_n( '[truncated: %s row omitted]', '[truncated: %s rows omitted]', $omitted, 'dragon-checkout-guard' ),
				number_format_i18n( $omitted )
			)
			/* translators: shown in the first cell of the last row when an export stopped short and the number of remaining rows is not known. */
			: __( '[truncated: further rows omitted]', 'dragon-checkout-guard' );

		return $row;
	}

	/**
	 * The current header baseline for every page that has one.
	 *
	 * @return array<string,array<int,array<string,mixed>>> Page key => `dcg_headers` rows.
	 */
	public static function header_baselines(): array {
		$baselines = array();

		foreach ( array_keys( Scope::page_keys() ) as $page_key ) {
			$rows = Headers::for_page( (string) $page_key );

			if ( ! empty( $rows ) ) {
				$baselines[ (string) $page_key ] = $rows;
			}
		}

		return $baselines;
	}

	/**
	 * Resolve the display name of every user who authorised one of these
	 * scripts, in one pass, so the row builder stays pure.
	 *
	 * @param array<int,array<string,mixed>> $scripts `dcg_scripts` rows.
	 * @return array<int,string> User id => display name.
	 */
	private static function user_names( array $scripts ): array {
		$names = array();

		foreach ( $scripts as $script ) {
			$user_id = isset( $script['authorised_by'] ) ? (int) $script['authorised_by'] : 0;

			if ( $user_id < 1 || isset( $names[ $user_id ] ) ) {
				continue;
			}

			$user = get_userdata( $user_id );

			if ( $user && ! empty( $user->display_name ) ) {
				$names[ $user_id ] = (string) $user->display_name;
			}
		}

		return $names;
	}

	/**
	 * What to call a script in the export: its redacted src, or the inline
	 * block's handle (falling back to the start of its fingerprint, which is
	 * the only handle an anonymous inline block has).
	 *
	 * @param array<string,mixed> $script `dcg_scripts` row.
	 * @return string
	 */
	public static function script_label( array $script ): string {
		$display = self::text( $script['src_display'] ?? '' );

		if ( '' !== $display ) {
			return $display;
		}

		$handle      = self::text( $script['handle'] ?? '' );
		$fingerprint = self::text( $script['inline_fingerprint'] ?? '' );
		$identifier  = '' !== $handle ? $handle : substr( $fingerprint, 0, 16 );

		if ( '' === $identifier ) {
			return __( 'Inline script', 'dragon-checkout-guard' );
		}

		return sprintf(
			/* translators: %s: the inline script's registered handle, or the start of its content fingerprint. */
			__( 'Inline script (%s)', 'dragon-checkout-guard' ),
			$identifier
		);
	}

	/**
	 * Who authorised this script.
	 *
	 * Three cases a reviewer must be able to tell apart: a person (named), the
	 * plugin authorising its own collector (`authorised_by` NULL on a row that
	 * carries an authorisation), and an authorisation run with no user context
	 * at all (WP-CLI without `--user`, which records id 0). A row that is not
	 * authorised right now has no authoriser and says nothing.
	 *
	 * @param array<string,mixed> $script     `dcg_scripts` row.
	 * @param array<int,string>   $user_names User id => display name.
	 * @return string
	 */
	private static function authoriser( array $script, array $user_names ): string {
		if ( ! self::is_authorised( $script ) ) {
			return '';
		}

		$raw = $script['authorised_by'] ?? null;

		if ( null === $raw ) {
			return __( 'Dragon Checkout Guard (automatic)', 'dragon-checkout-guard' );
		}

		$user_id = (int) $raw;

		if ( $user_id < 1 ) {
			return __( 'Not recorded', 'dragon-checkout-guard' );
		}

		return $user_names[ $user_id ] ?? '#' . $user_id;
	}

	/**
	 * Whether this row stands authorised right now.
	 *
	 * Revoking a script sets its status back to `new`, and ignoring it sets
	 * `ignored`, but neither clears the authorisation columns - the
	 * authorise form prefills from them. Every cell of that record is
	 * therefore gated on the current status: an evidence document that read
	 * "New" beside a named authoriser, a justification and a review date
	 * invites exactly the wrong reading. The revocation itself stays in the
	 * event log, which is where the history belongs.
	 *
	 * @param array<string,mixed> $script `dcg_scripts` row.
	 * @return bool
	 */
	private static function is_authorised( array $script ): bool {
		return 'authorised' === (string) ( $script['status'] ?? '' )
			&& '' !== self::moment( $script['authorised_at'] ?? '' );
	}

	/**
	 * A stored `datetime` as a calendar date, for a column that holds a day
	 * rather than a moment.
	 *
	 * `review_due_at` is stored as `Y-m-d 00:00:00`: the midnight is how a
	 * `datetime` column holds a day, not a time anybody chose, and printing
	 * it asks an assessor to read past it. The admin screens show the same
	 * date, and nothing outside this plugin reads the column from the CSV -
	 * the Pro add-on reads `review_due_at` from the store.
	 *
	 * @param mixed $value Raw column value.
	 * @return string `Y-m-d`, or '' when there is no date.
	 */
	private static function day( $value ): string {
		return substr( self::moment( $value ), 0, 10 );
	}

	/**
	 * A stored timestamp as a cell value, with MySQL's zero date, which is
	 * not a time, rendered as nothing rather than as a date in year zero.
	 *
	 * @param mixed $value Raw column value.
	 * @return string
	 */
	private static function moment( $value ): string {
		$text = self::text( $value );

		return '0000-00-00 00:00:00' === $text ? '' : $text;
	}

	/**
	 * A stored column as a cell value: a null column is an empty cell, and a
	 * non-scalar (which no column returns, but a filter could) is dropped
	 * rather than stringified into noise.
	 *
	 * @param mixed $value Raw column value.
	 * @return string
	 */
	private static function text( $value ): string {
		return is_scalar( $value ) ? trim( (string) $value ) : '';
	}
}
