<?php
/**
 * WP-CLI commands.
 *
 * @package DragonCheckoutGuard
 */

namespace DragonCheckoutGuard;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Drive Dragon Checkout Guard from the shell.
 *
 * Scanning, listing the script registry (including the browser-only
 * observation queue), authorising a script and pruning old forensic history
 * - the same operations the admin screens offer, for low-traffic sites where
 * WP-Cron doesn't fire reliably and for scripted/CI use.
 */
class CLI {

	/**
	 * `list`'s `--status=browser` field set (`dcg_observations` columns).
	 *
	 * `src_display` is derived, not a column: the stored `src` is whatever
	 * the browser reported, query string and all, so it is put through
	 * `Url_Normaliser::display()` before it can reach a terminal or an
	 * exported evidence file. The raw `src` is deliberately not offered
	 * alongside it - keeping both would defeat the redaction.
	 */
	const BROWSER_FIELDS = array( 'id', 'page_key', 'src_display', 'kind', 'dyn', 'count', 'first_seen', 'last_seen' );

	/**
	 * `list`'s default field set (`dcg_scripts` columns).
	 */
	const SCRIPT_FIELDS = array( 'id', 'status', 'kind', 'src_display', 'handle', 'attribution', 'integrity_method', 'content_hash_changed', 'last_seen' );

	/**
	 * Max rows `list` fetches in one call. A CSV/JSON evidence export that
	 * hits this silently truncating would be worse than a fixed cap with a
	 * warning, so `list()` compares this against the real count and warns.
	 */
	const LIST_LIMIT = 500;

	/**
	 * `pages`'s field set.
	 */
	const PAGE_FIELDS = array( 'key', 'label', 'enabled', 'url' );

	/**
	 * Register the command.
	 */
	public static function register(): void {
		\WP_CLI::add_command( 'dragon-checkout-guard', self::class );
	}

	/**
	 * Scan in-scope checkout pages and record what each one loads.
	 *
	 * ## OPTIONS
	 *
	 * [--page=<key>]
	 * : Scan only this page key (e.g. checkout, cart, order_pay,
	 * add_payment_method, or a custom:<hash> key). Default: every enabled key.
	 *
	 * ## EXAMPLES
	 *
	 *     wp dragon-checkout-guard scan
	 *     wp dragon-checkout-guard scan --page=checkout
	 *
	 * @param array<int,string>    $args       Positional args (unused).
	 * @param array<string,string> $assoc_args Flags.
	 */
	public function scan( $args, $assoc_args ): void {
		unset( $args );

		$page = \WP_CLI\Utils\get_flag_value( $assoc_args, 'page', '' );
		// sanitize_key() would strip the ':' out of a custom:<sha1> key - the
		// allowlist intersection Scanner::run() does against Scope::enabled_keys()
		// is what makes the value safe, same reasoning as
		// Admin_Actions::allowed_page_key().
		$keys = '' !== $page ? array( sanitize_text_field( (string) $page ) ) : array();

		$summary = Scanner::run( $keys, 'cli' );

		if ( 'locked' === ( $summary['status'] ?? '' ) ) {
			\WP_CLI::warning( 'A scan is already running. Try again once it finishes.' );
			return;
		}

		if ( 'nothing' === ( $summary['status'] ?? '' ) ) {
			\WP_CLI::warning(
				array() !== $keys
					? sprintf( '"%s" is not an enabled in-scope page key. Nothing scanned.', $keys[0] )
					: 'No in-scope pages are enabled. Nothing scanned.'
			);
			return;
		}

		$total_new = 0;

		foreach ( $summary['keys'] as $key => $result ) {
			\WP_CLI::log(
				sprintf(
					'%s: %s (scripts %d, new %d, changed %d%s)',
					$key,
					$result['status'],
					(int) $result['scripts'],
					(int) $result['new'],
					(int) $result['changed'],
					$result['error'] ? ' - ' . $result['error'] : ''
				)
			);

			$total_new += (int) $result['new'];
		}

		// The per-key `changed` numbers count the same script once per page
		// it appears on, so they are not summable; the scan records a
		// site-wide distinct count for exactly this.
		$line = sprintf(
			'Scan finished. %d new. %d scripts currently flagged as changed.',
			$total_new,
			(int) ( $summary['changed_total'] ?? 0 )
		);

		$exit = self::scan_exit_code( $summary );

		if ( 0 !== $exit ) {
			\WP_CLI::log( $line );
			\WP_CLI::warning( 'Every page failed to capture.' );
			\WP_CLI::halt( $exit );
		}

		\WP_CLI::success( $line );
	}

	/**
	 * The exit code `scan` should finish with.
	 *
	 * A scan in which every page that could be scanned failed has to be
	 * visible to whatever ran it - a CI step, a deploy hook, a cron wrapper
	 * - which only sees the exit code. Pure and static so it is testable
	 * without WP-CLI.
	 *
	 * `skipped` keys are not counted either way: `order_pay` is always
	 * skipped (it needs a real order), so counting it as a success would
	 * mask a scan in which every reachable page failed.
	 *
	 * @param array<string,mixed> $summary Scan summary from `Scanner::run()`.
	 * @return int 1 when every scannable page failed, 0 otherwise.
	 */
	public static function scan_exit_code( array $summary ): int {
		$keys = isset( $summary['keys'] ) && is_array( $summary['keys'] ) ? $summary['keys'] : array();

		$failed    = 0;
		$succeeded = 0;

		foreach ( $keys as $result ) {
			$status = is_array( $result ) ? (string) ( $result['status'] ?? '' ) : '';

			if ( 'skipped' === $status || '' === $status ) {
				continue;
			}

			if ( 'error' === $status ) {
				++$failed;
				continue;
			}

			++$succeeded;
		}

		return ( $failed > 0 && 0 === $succeeded ) ? 1 : 0;
	}

	/**
	 * List scripts in the registry, or the browser-only observation queue.
	 *
	 * ## OPTIONS
	 *
	 * [--status=<status>]
	 * : Filter by status (new, authorised, ignored, changed, browser).
	 * `changed` lists scripts whose content hash drifted since authorisation;
	 * `browser` lists unconfirmed runtime observations instead of registry
	 * rows. Default: every registry row.
	 *
	 * [--format=<format>]
	 * : Render as a table, json, or csv. CSV cells are neutralised against
	 * spreadsheet formula injection, since every value here originates
	 * outside the site. Default: table.
	 *
	 * ## EXAMPLES
	 *
	 *     wp dragon-checkout-guard list
	 *     wp dragon-checkout-guard list --status=new
	 *     wp dragon-checkout-guard list --status=browser --format=json
	 *     wp dragon-checkout-guard list --format=csv > evidence.csv
	 *
	 * @param array<int,string>    $args       Positional args (unused).
	 * @param array<string,string> $assoc_args Flags.
	 */
	public function list( $args, $assoc_args ): void {
		unset( $args );

		$status = sanitize_key( (string) \WP_CLI\Utils\get_flag_value( $assoc_args, 'status', '' ) );
		if ( '' !== $status && ! in_array( $status, array( 'new', 'authorised', 'ignored', 'changed', 'browser' ), true ) ) {
			\WP_CLI::error( 'Invalid --status. Use new, authorised, ignored, changed, or browser.' );
		}

		$format = (string) \WP_CLI\Utils\get_flag_value( $assoc_args, 'format', 'table' );
		if ( ! in_array( $format, array( 'table', 'json', 'csv' ), true ) ) {
			\WP_CLI::error( 'Invalid --format. Use table, json, or csv.' );
		}

		if ( 'browser' === $status ) {
			$base_args = array( 'confirmed' => false );
			$items     = Observations::query( array_merge( $base_args, array( 'per_page' => self::LIST_LIMIT ) ) );
			$total     = Observations::count( $base_args );
			$fields    = self::BROWSER_FIELDS;

			// Redact before the format split, so table, json and csv all
			// get the same redacted src.
			$redacted = Settings::redacted_params();

			foreach ( $items as $index => $item ) {
				$items[ $index ]['src_display'] = Url_Normaliser::display( (string) ( $item['src'] ?? '' ), $redacted );
			}
		} else {
			$base_args = array();
			if ( 'changed' === $status ) {
				$base_args['changed'] = true;
			} elseif ( '' !== $status ) {
				$base_args['status'] = $status;
			}

			$items  = Script_Store::query( array_merge( $base_args, array( 'per_page' => self::LIST_LIMIT ) ) );
			$total  = Script_Store::count( $base_args );
			$fields = self::SCRIPT_FIELDS;
		}

		if ( empty( $items ) ) {
			\WP_CLI::success( 'No matching rows.' );
			return;
		}

		if ( $total > count( $items ) ) {
			\WP_CLI::warning( sprintf( 'Showing %d of %d matching rows. Narrow with --status to see the rest.', count( $items ), $total ) );
		}

		if ( 'csv' === $format ) {
			self::output_csv( $items, $fields );
			return;
		}

		\WP_CLI\Utils\format_items( $format, $items, $fields );
	}

	/**
	 * List every recognised page key, with its scope and URL.
	 *
	 * Shows whether each page is in scope and its canonical URL, if it has
	 * one.
	 *
	 * ## OPTIONS
	 *
	 * [--format=<format>]
	 * : Render as a table, json, or csv. Default: table.
	 *
	 * ## EXAMPLES
	 *
	 *     wp dragon-checkout-guard pages
	 *     wp dragon-checkout-guard pages --format=json
	 *
	 * @param array<int,string>    $args       Positional args (unused).
	 * @param array<string,string> $assoc_args Flags.
	 */
	public function pages( $args, $assoc_args ): void {
		unset( $args );

		$format = (string) \WP_CLI\Utils\get_flag_value( $assoc_args, 'format', 'table' );
		if ( ! in_array( $format, array( 'table', 'json', 'csv' ), true ) ) {
			\WP_CLI::error( 'Invalid --format. Use table, json, or csv.' );
		}

		$keys    = Scope::page_keys();
		$enabled = Scope::enabled_keys();
		$urls    = array();

		foreach ( $keys as $key => $label ) {
			$urls[ $key ] = Scope::url_for( (string) $key );
		}

		$rows = self::pages_rows( $keys, $enabled, $urls );

		if ( 'csv' === $format ) {
			self::output_csv( $rows, self::PAGE_FIELDS );
			return;
		}

		\WP_CLI\Utils\format_items( $format, $rows, self::PAGE_FIELDS );
	}

	/**
	 * Build `pages`' output rows from page-scope data.
	 *
	 * Pure and static so it is testable without WordPress/WooCommerce:
	 * `$urls` is precomputed by the caller (`Scope::url_for()` needs
	 * WooCommerce conditional tags), and `$enabled` is only consulted for
	 * key membership - a key present in it is enabled regardless of the
	 * label it maps to.
	 *
	 * @param array<string,string>      $keys    Every recognised page key => label (`Scope::page_keys()`).
	 * @param array<string,string>      $enabled Enabled page key => label subset (`Scope::enabled_keys()`).
	 * @param array<string,string|null> $urls    Page key => canonical URL, or null.
	 * @return array<int,array{key:string,label:string,enabled:string,url:string}>
	 */
	public static function pages_rows( array $keys, array $enabled, array $urls ): array {
		$rows = array();

		foreach ( $keys as $key => $label ) {
			$url = $urls[ $key ] ?? null;

			$rows[] = array(
				'key'     => (string) $key,
				'label'   => (string) $label,
				'enabled' => isset( $enabled[ $key ] ) ? 'yes' : 'no',
				'url'     => is_string( $url ) ? $url : '',
			);
		}

		return $rows;
	}

	/**
	 * Export the assessor-ready records to stdout.
	 *
	 * ## OPTIONS
	 *
	 * --type=<type>
	 * : Which record to export. `inventory` is the PCI DSS 6.4.3 script
	 * inventory; `evidence` is the 11.6.1 record of the checks that were run
	 * over the payment pages in the last 90 days.
	 *
	 * [--format=<format>]
	 * : Render as csv or json. CSV cells are neutralised against spreadsheet
	 * formula injection, since every value here originates outside the site.
	 * Default: csv.
	 *
	 * ## EXAMPLES
	 *
	 *     wp dragon-checkout-guard export --type=inventory > inventory.csv
	 *     wp dragon-checkout-guard export --type=evidence --format=json
	 *
	 * @param array<int,string>    $args       Positional args (unused).
	 * @param array<string,string> $assoc_args Flags.
	 */
	public function export( $args, $assoc_args ): void {
		unset( $args );

		$type = sanitize_key( (string) \WP_CLI\Utils\get_flag_value( $assoc_args, 'type', '' ) );
		if ( ! in_array( $type, array( 'inventory', 'evidence' ), true ) ) {
			\WP_CLI::error( 'Invalid --type. Use inventory or evidence.' );
		}

		$format = (string) \WP_CLI\Utils\get_flag_value( $assoc_args, 'format', 'csv' );
		if ( ! in_array( $format, array( 'csv', 'json' ), true ) ) {
			\WP_CLI::error( 'Invalid --format. Use csv or json.' );
		}

		$export  = 'inventory' === $type ? Export::inventory( true ) : Export::evidence();
		$columns = 'inventory' === $type ? Export::INVENTORY_COLUMNS : Export::EVIDENCE_COLUMNS;

		// An evidence export that silently stopped short would be worse than
		// one that stops and says so - the gap would be read as a period in
		// which nothing was recorded.
		if ( ! empty( $export['truncated'] ) ) {
			\WP_CLI::warning( sprintf( 'Showing the first %d rows only; the full record is longer.', count( $export['rows'] ) ) );
		}

		if ( 'json' === $format ) {
			\WP_CLI\Utils\format_items( 'json', $export['rows'], $columns );
			return;
		}

		// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- A CSV body on stdout, not markup; every cell went through Csv::neutralise().
		echo Export::csv( $export['rows'], $columns );
	}

	/**
	 * Authorise a script and record the compliance detail behind it.
	 *
	 * Records who owns the script, why it is there, and how its integrity is
	 * monitored.
	 *
	 * ## OPTIONS
	 *
	 * <id>
	 * : The script's id (from `list`).
	 *
	 * --justification=<text>
	 * : Why this script is authorised to run on a checkout page. Minimum 5 characters.
	 *
	 * [--method=<method>]
	 * : Integrity method: sri, hash_monitored, vendor_managed,
	 * not_feasible_justified, or none. Default: none.
	 *
	 * [--owner=<owner>]
	 * : Who owns this script within the business.
	 *
	 * [--purpose=<purpose>]
	 * : The script's business purpose.
	 *
	 * [--provider=<provider>]
	 * : The third party that serves this script, if any.
	 *
	 * ## EXAMPLES
	 *
	 *     wp dragon-checkout-guard authorise 12 --justification="Stripe.js payment element" --method=vendor_managed --provider=Stripe --user=admin
	 *
	 * @param array<int,string>    $args       Positional args: script id.
	 * @param array<string,string> $assoc_args Flags.
	 */
	public function authorise( $args, $assoc_args ): void {
		$id = isset( $args[0] ) ? absint( $args[0] ) : 0;
		if ( $id <= 0 ) {
			\WP_CLI::error( 'Provide a valid script id.' );
		}

		$justification = (string) \WP_CLI\Utils\get_flag_value( $assoc_args, 'justification', '' );
		if ( strlen( trim( $justification ) ) < 5 ) {
			\WP_CLI::error( 'Provide --justification of at least 5 characters.' );
		}

		$method = (string) \WP_CLI\Utils\get_flag_value( $assoc_args, 'method', 'none' );
		if ( ! in_array( $method, Script_Store::INTEGRITY_METHODS, true ) ) {
			\WP_CLI::error( 'Invalid --method. Use sri, hash_monitored, vendor_managed, not_feasible_justified, or none.' );
		}

		$user_id = get_current_user_id();
		if ( 0 === $user_id ) {
			\WP_CLI::warning( 'No user context - this authorisation will be recorded without an actor. Re-run with WP-CLI\'s global --user=<id|login> to attribute it.' );
		}

		$fields = array(
			'justification'    => $justification,
			'integrity_method' => $method,
			'owner'            => sanitize_text_field( (string) \WP_CLI\Utils\get_flag_value( $assoc_args, 'owner', '' ) ),
			'business_purpose' => sanitize_text_field( (string) \WP_CLI\Utils\get_flag_value( $assoc_args, 'purpose', '' ) ),
			'provider'         => sanitize_text_field( (string) \WP_CLI\Utils\get_flag_value( $assoc_args, 'provider', '' ) ),
		);

		$error = self::authorise_error( Script_Store::authorise( $id, $user_id, $fields ) );

		if ( null !== $error ) {
			\WP_CLI::error( sprintf( $error, $id ) );
		}

		\WP_CLI::success( sprintf( 'Script %d authorised.', $id ) );
	}

	/**
	 * What `authorise` reports for what the store answered, or null when it
	 * worked.
	 *
	 * The two ways it can go wrong are opposite problems and the operator
	 * has to be told which: a script id nobody has means look the id up
	 * again, a write the database refused means the row is still there,
	 * unchanged, and the site error log is where to look. The justification
	 * and the method are checked above before the store is called, so
	 * neither is a cause by the time it answers.
	 *
	 * Pure, so both messages are testable without WP-CLI.
	 *
	 * @param bool|null $result What `Script_Store::authorise()` returned.
	 * @return string|null Message with a single `%d` for the script id, or null on success.
	 */
	public static function authorise_error( ?bool $result ): ?string {
		if ( true === $result ) {
			return null;
		}

		return null === $result
			? 'No script with id %d.'
			: 'The authorisation could not be saved and nothing was changed; check the site error log. Script id %d.';
	}

	/**
	 * Dismiss unconfirmed browser observations without confirming them.
	 *
	 * The bulk remediation path for a queue swamped by a flood of reports.
	 * Confirmed observations are never touched: they are the audit link from
	 * a promoted observation into the script registry.
	 *
	 * ## OPTIONS
	 *
	 * [<id>]
	 * : Dismiss a single observation by id (from `list --status=browser`).
	 *
	 * [--page=<key>]
	 * : Dismiss every unconfirmed observation reported for this page key.
	 * Validated against every known page key, not just enabled ones, since
	 * observations outlive a page leaving scope and those are the rows most
	 * in need of clearing.
	 *
	 * [--all-unconfirmed]
	 * : Dismiss every unconfirmed observation, across all pages. Prompts for
	 * confirmation unless --yes is passed.
	 *
	 * [--yes]
	 * : Skip the confirmation prompt on --all-unconfirmed.
	 *
	 * Provide exactly one of <id>, --page, or --all-unconfirmed.
	 *
	 * ## EXAMPLES
	 *
	 *     wp dragon-checkout-guard dismiss 42
	 *     wp dragon-checkout-guard dismiss --page=checkout
	 *     wp dragon-checkout-guard dismiss --all-unconfirmed --yes
	 *
	 * @param array<int,string>    $args       Positional args: optional observation id.
	 * @param array<string,string> $assoc_args Flags.
	 */
	public function dismiss( $args, $assoc_args ): void {
		$has_id = isset( $args[0] );
		$page   = (string) \WP_CLI\Utils\get_flag_value( $assoc_args, 'page', '' );
		$all    = (bool) \WP_CLI\Utils\get_flag_value( $assoc_args, 'all-unconfirmed', false );

		$modes = ( $has_id ? 1 : 0 ) + ( '' !== $page ? 1 : 0 ) + ( $all ? 1 : 0 );
		if ( 1 !== $modes ) {
			\WP_CLI::error( 'Provide exactly one of <id>, --page=<key>, or --all-unconfirmed.' );
		}

		if ( $has_id ) {
			$id = absint( $args[0] );
			if ( $id <= 0 ) {
				\WP_CLI::error( 'Provide a valid observation id.' );
			}

			if ( ! Observations::dismiss( $id ) ) {
				\WP_CLI::error( sprintf( 'Observation %d was not dismissed: no unconfirmed observation has that id. A confirmed observation is part of the audit trail and is never deleted here.', $id ) );
			}

			\WP_CLI::success( sprintf( 'Dismissed observation %d.', $id ) );
			return;
		}

		if ( '' !== $page ) {
			// sanitize_key() would strip the ':' out of a custom:<sha1> key, so
			// the allowlist check below is what makes the value safe - same
			// reasoning as scan()/Admin_Actions::allowed_page_key().
			$page_key = sanitize_text_field( $page );

			if ( ! isset( Scope::page_keys()[ $page_key ] ) ) {
				\WP_CLI::error( sprintf( '"%s" is not a known page key.', $page_key ) );
			}

			$deleted = Observations::dismiss_unconfirmed( $page_key );

			if ( null === $deleted ) {
				\WP_CLI::error( sprintf( 'Nothing was dismissed for %s: the database delete failed. Check the site error log and try again.', $page_key ) );
			}

			\WP_CLI::success( sprintf( 'Dismissed %d unconfirmed observation(s) for %s.', $deleted, $page_key ) );
			return;
		}

		\WP_CLI::confirm( 'Dismiss every unconfirmed browser observation across all pages?', $assoc_args );

		$deleted = Observations::dismiss_unconfirmed( null );

		if ( null === $deleted ) {
			\WP_CLI::error( 'Nothing was dismissed: the database delete failed. Check the site error log and try again.' );
		}

		\WP_CLI::success( sprintf( 'Dismissed %d unconfirmed observation(s).', $deleted ) );
	}

	/**
	 * Prune old forensic history.
	 *
	 * Low-value events past the retention window, and unconfirmed browser
	 * observations past 30 days.
	 *
	 * ## OPTIONS
	 *
	 * [--days=<n>]
	 * : Retention window in days, applied to both events and unconfirmed
	 * observations. Must be a non-negative integer; 0 clears everything
	 * eligible now (a flood-remediation escape hatch, since freshly injected
	 * rows can't be aged out otherwise). Default: the configured event
	 * retention (Settings) for events, 30 days for observations - the same
	 * defaults the daily maintenance cron uses.
	 *
	 * ## EXAMPLES
	 *
	 *     wp dragon-checkout-guard prune
	 *     wp dragon-checkout-guard prune --days=90
	 *     wp dragon-checkout-guard prune --days=0
	 *
	 * @param array<int,string>    $args       Positional args (unused).
	 * @param array<string,string> $assoc_args Flags.
	 */
	public function prune( $args, $assoc_args ): void {
		unset( $args );

		$days = \WP_CLI\Utils\get_flag_value( $assoc_args, 'days', null );

		if ( null !== $days && ! self::days_flag_is_valid( $days ) ) {
			\WP_CLI::error( 'Provide --days as a non-negative integer.' );
		}

		$event_days       = null !== $days ? absint( $days ) : (int) Settings::get( 'event_retention_days' );
		$observation_days = null !== $days ? absint( $days ) : 30;

		$events_deleted       = Events::prune( $event_days );
		$observations_deleted = Observations::prune( $observation_days );

		\WP_CLI::success(
			sprintf(
				'Pruned %d event(s) older than %d days, %d unconfirmed observation(s) older than %d days.',
				$events_deleted,
				$event_days,
				$observations_deleted,
				$observation_days
			)
		);
	}

	/**
	 * Whether a raw `--days` flag value is an acceptable non-negative integer.
	 *
	 * Deliberately stricter than `is_numeric()`: a fractional or scientific
	 * string (`0.5`, `-0.5`, `1e-9`) is numeric yet casts to `(int) 0`, which
	 * would silently land a typo in `prune()`'s "purge everything now" branch
	 * instead of erroring. Only a run of digits - with an optional leading
	 * `+` - passes, so `0` and positive integers are accepted and everything
	 * else (including a bare `--days` with no value, which arrives as `true`)
	 * is rejected.
	 *
	 * @param mixed $days Raw value from `get_flag_value()`: a string for
	 *                    `--days=<v>`, `true` for a bare `--days`, or `null`.
	 * @return bool
	 */
	public static function days_flag_is_valid( $days ): bool {
		$trimmed = is_string( $days ) ? ltrim( $days, '+' ) : '';

		return '' !== $trimmed && ctype_digit( $trimmed );
	}

	/**
	 * Render rows as CSV, neutralising every cell against spreadsheet
	 * formula injection - every stored field here is attacker-influenceable.
	 *
	 * @param array<int,array<string,mixed>> $items  Rows.
	 * @param array<int,string>              $fields Column names, in output order.
	 */
	private static function output_csv( array $items, array $fields ): void {
		$out = fopen( 'php://output', 'w' );
		if ( false === $out ) {
			\WP_CLI::error( 'Could not open output stream.' );
			return;
		}

		// The escape character is passed explicitly: PHP's proprietary
		// backslash escaping is deprecated, and an empty escape is the
		// RFC 4180 behaviour every spreadsheet expects.
		fputcsv( $out, $fields, ',', '"', '' );

		foreach ( $items as $item ) {
			$row = array();
			foreach ( $fields as $field ) {
				$value = $item[ $field ] ?? '';
				$row[] = Csv::neutralise( is_scalar( $value ) ? (string) $value : '' );
			}
			fputcsv( $out, $row, ',', '"', '' );
		}

		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Closing the php://output stream, not a filesystem handle.
		fclose( $out );
	}
}
