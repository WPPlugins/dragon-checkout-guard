<?php
/**
 * Audit trail of plugin-observed events.
 *
 * @package DragonCheckoutGuard
 */

namespace DragonCheckoutGuard;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Thin wrapper over `dcg_events`. Every write elsewhere in the plugin
 * (Script_Store, Observations) calls `record()` alongside its own status
 * change, so the table is a complete history independent of current state.
 *
 * All methods are static and touch `$wpdb` directly, so this class is
 * exercised only via wp-env, not PHPUnit.
 */
class Events {

	/**
	 * Event types eligible for `prune()` - the high-volume, low-forensic-
	 * value kinds. `authorised`/`revoked`/`ignored`/`unignored`/`changed`/
	 * `confirmed` are never pruned by this method; they are the compliance
	 * trail the plugin exists to keep.
	 *
	 * `scan_failed` is operational, not evidential: a page that keeps
	 * failing capture records one every scan (as often as every 10 minutes
	 * on the capture path), so keeping them for ever would bloat the table
	 * without adding to the compliance record. A failed *scan* is called
	 * out on the Inventory and Pages screens from the last-scan summary;
	 * a failed *capture* (`Server_Capture`, which records the same event
	 * but writes no scan summary) shows up as a stale last-capture time
	 * on that page's card.
	 *
	 * `evidence` is never listed here. One `evidence` row per completed
	 * scan is the 11.6.1 check record the exports are built from, so an
	 * aggressive retention setting must not be able to delete the very
	 * thing an assessor asks to see.
	 */
	const PRUNABLE_EVENTS = array( 'discovered', 'scan_run', 'scan_failed', 'collector_tripped', 'settings_changed' );

	/**
	 * The events table name.
	 *
	 * @return string
	 */
	private static function table(): string {
		global $wpdb;
		return $wpdb->prefix . 'dcg_events';
	}

	/**
	 * Record one event.
	 *
	 * @param string   $event     Event type (e.g. `discovered`, `authorised`).
	 * @param int|null $script_id Related script id, or null (e.g. a collector-wide event).
	 * @param array<string,mixed> $payload  Event-specific detail, stored as JSON.
	 * @param int|null $user_id   Acting user id, or null for a system event.
	 * @return bool True when the row was inserted.
	 */
	public static function record( string $event, ?int $script_id, array $payload, ?int $user_id = null ): bool {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table insert; append-only audit trail.
		$inserted = $wpdb->insert(
			self::table(),
			array(
				'event'      => $event,
				'script_id'  => $script_id,
				'user_id'    => $user_id,
				'payload'    => wp_json_encode( $payload ),
				'created_at' => current_time( 'mysql', true ),
			),
			array( '%s', '%d', '%d', '%s', '%s' )
		);

		return false !== $inserted;
	}

	/**
	 * Run a state change and its audit `record()` inside one transaction,
	 * so both land or neither does.
	 *
	 * `$work` returns true to commit; false (or an exception, which is
	 * rethrown) rolls back. The plugin's tables are created without an
	 * `ENGINE` clause, so they use the server default (InnoDB on every
	 * supported MySQL/MariaDB), where the transaction is honoured.
	 *
	 * @param callable $work Returns bool.
	 * @return bool True only if the work succeeded and the commit went through.
	 */
	public static function atomic( callable $work ): bool {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Transaction control.
		$wpdb->query( 'START TRANSACTION' );

		$ok = false;

		try {
			$ok = (bool) $work();
		} finally {
			if ( ! $ok ) {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Transaction control.
				$wpdb->query( 'ROLLBACK' );
			}
		}

		if ( ! $ok ) {
			return false;
		}

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Transaction control.
		return false !== $wpdb->query( 'COMMIT' );
	}

	/**
	 * Query events, newest first.
	 *
	 * @param array<string,mixed> $args {
	 *     Optional filters.
	 *
	 *     @type string $event     Exact event type.
	 *     @type int    $script_id Exact script id.
	 *     @type int    $per_page  Rows per page. Default 50.
	 *     @type int    $paged     1-indexed page number. Default 1.
	 * }
	 * @return array<int,array<string,mixed>> Rows, each with `payload` decoded back to an array.
	 */
	public static function query( array $args = array() ): array {
		global $wpdb;

		list( $where, $params ) = self::build_filters( $args );

		$per_page = isset( $args['per_page'] ) ? max( 1, (int) $args['per_page'] ) : 50;
		$paged    = isset( $args['paged'] ) ? max( 1, (int) $args['paged'] ) : 1;
		$offset   = ( $paged - 1 ) * $per_page;

		$sql = 'SELECT * FROM %i'
			. ( $where ? ' WHERE ' . implode( ' AND ', $where ) : '' )
			. ' ORDER BY created_at DESC, id DESC LIMIT %d OFFSET %d';

		$ordered = array_merge( array( self::table() ), $params, array( $per_page, $offset ) );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- $sql built from the fixed skeleton + allowlisted clauses above; every value is passed through prepare() below.
		$rows = $wpdb->get_results( $wpdb->prepare( $sql, $ordered ), ARRAY_A );

		return array_map( array( __CLASS__, 'decode_payload' ), $rows ? $rows : array() );
	}

	/**
	 * All events for one script, newest first.
	 *
	 * @param int $id Script id.
	 * @return array<int,array<string,mixed>> Rows, each with `payload` decoded back to an array.
	 */
	public static function for_script( int $id ): array {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table read.
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				'SELECT * FROM %i WHERE script_id = %d ORDER BY created_at DESC, id DESC',
				self::table(),
				$id
			),
			ARRAY_A
		);

		return array_map( array( __CLASS__, 'decode_payload' ), $rows ? $rows : array() );
	}

	/**
	 * Events of the given types recorded after an id, oldest first.
	 *
	 * @param int               $after_id Return only rows with a larger id.
	 * @param array<int,string> $types    Event types.
	 * @param int               $limit    Most rows to return.
	 * @return array<int,array<string,mixed>>|null Rows with `payload` decoded, or null when the read failed.
	 */
	public static function since( int $after_id, array $types, int $limit ): ?array {
		global $wpdb;

		$types = array_values( array_filter( array_map( 'strval', $types ), 'strlen' ) );

		if ( array() === $types ) {
			return array();
		}

		$placeholders = implode( ', ', array_fill( 0, count( $types ), '%s' ) );
		$sql          = "SELECT * FROM %i WHERE id > %d AND event IN ( {$placeholders} ) ORDER BY id ASC LIMIT %d";
		$params       = array_merge( array( self::table(), $after_id ), $types, array( max( 1, $limit ) ) );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- $placeholders holds only %s tokens built from the count of $types; every value is passed through prepare() below.
		$rows = $wpdb->get_results( $wpdb->prepare( $sql, $params ), ARRAY_A );

		if ( '' !== (string) ( $wpdb->last_error ?? '' ) ) {
			return null;
		}

		return array_map( array( __CLASS__, 'decode_payload' ), is_array( $rows ) ? $rows : array() );
	}

	/**
	 * The largest event id recorded so far.
	 *
	 * @return int|null 0 for an empty table, null when the read failed.
	 */
	public static function max_id(): ?int {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table read.
		$max = $wpdb->get_var( $wpdb->prepare( 'SELECT MAX(id) FROM %i', self::table() ) );

		if ( '' !== (string) ( $wpdb->last_error ?? '' ) ) {
			return null;
		}

		return (int) $max;
	}

	/**
	 * The largest id among events recorded before a moment.
	 *
	 * @param string $before UTC `Y-m-d H:i:s`.
	 * @return int|null 0 when there is none, null when the read failed.
	 */
	public static function max_id_before( string $before ): ?int {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table read.
		$max = $wpdb->get_var( $wpdb->prepare( 'SELECT MAX(id) FROM %i WHERE created_at < %s', self::table(), $before ) );

		if ( '' !== (string) ( $wpdb->last_error ?? '' ) ) {
			return null;
		}

		return (int) $max;
	}

	/**
	 * Delete low-forensic-value events (see `PRUNABLE_EVENTS`) older than
	 * `$days`. `authorised`/`revoked`/`ignored`/`unignored`/`changed`/
	 * `confirmed` events are never touched here.
	 *
	 * A non-positive `$days` means "everything prunable now": the time
	 * predicate is omitted rather than compared against `now`. Only the CLI
	 * can pass 0 - the settings path clamps `event_retention_days` to a
	 * 30-day floor, so the daily cron never reaches this branch.
	 *
	 * @param int $days Retention window, in days. `<= 0` clears every prunable event.
	 * @return int Number of rows deleted.
	 */
	public static function prune( int $days ): int {
		global $wpdb;

		$placeholders = implode( ', ', array_fill( 0, count( self::PRUNABLE_EVENTS ), '%s' ) );

		if ( $days <= 0 ) {
			$sql    = "DELETE FROM %i WHERE event IN ( {$placeholders} )";
			$params = array_merge( array( self::table() ), self::PRUNABLE_EVENTS );
		} else {
			$cutoff = gmdate( 'Y-m-d H:i:s', strtotime( "-{$days} days", time() ) );
			$sql    = "DELETE FROM %i WHERE event IN ( {$placeholders} ) AND created_at < %s";
			$params = array_merge( array( self::table() ), self::PRUNABLE_EVENTS, array( $cutoff ) );
		}

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- $placeholders holds only %s tokens (no values) built from the PRUNABLE_EVENTS class constant, not request input; every value is passed through prepare() below.
		$deleted = $wpdb->query( $wpdb->prepare( $sql, $params ) );

		return false === $deleted ? 0 : (int) $deleted;
	}

	/**
	 * Build a `WHERE` clause + parameter list from `query()`'s filter args.
	 *
	 * @param array<string,mixed> $args See `query()`.
	 * @return array{0:array<int,string>,1:array<int,mixed>}
	 */
	private static function build_filters( array $args ): array {
		$where  = array();
		$params = array();

		if ( ! empty( $args['event'] ) ) {
			$where[]  = 'event = %s';
			$params[] = (string) $args['event'];
		}

		if ( ! empty( $args['script_id'] ) ) {
			$where[]  = 'script_id = %d';
			$params[] = (int) $args['script_id'];
		}

		return array( $where, $params );
	}

	/**
	 * Decode a row's JSON `payload` column back into an array.
	 *
	 * @param array<string,mixed> $row Raw row from `$wpdb->get_results( ..., ARRAY_A )`.
	 * @return array<string,mixed>
	 */
	private static function decode_payload( array $row ): array {
		$decoded        = json_decode( (string) $row['payload'], true );
		$row['payload'] = is_array( $decoded ) ? $decoded : array();

		return $row;
	}
}
