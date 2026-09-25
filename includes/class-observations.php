<?php
/**
 * Data access for runtime (browser-reported) script observations, and the
 * ingestion budget/circuit-breaker that guards the collector endpoint.
 *
 * @package DragonCheckoutGuard
 */

namespace DragonCheckoutGuard;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Reads and writes `dcg_observations`: candidate sightings reported by the
 * passive/full browser collectors, deduplicated by (script_key, page_key),
 * pending review (`confirm()`) into the canonical `dcg_scripts` registry via
 * `Script_Store`.
 *
 * `record()` is rate-limited by an hourly budget (option
 * `dragoncheckoutguard_obs_budget`) plus a hard cap on total rows; either
 * limit trips a transient circuit breaker
 * (`dragoncheckoutguard_collector_tripped`) that other collector entry
 * points must check via `is_tripped()` before doing any work. Both limits
 * are checked *before* a batch is written, not after: the endpoint that
 * feeds this class is public, so a batch that would take the table past a
 * limit is refused outright rather than written and then regretted.
 *
 * Every method is static and touches `$wpdb`/options/transients directly, so
 * most are exercised via wp-env rather than PHPUnit. `room_for()` is pure
 * and unit tested; `record()` is unit tested against a fake `$wpdb`, because
 * what it reports back is what the public endpoint answers with.
 */
class Observations {

	/**
	 * Option holding the current hour's new-row counter, `['hour' => 'YmdH', 'count' => int]`.
	 */
	const BUDGET_OPTION = 'dragoncheckoutguard_obs_budget';

	/**
	 * Transient set when the ingestion budget is exceeded.
	 */
	const TRIPPED_TRANSIENT = 'dragoncheckoutguard_collector_tripped';

	/**
	 * Max new observation rows accepted in a rolling clock hour before tripping.
	 */
	const HOURLY_LIMIT = 500;

	/**
	 * Max total rows the table may hold before tripping, regardless of hour.
	 */
	const TOTAL_LIMIT = 5000;

	/**
	 * Percentage of `TOTAL_LIMIT` at which the daily maintenance treats the
	 * table as swamped and starts clearing it.
	 */
	const FLOOD_TRIGGER_PERCENT = 80;

	/**
	 * Percentage of `TOTAL_LIMIT` a clearance leaves behind, so a site that
	 * is being flooded gets a working collector back the next day rather
	 * than one row of headroom that refills within the hour.
	 */
	const FLOOD_TARGET_PERCENT = 50;

	/**
	 * The observations table name.
	 *
	 * @return string
	 */
	private static function table(): string {
		global $wpdb;
		return $wpdb->prefix . 'dcg_observations';
	}

	/**
	 * Record a batch of observation rows reported for one page load.
	 *
	 * No-ops (returns `refused => true` immediately, without touching the
	 * table) if the circuit breaker is already tripped, and again if the
	 * batch is larger than the room left in the budget: `room_for()`, the
	 * tighter of what is left of `HOURLY_LIMIT` this clock hour and of
	 * `TOTAL_LIMIT` overall. A batch that does not fit is refused whole: it
	 * trips the breaker without writing a single row, so the caller cannot
	 * push the table past a limit and cannot get a partial write it would
	 * read back as a success.
	 *
	 * Otherwise every row is upserted and the budget re-evaluated, which can
	 * trip the breaker for the next caller once the table is full.
	 *
	 * `refused` and `tripped` are separate answers to separate questions.
	 * `refused` means nothing was written, which is what the endpoint has to
	 * answer on; `tripped` only says the breaker is now closed to the next
	 * caller, which a batch that was written in full can also cause. `failed`
	 * counts rows the database refused, which are neither new nor updated.
	 *
	 * @param string $page_key Page key the observations were reported for.
	 * @param array<int,array<string,mixed>> $rows {
	 *     Each row, from the collector's validator.
	 *
	 *     @type string      $script_key  From `Url_Normaliser::script_key()`.
	 *     @type string|null $src         Normalised src, or null for inline.
	 *     @type string|null $inline_hash Inline content hash, or null.
	 *     @type string|null $kind        `script`|`style`, or similar.
	 *     @type int         $dyn         1 if the script arrived at runtime, else 0. Sticky once set.
	 * }
	 * @return array{new:int,updated:int,failed:int,refused:bool,tripped:bool}
	 */
	public static function record( string $page_key, array $rows ): array {
		if ( self::is_tripped() ) {
			return self::refusal();
		}

		$budget = self::load_budget();

		// Both limits, checked before anything is written. count( $rows ) is
		// the worst case (every row new); a batch that fits only because some
		// of its rows are duplicates is still refused, which errs towards
		// refusing a caller rather than towards letting the table grow past
		// its cap.
		$total_before = self::total_count();
		$room         = self::room_for( (int) $budget['count'], $total_before );

		if ( count( $rows ) > $room ) {
			self::trip(
				array(
					'hour'       => $budget['hour'],
					'hour_count' => $budget['count'],
					'total'      => $total_before,
					'page_key'   => $page_key,
				)
			);

			return self::refusal();
		}

		$new_count     = 0;
		$updated_count = 0;
		$failed_count  = 0;

		foreach ( $rows as $row ) {
			if ( ! is_array( $row ) ) {
				continue;
			}

			$script_key = isset( $row['script_key'] ) ? (string) $row['script_key'] : '';
			if ( '' === $script_key ) {
				continue;
			}

			$stored = self::upsert_observation( $script_key, $page_key, $row );

			if ( null === $stored ) {
				++$failed_count;
				continue;
			}

			if ( $stored ) {
				++$new_count;
				++$budget['count'];
			} else {
				++$updated_count;
			}
		}

		update_option( self::BUDGET_OPTION, $budget, false );

		$total   = self::total_count();
		$tripped = $budget['count'] > self::HOURLY_LIMIT || $total >= self::TOTAL_LIMIT;

		if ( $tripped ) {
			self::trip(
				array(
					'hour'       => $budget['hour'],
					'hour_count' => $budget['count'],
					'total'      => $total,
					'page_key'   => $page_key,
				)
			);
		}

		return array(
			'new'     => $new_count,
			'updated' => $updated_count,
			'failed'  => $failed_count,
			'refused' => false,
			'tripped' => $tripped,
		);
	}

	/**
	 * The result of a batch that was refused whole: nothing was written, so
	 * every counter is zero and the breaker is closed.
	 *
	 * @return array{new:int,updated:int,failed:int,refused:bool,tripped:bool}
	 */
	private static function refusal(): array {
		return array(
			'new'     => 0,
			'updated' => 0,
			'failed'  => 0,
			'refused' => true,
			'tripped' => true,
		);
	}

	/**
	 * How many new rows the next batch may write: the tighter of what is
	 * left of this clock hour's budget and of the table's total cap, never
	 * negative.
	 *
	 * Pure, so the arithmetic that decides whether a public endpoint writes
	 * at all is testable without a database. A limit that has already been
	 * passed (a cap lowered under a full table, say) returns 0 rather than a
	 * negative number, which a `count( $rows ) > $room` caller would read as
	 * room for a few more.
	 *
	 * @param int $hour_count Rows already written in the current clock hour.
	 * @param int $total      Rows currently in the table.
	 * @return int Rows the next batch may write.
	 */
	public static function room_for( int $hour_count, int $total ): int {
		return max( 0, min( self::HOURLY_LIMIT - $hour_count, self::TOTAL_LIMIT - $total ) );
	}

	/**
	 * Whether the ingestion circuit breaker is currently tripped.
	 *
	 * @return bool
	 */
	public static function is_tripped(): bool {
		return false !== get_transient( self::TRIPPED_TRANSIENT );
	}

	/**
	 * Query observations, most recently seen first.
	 *
	 * @param array<string,mixed> $args {
	 *     Optional filters.
	 *
	 *     @type string $page_key  Exact `page_key` match.
	 *     @type bool   $confirmed Filter on whether `confirmed_script_id` is set.
	 *     @type string $search    LIKE match against `src`.
	 *     @type int    $per_page  Rows per page. Default 20.
	 *     @type int    $paged     1-indexed page number. Default 1.
	 * }
	 * @return array<int,array<string,mixed>>
	 */
	public static function query( array $args = array() ): array {
		global $wpdb;

		list( $where, $params ) = self::build_filters( $args );

		$per_page = isset( $args['per_page'] ) ? max( 1, (int) $args['per_page'] ) : 20;
		$paged    = isset( $args['paged'] ) ? max( 1, (int) $args['paged'] ) : 1;
		$offset   = ( $paged - 1 ) * $per_page;

		$sql = 'SELECT * FROM %i'
			. ( $where ? ' WHERE ' . implode( ' AND ', $where ) : '' )
			. ' ORDER BY last_seen DESC LIMIT %d OFFSET %d';

		$ordered = array_merge( array( self::table() ), $params, array( $per_page, $offset ) );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- $sql built from the fixed skeleton + allowlisted clauses above; every value is passed through prepare() below.
		$rows = $wpdb->get_results( $wpdb->prepare( $sql, $ordered ), ARRAY_A );

		return $rows ? $rows : array();
	}

	/**
	 * Count observations matching `query()`'s filters.
	 *
	 * @param array<string,mixed> $args See `query()`.
	 * @return int
	 */
	public static function count( array $args = array() ): int {
		global $wpdb;

		list( $where, $params ) = self::build_filters( $args );

		$sql     = 'SELECT COUNT(*) FROM %i' . ( $where ? ' WHERE ' . implode( ' AND ', $where ) : '' );
		$ordered = array_merge( array( self::table() ), $params );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- $sql built from the fixed skeleton + allowlisted clauses above; every value is passed through prepare() below.
		return (int) $wpdb->get_var( $wpdb->prepare( $sql, $ordered ) );
	}

	/**
	 * Promote an observation to a canonical `dcg_scripts` row: builds a
	 * `Script_Store::upsert_sighting()` payload from the observation (via
	 * `Url_Normaliser`/`Attribution`/`Settings`, same as the HTML-parse
	 * path), links `confirmed_script_id`, and records the `confirmed` event.
	 *
	 * An **inline** observation is refused. The browser collector identifies
	 * an inline script by a raw `sha256()` of its body, whereas every
	 * canonical `dcg_scripts` row is keyed on the *normalised*
	 * `Inline_Fingerprint::fingerprint()`. Promoting a raw hash would mint a
	 * canonical row under an identity nothing else in the plugin can ever
	 * reproduce, and would re-fragment on the next nonce or order id. Inline
	 * scripts are confirmed from server capture, which sees the body itself.
	 *
	 * @param int $obs_id  Observation id.
	 * @param int $user_id Acting user id.
	 * @return array<string,mixed>|\WP_Error|null The confirmed script row; `null` if the
	 *                                            observation doesn't exist; a `WP_Error` with
	 *                                            code `dragoncheckoutguard_inline_not_confirmable`
	 *                                            if it is an inline observation, or
	 *                                            `dragoncheckoutguard_confirm_failed` if the
	 *                                            canonical row or the link to it could not be
	 *                                            written, in which case nothing is linked and no
	 *                                            `confirmed` event is recorded.
	 */
	public static function confirm( int $obs_id, int $user_id ) {
		global $wpdb;

		$obs = self::get( $obs_id );
		if ( null === $obs ) {
			return null;
		}

		if ( empty( $obs['src'] ) ) {
			return new \WP_Error(
				'dragoncheckoutguard_inline_not_confirmable',
				__( 'Inline scripts are confirmed from server capture, not from a browser report.', 'dragon-checkout-guard' )
			);
		}

		$result = Script_Store::upsert_sighting( self::build_script_from_observation( $obs ), (string) $obs['page_key'], 'runtime_confirmed' );

		// Id 0 means the store recorded nothing: a refused INSERT IGNORE
		// whose row could not then be found, or a refused `last_seen` bump.
		// There is no canonical row to link the observation to, so the
		// promotion is reported as failed rather than linking id 0 and
		// recording a `confirmed` event for a row that does not exist.
		if ( (int) $result['id'] < 1 ) {
			return new \WP_Error(
				'dragoncheckoutguard_confirm_failed',
				__( 'The observation could not be promoted; the database write failed.', 'dragon-checkout-guard' )
			);
		}

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table update; link the observation to its confirmed script.
		$linked = $wpdb->update( self::table(), array( 'confirmed_script_id' => $result['id'] ), array( 'id' => $obs_id ), array( '%d' ), array( '%d' ) );

		// Only false is a failure: 0 means the row already held this id, so
		// re-confirming the same observation is a successful no-op.
		if ( false === $linked ) {
			return new \WP_Error(
				'dragoncheckoutguard_confirm_failed',
				__( 'The observation could not be promoted; the database write failed.', 'dragon-checkout-guard' )
			);
		}

		Events::record(
			'confirmed',
			$result['id'],
			array(
				'observation_id' => $obs_id,
				'page_key'       => $obs['page_key'],
			),
			$user_id
		);

		return Script_Store::get( $result['id'] );
	}

	/**
	 * Dismiss an observation (delete it without confirming).
	 *
	 * Unconfirmed rows only, the same guard `dismiss_unconfirmed()` and
	 * `prune()` apply: `confirmed_script_id` links a promoted observation to
	 * its canonical `dcg_scripts` row and is part of the audit trail.
	 * `$wpdb->delete()` renders a null where-value as `IS NULL`.
	 *
	 * @param int $obs_id Observation id.
	 * @return bool True if an unconfirmed row was deleted; false if the id is
	 *              unknown, already confirmed, or the delete failed.
	 */
	public static function dismiss( int $obs_id ): bool {
		return 'dismissed' === self::dismiss_outcome( $obs_id );
	}

	/**
	 * Dismiss an observation, saying what happened: `dismissed`, `failed`
	 * (the delete was refused), `confirmed` (the row exists but was
	 * promoted into the inventory, so it is kept) or `not_found`.
	 *
	 * @param int $obs_id Observation id.
	 * @return string
	 */
	public static function dismiss_outcome( int $obs_id ): string {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table delete.
		$deleted = $wpdb->delete(
			self::table(),
			array(
				'id'                  => $obs_id,
				'confirmed_script_id' => null,
			),
			array( '%d', '%d' )
		);

		if ( is_int( $deleted ) && $deleted > 0 ) {
			return 'dismissed';
		}

		if ( false === $deleted ) {
			return 'failed';
		}

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table read; why nothing was deleted.
		$row = $wpdb->get_row(
			$wpdb->prepare( 'SELECT id, confirmed_script_id FROM %i WHERE id = %d', self::table(), $obs_id ),
			ARRAY_A
		);

		if ( is_array( $row ) && null !== ( $row['confirmed_script_id'] ?? null ) ) {
			return 'confirmed';
		}

		return 'not_found';
	}

	/**
	 * Dismiss unconfirmed observations in bulk: every unconfirmed row, or
	 * only those reported for one page key. This is the flood-remediation
	 * path - an admin can clear a swamped queue in one call instead of one
	 * form submit per row.
	 *
	 * Confirmed observations are never touched: `confirmed_script_id` links
	 * a promoted observation to its canonical `dcg_scripts` row and is part
	 * of the audit trail.
	 *
	 * A failed delete returns null, never 0: a database error and an empty
	 * queue are the opposite of each other, and reporting the failure as
	 * "nothing to dismiss" would tell an admin the flood was cleared while
	 * every row was still there.
	 *
	 * @param string|null $page_key Restrict to one page key, or null for every page.
	 * @return int|null Rows deleted, or null if the delete failed.
	 */
	public static function dismiss_unconfirmed( ?string $page_key = null ): ?int {
		global $wpdb;

		if ( null !== $page_key && '' !== $page_key ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table cleanup; unconfirmed rows only.
			$deleted = $wpdb->query(
				$wpdb->prepare(
					'DELETE FROM %i WHERE confirmed_script_id IS NULL AND page_key = %s',
					self::table(),
					$page_key
				)
			);
		} else {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table cleanup; unconfirmed rows only.
			$deleted = $wpdb->query(
				$wpdb->prepare(
					'DELETE FROM %i WHERE confirmed_script_id IS NULL',
					self::table()
				)
			);
		}

		return false === $deleted ? null : (int) $deleted;
	}

	/**
	 * Delete unconfirmed observations not seen in `$days` days.
	 *
	 * A non-positive `$days` means "everything eligible now": the time
	 * predicate is omitted rather than compared against `now`, which a row
	 * written in the same second would survive. Either way the
	 * `confirmed_script_id IS NULL` guard stands, so confirmed observations
	 * (the audit link into `dcg_scripts`) are never touched.
	 *
	 * @param int $days Retention window, in days. Default 30. `<= 0` clears all unconfirmed rows.
	 * @return int Number of rows deleted.
	 */
	public static function prune( int $days = 30 ): int {
		global $wpdb;

		if ( $days <= 0 ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table cleanup; unconfirmed rows only.
			$deleted = $wpdb->query(
				$wpdb->prepare(
					'DELETE FROM %i WHERE confirmed_script_id IS NULL',
					self::table()
				)
			);

			return false === $deleted ? 0 : (int) $deleted;
		}

		$cutoff = gmdate( 'Y-m-d H:i:s', strtotime( "-{$days} days", time() ) );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table cleanup; unconfirmed rows only.
		$deleted = $wpdb->query(
			$wpdb->prepare(
				'DELETE FROM %i WHERE confirmed_script_id IS NULL AND last_seen < %s',
				self::table(),
				$cutoff
			)
		);

		return false === $deleted ? 0 : (int) $deleted;
	}

	/**
	 * Clear a flooded observations table: when it holds at least
	 * `FLOOD_TRIGGER_PERCENT` of `TOTAL_LIMIT`, delete the most recent
	 * unconfirmed rows until it is back at `FLOOD_TARGET_PERCENT`.
	 *
	 * Newest first, not oldest: the rows a flood has just written are the
	 * newest ones, so taking the oldest would push out the genuine
	 * long-standing sightings and leave the junk sitting in the table. This
	 * way a flood eats its own rows. Age is `first_seen`, the moment a row was
	 * written: `last_seen` moves every time a real script is reported again,
	 * which would put the genuine rows at the front of the queue.
	 *
	 * The collector token is printed in every in-scope page, so any visitor
	 * can post rows until the table is full. Without this, every batch from
	 * then on is refused, the breaker re-trips hourly, `Collector::enqueue()`
	 * stops printing the collector at all, and the browser tier stays dark
	 * until the rows age out 30 days later. Nothing genuine is lost by
	 * clearing them: a real script is reported again by the next shopper's
	 * browser.
	 *
	 * Confirmed rows are never deleted: `confirmed_script_id` links a
	 * promoted observation to its canonical `dcg_scripts` row and is part of
	 * the audit trail, so a table held up by confirmed rows is left as it
	 * is. The `observations_cleared` event is written only when the delete
	 * actually removed rows, so a refused delete is never on the record as a
	 * clearance; it records `observations_clear_failed` instead, since the
	 * daily cron has no screen to report on and a collector left shut off
	 * would otherwise be the only sign of it.
	 *
	 * @return int|null Rows deleted (0 when the table is inside its trigger, or
	 *                  had no unconfirmed rows to clear), or null if the delete failed.
	 */
	public static function relieve_flood(): ?int {
		global $wpdb;

		$total = self::total_count();

		if ( $total < intdiv( self::TOTAL_LIMIT * self::FLOOD_TRIGGER_PERCENT, 100 ) ) {
			return 0;
		}

		$excess = $total - intdiv( self::TOTAL_LIMIT * self::FLOOD_TARGET_PERCENT, 100 );

		if ( $excess < 1 ) {
			return 0;
		}

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table cleanup; unconfirmed rows only.
		$deleted = $wpdb->query(
			$wpdb->prepare(
				'DELETE FROM %i WHERE confirmed_script_id IS NULL ORDER BY first_seen DESC, id DESC LIMIT %d',
				self::table(),
				$excess
			)
		);

		if ( false === $deleted ) {
			Events::record( 'observations_clear_failed', null, array( 'total' => $total ) );

			return null;
		}

		$deleted = (int) $deleted;

		if ( $deleted < 1 ) {
			return 0;
		}

		Events::record(
			'observations_cleared',
			null,
			array(
				'deleted' => $deleted,
				'total'   => $total,
			)
		);

		return $deleted;
	}

	/**
	 * Fetch an observation row by id.
	 *
	 * @param int $obs_id Observation id.
	 * @return array<string,mixed>|null
	 */
	private static function get( int $obs_id ): ?array {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table read.
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM %i WHERE id = %d', self::table(), $obs_id ), ARRAY_A );

		return $row ? $row : null;
	}

	/**
	 * Upsert one observation row by (script_key, page_key). Atomic and
	 * race-safe via `INSERT ... ON DUPLICATE KEY UPDATE` against the
	 * `obs` unique key: MySQL reports 1 affected row for the insert branch,
	 * 2 for the update branch, which is how the return value distinguishes them.
	 *
	 * @param string $script_key Script identity key.
	 * @param string $page_key   Page key.
	 * @param array<string,mixed> $row Row detail - see `record()`.
	 * @return bool|null True if this was a new row, false if an existing row was
	 *                   bumped, null if the write was refused - which is neither,
	 *                   and must not be counted as a stored row.
	 */
	private static function upsert_observation( string $script_key, string $page_key, array $row ): ?bool {
		global $wpdb;

		$now = current_time( 'mysql', true );

		$dyn = ( isset( $row['dyn'] ) && is_scalar( $row['dyn'] ) && (bool) $row['dyn'] ) ? 1 : 0;

		// GREATEST, not VALUES(dyn): dyn is sticky. Once a script has been
		// seen arriving at runtime on this page it stays flagged, even though
		// a later pageview that happens to catch it in the opening snapshot
		// reports it as static. This mirrors the OR the validator applies to
		// duplicate rows inside a single report.
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table upsert; dedup by (script_key, page_key) unique key.
		$affected = $wpdb->query(
			$wpdb->prepare(
				'INSERT INTO %i ( script_key, page_key, src, inline_hash, kind, dyn, first_seen, last_seen, count )
				VALUES ( %s, %s, %s, %s, %s, %d, %s, %s, 1 )
				ON DUPLICATE KEY UPDATE last_seen = VALUES(last_seen), count = count + 1, dyn = GREATEST(dyn, VALUES(dyn))',
				self::table(),
				$script_key,
				$page_key,
				$row['src'] ?? null,
				$row['inline_hash'] ?? null,
				$row['kind'] ?? null,
				$dyn,
				$now,
				$now
			)
		);

		if ( false === $affected ) {
			return null;
		}

		return 1 === (int) $affected;
	}

	/**
	 * Total row count in `dcg_observations`.
	 *
	 * @return int
	 */
	private static function total_count(): int {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table aggregate.
		return (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i', self::table() ) );
	}

	/**
	 * Load the current hourly budget counter, resetting it if the clock
	 * hour has rolled over since it was last saved.
	 *
	 * @return array{hour:string,count:int}
	 */
	private static function load_budget(): array {
		$current_hour = gmdate( 'YmdH' );
		$budget       = get_option( self::BUDGET_OPTION, array() );

		if ( ! is_array( $budget ) || ! isset( $budget['hour'], $budget['count'] ) || $current_hour !== $budget['hour'] ) {
			$budget = array(
				'hour'  => $current_hour,
				'count' => 0,
			);
		}

		return $budget;
	}

	/**
	 * Trip the ingestion circuit breaker for one hour, and record/fire the
	 * `collector_tripped` event.
	 *
	 * @param array<string,mixed> $stats Budget stats at the moment of tripping.
	 */
	private static function trip( array $stats ): void {
		set_transient( self::TRIPPED_TRANSIENT, $stats, HOUR_IN_SECONDS );

		Events::record( 'collector_tripped', null, $stats );
		do_action( 'dragoncheckoutguard_collector_tripped', $stats );
	}

	/**
	 * Build a `Script_Store::upsert_sighting()` `$s` payload from an
	 * observation row, computing `src_host`/`src_display`/`attribution`
	 * the same way the HTML-parse path does.
	 *
	 * @param array<string,mixed> $obs Observation row.
	 * @return array<string,mixed>
	 */
	private static function build_script_from_observation( array $obs ): array {
		$home_url = home_url();
		$src      = ! empty( $obs['src'] ) ? (string) $obs['src'] : null;

		$src_display = null;
		if ( null !== $src ) {
			$redacted_params = Settings::redacted_params();
			$src_display     = Url_Normaliser::display( $src, $redacted_params );
		}

		return array(
			'script_key'         => $obs['script_key'],
			'kind'               => $obs['kind'] ?? 'script',
			'src'                => $src,
			'src_host'           => null !== $src ? Url_Normaliser::host( $src ) : null,
			'src_display'        => $src_display,
			'inline_fingerprint' => $obs['inline_hash'] ?? null,
			'inline_preview'     => null,
			'handle'             => null,
			'attribution'        => Attribution::attribute( $src, $home_url ),
		);
	}

	/**
	 * Build a `WHERE` clause + parameter list from `query()`'s filter args.
	 *
	 * @param array<string,mixed> $args See `query()`.
	 * @return array{0:array<int,string>,1:array<int,mixed>}
	 */
	private static function build_filters( array $args ): array {
		global $wpdb;

		$where  = array();
		$params = array();

		if ( ! empty( $args['page_key'] ) ) {
			$where[]  = 'page_key = %s';
			$params[] = (string) $args['page_key'];
		}

		if ( isset( $args['confirmed'] ) ) {
			$where[] = ! empty( $args['confirmed'] ) ? 'confirmed_script_id IS NOT NULL' : 'confirmed_script_id IS NULL';
		}

		if ( ! empty( $args['search'] ) ) {
			$where[]  = 'src LIKE %s';
			$params[] = '%' . $wpdb->esc_like( (string) $args['search'] ) . '%';
		}

		return array( $where, $params );
	}
}
