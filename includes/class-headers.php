<?php
/**
 * Security-response-header baselining and drift detection.
 *
 * @package DragonCheckoutGuard
 */

namespace DragonCheckoutGuard;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * `extract()` and `diff()` are kept pure (their only WordPress touchpoint is
 * `apply_filters()`, stubbed in tests/bootstrap.php to return its input
 * unchanged, the same way Attribution::attribute() relies on the stubbed
 * `wp_parse_url()`) so header capture/comparison can be unit tested without
 * a database. `observe()`, `accept_baseline()`, `for_page()` and
 * `changed_count()` are the WordPress-glue entry points that read/write
 * `dcg_headers`; their write-checking and transaction behaviour is unit
 * tested against the `$wpdb` stand-in, the SQL itself only via wp-env.
 */
class Headers {

	/**
	 * Security-relevant response headers this plugin baselines and monitors
	 * for drift. Filtered by `dragoncheckoutguard_monitored_headers` inside
	 * `extract()` - the only place the list is consulted.
	 */
	const MONITORED = array(
		'content-security-policy',
		'content-security-policy-report-only',
		'report-to',
		'reporting-endpoints',
		'x-frame-options',
		'referrer-policy',
		'permissions-policy',
		'strict-transport-security',
		'cross-origin-opener-policy',
		'cross-origin-embedder-policy',
		'cross-origin-resource-policy',
		'x-content-type-options',
		'cache-control',
	);

	/**
	 * Option listing the pages whose header baseline predates scans reading
	 * untouched responses; see `adoptable_for()`.
	 */
	const LEGACY_PAGES_OPTION = 'dragoncheckoutguard_headers_legacy_pages';

	/**
	 * Extract the monitored headers from a raw header set.
	 *
	 * Accepts either the `headers_list()` shape (a list of `"Name: value"`
	 * strings, one per header - repeated for a header sent more than once)
	 * or an associative `name => value` map (e.g.
	 * `wp_remote_retrieve_headers()`), where a repeated header's value may
	 * itself be given as an array. Header names are matched
	 * case-insensitively and returned lower-cased; values are trimmed;
	 * duplicates of the same header are joined with `', '` in encounter
	 * order. Headers outside the monitored list are dropped.
	 *
	 * @param array<int|string,mixed> $header_lines_or_map `headers_list()` lines, or an assoc map.
	 * @return array<string,string> Lower-cased monitored header name => joined value.
	 */
	public static function extract( array $header_lines_or_map ): array {
		$monitored = apply_filters( 'dragoncheckoutguard_monitored_headers', self::MONITORED );
		// A filter callback isn't obliged to return an array, or to have
		// already lower-cased its additions - normalise both, since the
		// matching below is a strict, lower-cased in_array() check.
		$monitored = array_map( 'strtolower', array_map( 'strval', (array) $monitored ) );
		$collected = array();

		if ( self::is_list( $header_lines_or_map ) ) {
			foreach ( $header_lines_or_map as $line ) {
				if ( ! is_string( $line ) ) {
					continue;
				}

				$pos = strpos( $line, ':' );
				if ( false === $pos ) {
					continue;
				}

				$name  = strtolower( trim( substr( $line, 0, $pos ) ) );
				$value = trim( substr( $line, $pos + 1 ) );

				if ( ! in_array( $name, $monitored, true ) ) {
					continue;
				}

				$collected[ $name ][] = $value;
			}
		} else {
			foreach ( $header_lines_or_map as $name => $value ) {
				$name = strtolower( trim( (string) $name ) );

				if ( ! in_array( $name, $monitored, true ) ) {
					continue;
				}

				foreach ( (array) $value as $single ) {
					$collected[ $name ][] = trim( (string) $single );
				}
			}
		}

		$result = array();
		foreach ( $collected as $name => $values ) {
			$result[ $name ] = implode( ', ', $values );
		}

		return $result;
	}

	/**
	 * Diff two extracted header maps.
	 *
	 * @param array<string,string> $baseline Previously baselined headers.
	 * @param array<string,string> $current  Freshly extracted headers.
	 * @return array{added:array<string,string>,removed:array<string,string>,changed:array<string,array{0:string,1:string}>}
	 */
	public static function diff( array $baseline, array $current ): array {
		$added   = array();
		$removed = array();
		$changed = array();

		foreach ( $current as $name => $value ) {
			if ( ! array_key_exists( $name, $baseline ) ) {
				$added[ $name ] = $value;
			} elseif ( $baseline[ $name ] !== $value ) {
				$changed[ $name ] = array( $baseline[ $name ], $value );
			}
		}

		foreach ( $baseline as $name => $value ) {
			if ( ! array_key_exists( $name, $current ) ) {
				$removed[ $name ] = $value;
			}
		}

		return array(
			'added'   => $added,
			'removed' => $removed,
			'changed' => $changed,
		);
	}

	/**
	 * A header map with the named headers removed.
	 *
	 * Used to observe a response whose own request set some of its headers:
	 * the ones this plugin wrote are dropped, and what the site itself sent
	 * is still worth baselining.
	 *
	 * @param array<string,string> $headers Lower-cased header map.
	 * @param array<int,string>    $names   Lower-cased header names to drop.
	 * @return array<string,string>
	 */
	public static function without( array $headers, array $names ): array {
		return array_diff_key( $headers, array_flip( $names ) );
	}

	/**
	 * A partial view of a page's headers, completed from what is stored.
	 *
	 * For a source that cannot see every header the page is sent with
	 * (`headers_list()` holds only what PHP set): each stored header that
	 * is absent from `$current` keeps its last observed value, so the
	 * partial view can report a header that appeared or changed but never
	 * one that "disappeared" only because the source could not see it.
	 *
	 * @param array<string,string>           $current  From `extract()`.
	 * @param array<int,array<string,mixed>> $existing Rows from `for_page()`.
	 * @return array<string,string>
	 */
	public static function fill_absent( array $current, array $existing ): array {
		foreach ( $existing as $row ) {
			$name = (string) ( $row['header_name'] ?? '' );

			if ( '' !== $name && ! array_key_exists( $name, $current ) && null !== ( $row['current_value'] ?? null ) ) {
				$current[ $name ] = (string) $row['current_value'];
			}
		}

		return $current;
	}

	/**
	 * Record one observation of a page's monitored headers.
	 *
	 * First sighting for `$page_key` (no existing `dcg_headers` rows) with a
	 * non-empty `$current`: inserts a baseline row per header and records
	 * `headers_baselined`. (An empty `$current` on first sighting is a no-op
	 * - nothing was captured yet - so it doesn't repeatedly re-"baseline"
	 * zero headers on every subsequent empty observation.)
	 *
	 * Otherwise, whether anything happened is judged against the *last
	 * observed* values (each row's `current_value`), not the baseline -
	 * mirroring `Script_Store::set_content_hash()`'s fire-on-transition
	 * semantics, so a header that's still drifted from its baseline doesn't
	 * re-fire `headers_changed` on every single pageview. A transition
	 * updates the affected rows' `current_value`/`last_seen` (inserting a
	 * new row for a header seen for the first time after the original
	 * baseline), recomputing each row's `changed` flag as "does
	 * `current_value` currently differ from `baseline_value`" - a live
	 * drift indicator that self-clears if a header returns to its
	 * baselined value, independent of `accept_baseline()`. The event/action
	 * payload reports the diff against the *baseline* (what the operator
	 * actually needs to see), not against the last observation. Fires
	 * `dragoncheckoutguard_headers_changed` - an extension hook for add-ons.
	 *
	 * Every write is checked, and the rows and the event they describe land in
	 * one transaction: a failed write rolls the event back and reports false,
	 * so a lost observation is never recorded as a clean one. The extension
	 * hook fires only after that transaction commits, so an add-on is never
	 * running inside it.
	 *
	 * `$adopt_if_new` names headers that may legitimately be missing from a
	 * page's original baseline, because the request that laid it down had
	 * written those headers itself and left them out. One of them turning up
	 * on a later untouched response is a first sighting, not drift: it is
	 * inserted as its own baseline row (`changed` 0) and kept out of both the
	 * reported diff and the decision to fire `headers_changed`, so a
	 * scan-baselined page does not raise one guaranteed false alert the first
	 * time a real shopper loads it. A header that already has a row is
	 * unaffected by the list and still diffs normally, so a removed header
	 * that comes back is still drift.
	 *
	 * @param string                    $page_key      Page key.
	 * @param array<string,string>      $current       From `extract()`.
	 * @param array<int,string>         $adopt_if_new  Lower-cased header names to baseline
	 *                                                 silently when they have no row yet.
	 * @param array<int,array<string,mixed>>|null $existing Rows from `for_page()` when the
	 *                                                 caller already loaded them; null loads them here.
	 * @param int|null                  $detected      Set to how many headers THIS observation
	 *                                                 found newly added, removed or changed
	 *                                                 against the baseline: 0 for a first
	 *                                                 baseline, a no-op, a failed write, or a
	 *                                                 header still drifted from an earlier
	 *                                                 observation.
	 * @return bool False when a row write or the event insert failed, in which
	 *              case nothing was stored. A no-op observation (nothing
	 *              captured yet, or no transition since the last one) is true.
	 */
	public static function observe( string $page_key, array $current, array $adopt_if_new = array(), ?array $existing = null, ?int &$detected = null ): bool {
		global $wpdb;

		$detected = 0;

		if ( null === $existing ) {
			$existing = self::for_page( $page_key );
		}

		$now = current_time( 'mysql', true );

		if ( empty( $existing ) ) {
			if ( empty( $current ) ) {
				return true;
			}

			return Events::atomic(
				static function () use ( $wpdb, $page_key, $current, $now ): bool {
					foreach ( $current as $name => $value ) {
						// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table insert; first-sight baseline row.
						$inserted = $wpdb->query(
							$wpdb->prepare(
								'INSERT INTO %i ( page_key, header_name, baseline_value, current_value, changed, baseline_at, last_seen ) VALUES ( %s, %s, %s, %s, 0, %s, %s )',
								self::table(),
								$page_key,
								$name,
								$value,
								$value,
								$now,
								$now
							)
						);

						if ( false === $inserted ) {
							return false;
						}
					}

					return Events::record(
						'headers_baselined',
						null,
						array(
							'page_key' => $page_key,
							'headers'  => $current,
						)
					);
				}
			);
		}

		$baseline      = array();
		$last_observed = array();
		foreach ( $existing as $row ) {
			$baseline[ $row['header_name'] ] = $row['baseline_value'];

			// A row whose current_value is already NULL (a header removed on
			// a prior observation) is left out of $last_observed entirely,
			// not included as null - otherwise it would permanently look
			// "removed" again on every later call (present in $last_observed,
			// absent from $current), even though nothing has changed since.
			if ( null !== $row['current_value'] ) {
				$last_observed[ $row['header_name'] ] = $row['current_value'];
			}
		}

		$since_last = self::diff( $last_observed, $current );

		// A header on the adoption list that has no row at all is a first
		// sighting of something the original baseline could not include, so it
		// is baselined quietly rather than reported as having appeared.
		$adopted = array();
		foreach ( $adopt_if_new as $name ) {
			if ( array_key_exists( $name, $current ) && ! array_key_exists( $name, $baseline ) ) {
				$adopted[ $name ] = $current[ $name ];
			}
		}

		$added_names = array_values( array_diff( array_keys( $since_last['added'] ), array_keys( $adopted ) ) );

		$has_transition = ! empty( $added_names ) || ! empty( $since_last['removed'] ) || ! empty( $since_last['changed'] );

		if ( ! $has_transition && empty( $adopted ) ) {
			return true;
		}

		// Adopted headers are held out of the reported diff too: they are not
		// news against a baseline they were never part of.
		$baseline_diff = self::diff( $baseline, self::without( $current, array_keys( $adopted ) ) );

		// A transition since the last observation that leaves the page back
		// at its baseline - a removed header returning with the value it was
		// baselined at - is a change to the rows, not a change to report. The
		// writes below still run so the row stops showing the header as
		// missing, but nothing is recorded or fired for a diff that is empty
		// in all three directions.
		$diff_is_empty = empty( $baseline_diff['added'] ) && empty( $baseline_diff['removed'] ) && empty( $baseline_diff['changed'] );

		$written = Events::atomic(
			static function () use ( $wpdb, $page_key, $current, $now, $baseline, $since_last, $baseline_diff, $adopted, $added_names, $has_transition, $diff_is_empty ): bool {
				foreach ( $adopted as $adopted_name => $adopted_value ) {
					// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table insert; late first sighting of an adoptable header, baselined rather than flagged.
					$baselined = $wpdb->query(
						$wpdb->prepare(
							'INSERT INTO %i ( page_key, header_name, baseline_value, current_value, changed, baseline_at, last_seen ) VALUES ( %s, %s, %s, %s, 0, %s, %s )',
							self::table(),
							$page_key,
							$adopted_name,
							$adopted_value,
							$adopted_value,
							$now,
							$now
						)
					);

					if ( false === $baselined ) {
						return false;
					}
				}

				foreach ( array_merge( array_keys( $since_last['changed'] ), $added_names ) as $name ) {
					$value   = $current[ $name ];
					$drifted = ! array_key_exists( $name, $baseline ) || $baseline[ $name ] !== $value;

					// Gate insert-vs-update on whether a row exists AT ALL ($baseline,
					// built from every existing row unconditionally) - not on
					// $last_observed, which deliberately excludes already-removed
					// rows (current_value NULL). Using $last_observed here would
					// misclassify a removed-then-reappeared header as "added" and
					// attempt a second INSERT against the same (page_key,
					// header_name) UNIQUE key, which fails, leaving the row stuck
					// at NULL and re-diffing as "added" (and re-firing
					// headers_changed) on every subsequent observation.
					// Revival always updates, preserving the original baseline_value
					// so drift is still measured against it.
					if ( array_key_exists( $name, $baseline ) ) {
						if ( ! self::update_current( $page_key, $name, $value, $drifted ? 1 : 0, $now ) ) {
							return false;
						}
					} else {
						// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table insert; a monitored header seen for the first time after this page's baseline was already established.
						$inserted = $wpdb->query(
							$wpdb->prepare(
								'INSERT INTO %i ( page_key, header_name, baseline_value, current_value, changed, baseline_at, last_seen ) VALUES ( %s, %s, NULL, %s, 1, NULL, %s )',
								self::table(),
								$page_key,
								$name,
								$value,
								$now
							)
						);

						if ( false === $inserted ) {
							return false;
						}
					}
				}

				foreach ( array_keys( $since_last['removed'] ) as $name ) {
					$drifted = array_key_exists( $name, $baseline ) && null !== $baseline[ $name ];

					if ( ! self::update_current( $page_key, $name, null, $drifted ? 1 : 0, $now ) ) {
						return false;
					}
				}

				if ( ! $has_transition || $diff_is_empty ) {
					return true;
				}

				return Events::record(
					'headers_changed',
					null,
					array(
						'page_key' => $page_key,
						'diff'     => $baseline_diff,
					)
				);
			}
		);

		if ( ! $written ) {
			return false;
		}

		if ( ! $has_transition || $diff_is_empty ) {
			return true;
		}

		$detected = self::detected_count( $since_last, $added_names, $baseline_diff );

		// Outside the transaction: an add-on's own writes must not be rolled
		// back with ours, and its own transaction would commit ours early.
		do_action( 'dragoncheckoutguard_headers_changed', $page_key, $baseline_diff );

		return true;
	}

	/**
	 * How many headers one observation found newly added, removed or
	 * changed: a transition since the last observation that also differs
	 * from the baseline. A header that drifted on an earlier observation
	 * and has not moved since is backlog, not something this observation
	 * found, and one that returned to its baseline value is no change. Pure.
	 *
	 * @param array{added:array<string,string>,removed:array<string,string>,changed:array<string,array{0:string,1:string}>} $since_last    Diff against the last observed values.
	 * @param array<int,string>                                                                                           $added_names   Added headers, less any adopted ones.
	 * @param array{added:array<string,string>,removed:array<string,string>,changed:array<string,array{0:string,1:string}>} $baseline_diff Diff against the baseline.
	 * @return int
	 */
	public static function detected_count( array $since_last, array $added_names, array $baseline_diff ): int {
		$moved = array_unique(
			array_merge(
				array_map( 'strval', $added_names ),
				array_map( 'strval', array_keys( $since_last['removed'] ?? array() ) ),
				array_map( 'strval', array_keys( $since_last['changed'] ?? array() ) )
			)
		);

		$drifted = array_merge(
			array_keys( $baseline_diff['added'] ?? array() ),
			array_keys( $baseline_diff['removed'] ?? array() ),
			array_keys( $baseline_diff['changed'] ?? array() )
		);

		return count( array_intersect( $moved, array_map( 'strval', $drifted ) ) );
	}

	/**
	 * The headers a scan may baseline quietly on a page, see `observe()`'s
	 * `$adopt_if_new`.
	 *
	 * Only a page whose baseline was laid down before scans read headers
	 * from an untouched response (schema version 5 and earlier, see
	 * `Installer::install()`) can be missing the headers full mode writes
	 * for itself. Every other page's baseline already holds whatever the
	 * site sends, so one of those headers appearing later is news and is
	 * flagged as added.
	 *
	 * @param string $page_key Page key.
	 * @return array<int,string> Lower-cased header names; empty for most pages.
	 */
	public static function adoptable_for( string $page_key ): array {
		$legacy = get_option( self::LEGACY_PAGES_OPTION, array() );

		if ( ! is_array( $legacy ) || ! in_array( $page_key, array_map( 'strval', $legacy ), true ) ) {
			return array();
		}

		return Server_Capture::MUTATED_HEADERS;
	}

	/**
	 * Mark a page's baseline as complete once an untouched response has
	 * been observed for it, so it adopts nothing after that.
	 *
	 * @param string $page_key Page key.
	 */
	public static function settle_legacy( string $page_key ): void {
		$legacy = get_option( self::LEGACY_PAGES_OPTION, array() );

		if ( ! is_array( $legacy ) || ! in_array( $page_key, array_map( 'strval', $legacy ), true ) ) {
			return;
		}

		$remaining = array_values( array_diff( array_map( 'strval', $legacy ), array( $page_key ) ) );

		if ( array() === $remaining ) {
			delete_option( self::LEGACY_PAGES_OPTION );
			return;
		}

		update_option( self::LEGACY_PAGES_OPTION, $remaining, false );
	}

	/**
	 * Record which pages hold a baseline laid down before scans read
	 * untouched responses: every page with a header row. Called once, on
	 * the upgrade from such a version.
	 *
	 * @return void
	 */
	public static function seed_legacy(): void {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table read, once on upgrade.
		$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT DISTINCT page_key FROM %i', self::table() ), ARRAY_A );
		$keys = array();

		foreach ( is_array( $rows ) ? $rows : array() as $row ) {
			if ( is_array( $row ) && isset( $row['page_key'] ) && '' !== (string) $row['page_key'] ) {
				$keys[] = (string) $row['page_key'];
			}
		}

		if ( array() === $keys ) {
			return;
		}

		update_option( self::LEGACY_PAGES_OPTION, array_values( array_unique( $keys ) ), false );
	}

	/**
	 * Remove a page's header rows that came from the login form WooCommerce
	 * answers it with, recording the removal and what was removed.
	 *
	 * Before 1.0.8 every header observation of Add Payment Method was a
	 * logged-out one (the scan's probe and shoppers' pageviews), so each of
	 * its rows describes the login form, not the page. Nothing updates
	 * them any more, so left alone they would stand as that page's baseline
	 * and hold its flags open indefinitely.
	 *
	 * @param string $page_key Page key.
	 * @return bool|null Null when the page has no rows; false when the delete
	 *                   or its record failed, in which case nothing changed.
	 */
	public static function discard_login_form_rows( string $page_key ): ?bool {
		global $wpdb;

		$rows = self::for_page( $page_key );

		if ( array() === $rows ) {
			return null;
		}

		$removed = array();

		foreach ( $rows as $row ) {
			$removed[ (string) ( $row['header_name'] ?? '' ) ] = array(
				'baseline' => $row['baseline_value'] ?? null,
				'current'  => $row['current_value'] ?? null,
			);
		}

		return Events::atomic(
			static function () use ( $wpdb, $page_key, $removed ): bool {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table delete; one-off removal of rows recorded from a login form.
				$deleted = $wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE page_key = %s', self::table(), $page_key ) );

				if ( false === $deleted ) {
					return false;
				}

				return Events::record(
					'headers_discarded',
					null,
					array(
						'page_key' => $page_key,
						'reason'   => 'needs_login',
						'headers'  => $removed,
					)
				);
			}
		);
	}

	/**
	 * Accept the current values as the new baseline for a page: resets
	 * every `dcg_headers` row's `baseline_value` to its `current_value`,
	 * clears `changed`, and records `baseline_accepted`. A header that had been
	 * removed (both values NULL once re-baselined) has its row deleted, so an
	 * accepted removal stops showing on the page instead of lingering as an
	 * empty row.
	 *
	 * @param string $page_key Page key.
	 * @param int    $user_id  Acting user id.
	 * @return bool|null Null when the page has no observed headers at all:
	 *                   there is nothing to accept, and no event is recorded
	 *                   for it. False if a write or the audit insert failed;
	 *                   they run in one transaction, so a false leaves the old
	 *                   baseline in place.
	 */
	public static function accept_baseline( string $page_key, int $user_id ): ?bool {
		global $wpdb;

		if ( empty( self::for_page( $page_key ) ) ) {
			return null;
		}

		$now = current_time( 'mysql', true );

		return Events::atomic(
			static function () use ( $wpdb, $now, $page_key, $user_id ): bool {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table update; re-baseline every header row for this page.
				$result = $wpdb->query(
					$wpdb->prepare(
						'UPDATE %i SET baseline_value = current_value, changed = 0, baseline_at = %s WHERE page_key = %s',
						self::table(),
						$now,
						$page_key
					)
				);

				if ( false === $result ) {
					return false;
				}

				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table delete; drop the rows the UPDATE above just emptied.
				$removed = $wpdb->query(
					$wpdb->prepare(
						'DELETE FROM %i WHERE page_key = %s AND baseline_value IS NULL AND current_value IS NULL',
						self::table(),
						$page_key
					)
				);

				if ( false === $removed ) {
					return false;
				}

				return Events::record( 'baseline_accepted', null, array( 'page_key' => $page_key ), $user_id );
			}
		);
	}

	/**
	 * All `dcg_headers` rows for one page, ordered by header name.
	 *
	 * @param string $page_key Page key.
	 * @return array<int,array<string,mixed>>
	 */
	public static function for_page( string $page_key ): array {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table read.
		$rows = $wpdb->get_results(
			$wpdb->prepare( 'SELECT * FROM %i WHERE page_key = %s ORDER BY header_name', self::table(), $page_key ),
			ARRAY_A
		);

		return $rows ? $rows : array();
	}

	/**
	 * Count of `dcg_headers` rows currently flagged `changed`, on pages in
	 * scope.
	 *
	 * A page taken out of scope keeps its rows (they are the record), but
	 * the Headers tab lists in-scope pages only, so a flag left on one of
	 * them could never be accepted. Counting it would hold the banner, the
	 * Site Health test and the evidence record's "headers still flagged" at
	 * a number nobody can clear.
	 *
	 * @param array<int,string>|null $page_keys Pages to count; null means every page in scope.
	 * @return int
	 */
	public static function changed_count( ?array $page_keys = null ): int {
		global $wpdb;

		$page_keys = null === $page_keys ? array_keys( Scope::enabled_keys() ) : $page_keys;
		$page_keys = array_values( array_unique( array_map( 'strval', $page_keys ) ) );

		if ( array() === $page_keys ) {
			return 0;
		}

		$placeholders = implode( ', ', array_fill( 0, count( $page_keys ), '%s' ) );
		$sql          = "SELECT COUNT(*) FROM %i WHERE changed = 1 AND page_key IN ( {$placeholders} )";

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- $placeholders holds only %s tokens (no values), one per page key; every value is passed through prepare().
		return (int) $wpdb->get_var( $wpdb->prepare( $sql, array_merge( array( self::table() ), $page_keys ) ) );
	}

	/**
	 * The headers table name.
	 *
	 * @return string
	 */
	private static function table(): string {
		global $wpdb;
		return $wpdb->prefix . 'dcg_headers';
	}

	/**
	 * Update one header row's `current_value`/`changed`/`last_seen`.
	 *
	 * Uses `$wpdb->update()` rather than a hand-built `prepare()` call
	 * because a removed header's `$value` is `null` here, and `$wpdb->
	 * prepare()`'s `%s` placeholder stringifies a PHP `null` to `''`
	 * rather than binding SQL `NULL` - `$wpdb->update()` translates a
	 * PHP `null` data value to `NULL` on a nullable column instead.
	 *
	 * @param string      $page_key Page key.
	 * @param string      $name     Header name (already lower-cased).
	 * @param string|null $value    New current value, or null when the header was removed.
	 * @param int         $changed  1 if `$value` differs from the page's `baseline_value`, else 0.
	 * @param string      $now      `current_time( 'mysql', true )`.
	 * @return bool False only when the query itself failed. Zero rows matched
	 *              is a success, the same as anywhere else in WordPress.
	 */
	private static function update_current( string $page_key, string $name, ?string $value, int $changed, string $now ): bool {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table update.
		$updated = $wpdb->update(
			self::table(),
			array(
				'current_value' => $value,
				'changed'       => $changed,
				'last_seen'     => $now,
			),
			array(
				'page_key'    => $page_key,
				'header_name' => $name,
			),
			array( '%s', '%d', '%s' ),
			array( '%s', '%s' )
		);

		return false !== $updated;
	}

	/**
	 * Whether an array is list-shaped (sequential integer keys from 0) -
	 * the `headers_list()` shape, as distinct from an assoc `name => value`
	 * map. Hand-rolled rather than `array_is_list()` (PHP 8.1+) since the
	 * plugin targets PHP 8.0.
	 *
	 * @param array<int|string,mixed> $arr Array to check.
	 * @return bool
	 */
	private static function is_list( array $arr ): bool {
		if ( array() === $arr ) {
			return true;
		}

		return array_keys( $arr ) === range( 0, count( $arr ) - 1 );
	}
}
