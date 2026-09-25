<?php
/**
 * Data access for the registry of confirmed/candidate checkout scripts.
 *
 * @package DragonCheckoutGuard
 */

namespace DragonCheckoutGuard;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Reads and writes `dcg_scripts` (one row per unique script, keyed by
 * `Url_Normaliser::script_key()`) and `dcg_page_scripts` (which pages a
 * script has been seen on, and how it was found there).
 *
 * All methods are static and touch `$wpdb` directly, so this class is
 * exercised only via wp-env, not PHPUnit.
 */
class Script_Store {

	/**
	 * Allowed `status` column values.
	 */
	const STATUSES = array( 'new', 'authorised', 'ignored' );

	/**
	 * Allowed `integrity_method` column values.
	 */
	const INTEGRITY_METHODS = array( 'sri', 'hash_monitored', 'vendor_managed', 'not_feasible_justified', 'none' );

	/**
	 * The justification stored on the plugin's own collector row when it
	 * self-authorises. Deliberately not translated: it is evidence written
	 * into the database once, read later by whoever is reviewing the site,
	 * and it must not change meaning with the admin's display language.
	 */
	const COLLECTOR_JUSTIFICATION = 'Dragon Checkout Guard browser collector: part of this site\'s script-integrity monitoring control';

	/**
	 * The justification stored on the collector's own configuration row -
	 * the inline block the plugin localizes its script with. Untranslated
	 * for the same reason as the one above: it is evidence, written once.
	 */
	const COLLECTOR_CONFIG_JUSTIFICATION = 'Dragon Checkout Guard browser collector configuration: part of this site\'s script-integrity monitoring control';

	/**
	 * The scripts table name.
	 *
	 * @return string
	 */
	private static function table(): string {
		global $wpdb;
		return $wpdb->prefix . 'dcg_scripts';
	}

	/**
	 * The page_scripts table name.
	 *
	 * @return string
	 */
	private static function page_scripts_table(): string {
		global $wpdb;
		return $wpdb->prefix . 'dcg_page_scripts';
	}

	/**
	 * Record one sighting of a script on a page: inserts a new `dcg_scripts`
	 * row (status `new`) if this `script_key` has never been seen, or bumps
	 * `last_seen`/`seen_count` on the existing row. Either way, upserts the
	 * corresponding `dcg_page_scripts` row.
	 *
	 * Race-safe against concurrent first-sightings of the same script (e.g.
	 * two overlapping checkout pageloads) via `INSERT IGNORE` against the
	 * `script_key` unique key, followed by a fallback update.
	 *
	 * @param array<string,mixed> $s {
	 *     Script identity/detail, typically from Html_Parser or a runtime observation.
	 *
	 *     @type string      $script_key         From `Url_Normaliser::script_key()`.
	 *     @type string      $kind               `script`|`style`, or similar. Defaults to `script`.
	 *     @type string|null $src                Normalised src, or null for inline.
	 *     @type string|null $src_host           Src host.
	 *     @type string|null $src_display        Redaction-safe display src.
	 *     @type string|null $inline_fingerprint Inline content fingerprint.
	 *     @type string|null $inline_preview     Inline content preview.
	 *     @type string|null $handle             WP script/style handle, if registered.
	 *     @type string      $attribution        From `Attribution::attribute()`.
	 * }
	 * @param string $page_key    Page key the sighting occurred on.
	 * @param string $source_type `registry`|`html`|`runtime_confirmed`.
	 * @return array{id:int,is_new:bool,fingerprint_changed:bool,self_authorised:bool}
	 *         `self_authorised` is true only for the plugin's own collector
	 *         row, and only when the `authorised` audit event was written:
	 *         the row is authorised either way, but an audit write that was
	 *         refused is not reported as though it had landed.
	 */
	public static function upsert_sighting( array $s, string $page_key, string $source_type ): array {
		global $wpdb;

		$script_key          = (string) ( $s['script_key'] ?? '' );
		$now                 = current_time( 'mysql', true );
		$fingerprint_changed = false;
		$self_authorised     = false;

		// The plugin's own collector is this site's script-integrity
		// control, not third-party checkout code: it is authorised the
		// moment it is first seen, with the full compliance record an
		// assessor reads, rather than sitting in New asking the admin to
		// review the reviewer.
		//
		// Only ever from the `registry` tier. That handle comes from
		// WordPress's script registry, which page output cannot write to;
		// the `html` tier reads its handle out of an element's `id`
		// attribute, so anything printing `id="…collector-js-extra"` could
		// otherwise have itself filed as authorised and skip review
		// entirely.
		$is_collector = 'registry' === $source_type && Collector::HANDLE === (string) ( $s['handle'] ?? '' );

		if ( $is_collector ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table dedup insert; INSERT IGNORE + unique key on script_key makes this race-safe.
			$inserted = $wpdb->query(
				$wpdb->prepare(
					'INSERT IGNORE INTO %i ( script_key, kind, src, src_host, src_display, inline_fingerprint, inline_preview, handle, attribution, status, integrity_method, justification, owner, provider, authorised_at, review_due_at, first_seen, last_seen, seen_count )
					VALUES ( %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 1 )',
					self::table(),
					$script_key,
					(string) ( $s['kind'] ?? 'script' ),
					$s['src'] ?? null,
					$s['src_host'] ?? null,
					$s['src_display'] ?? null,
					$s['inline_fingerprint'] ?? null,
					$s['inline_preview'] ?? null,
					$s['handle'] ?? null,
					(string) ( $s['attribution'] ?? '' ),
					'authorised',
					'hash_monitored',
					// The collector is two rows: its script, and the inline
					// block it is configured with. Each says which it is.
					null === ( $s['src'] ?? null ) ? self::COLLECTOR_CONFIG_JUSTIFICATION : self::COLLECTOR_JUSTIFICATION,
					'Dragon Checkout Guard',
					'Dragon Core',
					$now,
					self::resolve_review_due_at( null ),
					$now,
					$now
				)
			);
		} else {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table dedup insert; INSERT IGNORE + unique key on script_key makes this race-safe.
			$inserted = $wpdb->query(
				$wpdb->prepare(
					'INSERT IGNORE INTO %i ( script_key, kind, src, src_host, src_display, inline_fingerprint, inline_preview, handle, attribution, status, integrity_method, first_seen, last_seen, seen_count )
					VALUES ( %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 1 )',
					self::table(),
					$script_key,
					(string) ( $s['kind'] ?? 'script' ),
					$s['src'] ?? null,
					$s['src_host'] ?? null,
					$s['src_display'] ?? null,
					$s['inline_fingerprint'] ?? null,
					$s['inline_preview'] ?? null,
					$s['handle'] ?? null,
					(string) ( $s['attribution'] ?? '' ),
					'new',
					'none',
					$now,
					$now
				)
			);
		}

		$is_new = 1 === (int) $inserted;

		if ( $is_new ) {
			$id = (int) $wpdb->insert_id;
		} else {
			$existing = self::find_by_key( $script_key );
			$id       = $existing ? (int) $existing['id'] : 0;

			if ( $id > 0 ) {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table update; bump last_seen/seen_count on a repeat sighting.
				$bumped = $wpdb->query(
					$wpdb->prepare(
						'UPDATE %i SET last_seen = %s, seen_count = seen_count + 1 WHERE id = %d',
						self::table(),
						$now,
						$id
					)
				);

				// A refused bump means this sighting was not recorded, so
				// nothing further is claimed for it: no page-script row, no
				// fingerprint write, and no id back to the caller.
				if ( false === $bumped ) {
					return array(
						'id'                  => 0,
						'is_new'              => false,
						'fingerprint_changed' => false,
						'self_authorised'     => false,
					);
				}

				// A handle-keyed inline block keeps one row as its content
				// changes, so a differing fingerprint is drift on this row
				// rather than a second row. A row that had no fingerprint
				// yet has nothing to have drifted from, so that first value
				// is stored quietly.
				$new_fingerprint = (string) ( $s['inline_fingerprint'] ?? '' );
				$stored_raw      = $existing['inline_fingerprint'] ?? null;
				$old_fingerprint = ( null === $stored_raw || '' === $stored_raw ) ? null : (string) $stored_raw;

				if ( '' !== $new_fingerprint && $old_fingerprint !== $new_fingerprint ) {
					// A row fingerprinted before 1.0.7 holds the old form,
					// which ignored every string literal, so it cannot say
					// whether a URL in the block changed since it was
					// reviewed. Nothing reviewed rests on a `new` row, so
					// that one is re-baselined quietly; any other is flagged
					// as a change for a person to look at again.
					$legacy   = (string) ( $s['inline_legacy_fingerprint'] ?? '' );
					$upgraded = null !== $old_fingerprint && '' !== $legacy && $old_fingerprint === $legacy;
					$quiet    = $upgraded && 'new' === (string) ( $existing['status'] ?? '' );
					$previous = $quiet ? null : $old_fingerprint;

					$noted = self::note_inline_fingerprint(
						$id,
						$previous,
						$new_fingerprint,
						(string) ( $s['inline_preview'] ?? '' ),
						$upgraded && ! $quiet ? array( 'reason' => 'fingerprint_upgrade' ) : array()
					);

					// Drift that could not be stored is not reported as
					// drift: the row still holds the old fingerprint, so the
					// next sighting must detect it again rather than the
					// change being counted once and lost.
					$fingerprint_changed = $noted && null !== $previous;
				}
			}
		}

		if ( $id > 0 ) {
			self::upsert_page_script( $id, $page_key, $source_type, $now );
		}

		if ( $is_new && $id > 0 ) {
			$row = self::get( $id );

			// Which tier saw it first: an admin confirming a browser-only
			// observation is an `admin` discovery, everything else is
			// server-side capture. Recording both as `server` would put a
			// wrong provenance in the append-only evidence trail.
			$tier = 'runtime_confirmed' === $source_type ? 'admin' : 'server';

			Events::record(
				'discovered',
				$id,
				array(
					'page_key'    => $page_key,
					'tier'        => $tier,
					'src_display' => $row['src_display'] ?? null,
				)
			);

			/**
			 * Fires the first time a script is recorded. Extension hook for
			 * add-ons.
			 *
			 * @param array<string,mixed>|null $row      The new `dcg_scripts` row.
			 * @param string                   $page_key Page key the sighting occurred on.
			 * @param string                   $tier     `server` for server-side capture,
			 *                                           `admin` for an admin-confirmed
			 *                                           runtime observation.
			 */
			do_action( 'dragoncheckoutguard_script_discovered', $row, $page_key, $tier );

			if ( $is_collector ) {
				// Recorded after the discovery it followed, so the trail
				// reads discovered then authorised, and flagged `self` with
				// no acting user: nobody signed this off, the plugin
				// authorised its own control. Deliberately not routed
				// through `authorise()` - that fires
				// `dragoncheckoutguard_script_authorised`, which means an
				// administrator acted.
				//
				// The row is already inserted as authorised and stays that
				// way, but an audit write that did not land is never
				// reported as though it had: the caller is told the
				// authorisation is unevidenced instead.
				$self_authorised = Events::record( 'authorised', $id, array( 'self' => true ), null );
			}
		}

		return array(
			'id'                  => $id,
			'is_new'              => $is_new,
			'fingerprint_changed' => $fingerprint_changed,
			'self_authorised'     => $self_authorised,
		);
	}

	/**
	 * Re-key, in place, the rows whose src an earlier release stored in a
	 * form the browser-grade normaliser (1.0.7) now writes differently only
	 * in ways that name the same URL: an explicit default port
	 * (`https://js.stripe.com:443/v3/`), a missing path
	 * (`https://js.stripe.com`), an upper-case or Unicode (IDN) host. Their
	 * next sighting would otherwise open a new, unreviewed row and leave the
	 * reviewed one behind to go stale.
	 *
	 * Nothing else is re-keyed. A stored src whose host an older parser
	 * read differently from a browser (`https://evil.example\@js.stripe.com/`)
	 * keeps its row, and the script the browser really loads is recorded
	 * as a new, unreviewed one - an authorisation is never carried to a URL
	 * nobody reviewed. A row whose new key is already taken is left alone.
	 *
	 * Idempotent: a re-keyed row already normalises to itself. Each re-key
	 * is written with its `rekeyed` audit event in one transaction; the row
	 * id, and so every event and ledger entry referring to it, is unchanged.
	 *
	 * @param string $home Site home URL.
	 * @return int Rows re-keyed.
	 */
	public static function rekey_legacy_srcs( string $home ): int {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table read, once per schema upgrade.
		$rows = $wpdb->get_results(
			$wpdb->prepare( 'SELECT * FROM %i WHERE src IS NOT NULL', self::table() ),
			ARRAY_A
		);

		$redacted = class_exists( __NAMESPACE__ . '\Settings' ) ? Settings::redacted_params() : array();
		$done     = 0;

		foreach ( is_array( $rows ) ? $rows : array() as $row ) {
			$old = (string) ( $row['src'] ?? '' );

			if ( '' === $old || (string) ( $row['script_key'] ?? '' ) !== Url_Normaliser::script_key( $old, null ) ) {
				continue;
			}

			$new = self::rekeyed_src( $old, $home );

			if ( null === $new ) {
				continue;
			}

			$key = Url_Normaliser::script_key( $new, null );

			if ( null !== self::find_by_key( $key ) ) {
				continue;
			}

			$id   = (int) $row['id'];
			$data = array(
				'script_key'  => $key,
				'src'         => $new,
				'src_host'    => Url_Normaliser::host( $new ),
				'src_display' => Url_Normaliser::display( $new, $redacted ),
			);

			$old_display = (string) ( $row['src_display'] ?? Url_Normaliser::display( $old, $redacted ) );

			$ok = Events::atomic(
				static function () use ( $wpdb, $id, $data, $old_display ): bool {
					// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table update.
					$updated = $wpdb->update( self::table(), $data, array( 'id' => $id ), array( '%s', '%s', '%s', '%s' ), array( '%d' ) );

					if ( 1 !== $updated ) {
						return false;
					}

					return Events::record(
						'rekeyed',
						$id,
						array(
							'old' => $old_display,
							'new' => $data['src_display'],
						)
					);
				}
			);

			if ( ! $ok ) {
				continue;
			}

			++$done;

			/**
			 * Fires when a script row's identity key was rewritten in place
			 * by the 1.0.7 upgrade, because its stored src now normalises to
			 * the same URL in a canonical form. The row id is unchanged.
			 *
			 * @param array<string,mixed> $row         The row, with its new key and src.
			 * @param string              $old_display The src as it was displayed before.
			 * @param string              $new_display The src as it is displayed now.
			 */
			do_action( 'dragoncheckoutguard_script_rekeyed', array_merge( $row, $data ), $old_display, $data['src_display'] );
		}

		return $done;
	}

	/**
	 * The canonical form of a stored src when it differs from the stored one
	 * only in scheme or host case, an IDN host, an explicit default port or
	 * a missing path; otherwise null.
	 *
	 * @param string $old  Stored src.
	 * @param string $home Site home URL.
	 * @return string|null
	 */
	private static function rekeyed_src( string $old, string $home ): ?string {
		$new = Url_Normaliser::normalise( $old, $home );

		if ( null === $new || $new === $old || 1 === preg_match( '/[\\\\\x00-\x20\x7F]/', $old ) ) {
			return null;
		}

		$parts = wp_parse_url( $old );

		if ( ! is_array( $parts ) || empty( $parts['scheme'] ) || empty( $parts['host'] )
			|| isset( $parts['user'] ) || isset( $parts['pass'] ) || isset( $parts['fragment'] ) ) {
			return null;
		}

		$scheme = strtolower( (string) $parts['scheme'] );
		$host   = Url_Normaliser::site( 'https://' . $parts['host'] . '/' );
		$port   = isset( $parts['port'] ) ? (int) $parts['port'] : null;

		if ( ( 'http' === $scheme && 80 === $port ) || ( 'https' === $scheme && 443 === $port ) ) {
			$port = null;
		}

		$path  = isset( $parts['path'] ) && '' !== $parts['path'] ? (string) $parts['path'] : '/';
		$query = isset( $parts['query'] ) && '' !== $parts['query'] ? '?' . $parts['query'] : '';
		$light = $scheme . '://' . $host . ( null !== $port ? ':' . $port : '' ) . $path . $query;

		return '' !== $host && $light === $new ? $new : null;
	}

	/**
	 * Upsert a `dcg_page_scripts` row: dedup of (script_id, page_key, source_type).
	 *
	 * @param int    $script_id   Script id.
	 * @param string $page_key    Page key.
	 * @param string $source_type `registry`|`html`|`runtime_confirmed`.
	 * @param string $now         `current_time( 'mysql', true )`.
	 */
	private static function upsert_page_script( int $script_id, string $page_key, string $source_type, string $now ): void {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table upsert; dedup by composite primary key.
		$wpdb->query(
			$wpdb->prepare(
				'INSERT INTO %i ( script_id, page_key, source_type, last_seen ) VALUES ( %d, %s, %s, %s )
				ON DUPLICATE KEY UPDATE last_seen = VALUES(last_seen)',
				self::page_scripts_table(),
				$script_id,
				$page_key,
				$source_type,
				$now
			)
		);
	}

	/**
	 * Fetch a script row by id.
	 *
	 * @param int $id Script id.
	 * @return array<string,mixed>|null
	 */
	public static function get( int $id ): ?array {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table read.
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM %i WHERE id = %d', self::table(), $id ), ARRAY_A );

		return $row ? $row : null;
	}

	/**
	 * Fetch a script row by its identity key.
	 *
	 * @param string $key From `Url_Normaliser::script_key()`.
	 * @return array<string,mixed>|null
	 */
	public static function find_by_key( string $key ): ?array {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table read.
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM %i WHERE script_key = %s', self::table(), $key ), ARRAY_A );

		return $row ? $row : null;
	}

	/**
	 * Query scripts.
	 *
	 * @param array<string,mixed> $args {
	 *     Optional filters.
	 *
	 *     @type string $status   Exact `status` match.
	 *     @type string $search   LIKE match against `src_display`, `handle`, `attribution`.
	 *     @type bool   $changed  Filter on `content_hash_changed`.
	 *     @type string $page_key Restrict to scripts seen on this page key.
	 *     @type string $orderby  `column[ ASC|DESC]`. Column allowlisted; default `last_seen DESC`.
	 *     @type int    $paged    1-indexed page number. Default 1.
	 *     @type int    $per_page Rows per page. Default 20.
	 * }
	 * @return array<int,array<string,mixed>>
	 */
	public static function query( array $args = array() ): array {
		global $wpdb;

		list( $where, $params, $join, $join_params ) = self::build_filters( $args );

		$orderby  = self::sanitize_orderby( isset( $args['orderby'] ) ? (string) $args['orderby'] : 'last_seen DESC' );
		$per_page = isset( $args['per_page'] ) ? max( 1, (int) $args['per_page'] ) : 20;
		$paged    = isset( $args['paged'] ) ? max( 1, (int) $args['paged'] ) : 1;
		$offset   = ( $paged - 1 ) * $per_page;

		$sql = 'SELECT DISTINCT s.* FROM %i s'
			. $join
			. ( $where ? ' WHERE ' . implode( ' AND ', $where ) : '' )
			. ' ORDER BY ' . $orderby
			. ' LIMIT %d OFFSET %d';

		$ordered = array_merge( array( self::table() ), $join_params, $params, array( $per_page, $offset ) );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- $sql built from the fixed skeleton + allowlisted clauses above; every value is passed through prepare() below.
		$rows = $wpdb->get_results( $wpdb->prepare( $sql, $ordered ), ARRAY_A );

		return $rows ? $rows : array();
	}

	/**
	 * Count scripts matching `query()`'s filters (ignores `orderby`/`paged`/`per_page`).
	 *
	 * @param array<string,mixed> $args See `query()`.
	 * @return int
	 */
	public static function count( array $args = array() ): int {
		global $wpdb;

		list( $where, $params, $join, $join_params ) = self::build_filters( $args );

		$sql = 'SELECT COUNT(DISTINCT s.id) FROM %i s'
			. $join
			. ( $where ? ' WHERE ' . implode( ' AND ', $where ) : '' );

		$ordered = array_merge( array( self::table() ), $join_params, $params );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- $sql built from the fixed skeleton + allowlisted clauses above; every value is passed through prepare() below.
		return (int) $wpdb->get_var( $wpdb->prepare( $sql, $ordered ) );
	}

	/**
	 * Counts by status, plus `total`, `changed` (content_hash_changed = 1,
	 * independent of status) and `changed_authorised` (the same flag on
	 * authorised rows only).
	 *
	 * The two drift counts are not interchangeable. `changed` backs the
	 * inventory's Changed filter, which lists every flagged row whatever its
	 * status. `changed_authorised` is for anything that says a script
	 * changed *since it was authorised*, which is only true of a row that
	 * was.
	 *
	 * @return array{total:int,new:int,authorised:int,ignored:int,changed:int,changed_authorised:int}
	 */
	public static function counts(): array {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table aggregate.
		$rows = $wpdb->get_results(
			$wpdb->prepare( 'SELECT status, COUNT(*) AS n FROM %i GROUP BY status', self::table() ),
			ARRAY_A
		);

		$counts = array(
			'total'              => 0,
			'new'                => 0,
			'authorised'         => 0,
			'ignored'            => 0,
			// Every row carrying the drift flag, whatever its status: this is
			// what the inventory's Changed filter lists.
			'changed'            => 0,
			// Only the authorised ones. `authorise()` clears the flag, so a
			// script nobody has authorised whose content drifted between two
			// integrity passes is in `changed` too - and a screen saying
			// "changed since it was authorised" would be saying something
			// untrue about it.
			'changed_authorised' => 0,
		);

		foreach ( (array) $rows as $row ) {
			$status = (string) $row['status'];
			$n      = (int) $row['n'];

			if ( isset( $counts[ $status ] ) ) {
				$counts[ $status ] = $n;
			}
			$counts['total'] += $n;
		}

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table aggregate.
		$counts['changed'] = (int) $wpdb->get_var(
			$wpdb->prepare( 'SELECT COUNT(*) FROM %i WHERE content_hash_changed = 1', self::table() )
		);

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table aggregate.
		$counts['changed_authorised'] = (int) $wpdb->get_var(
			$wpdb->prepare( "SELECT COUNT(*) FROM %i WHERE status = 'authorised' AND content_hash_changed = 1", self::table() )
		);

		return $counts;
	}

	/**
	 * Where a set of scripts has been seen, in one query.
	 *
	 * Used by the inventory table, which shows a page list and a
	 * server/browser tier per row: doing this per row would be one query
	 * per listed script.
	 *
	 * @param array<int,int> $ids Script ids.
	 * @return array<int,array<string,array<int,string>>> Script id => page key => source types.
	 */
	public static function pages_for( array $ids ): array {
		global $wpdb;

		$ids = array_values( array_unique( array_filter( array_map( 'absint', $ids ) ) ) );

		if ( empty( $ids ) ) {
			return array();
		}

		$placeholders = implode( ', ', array_fill( 0, count( $ids ), '%d' ) );
		$sql          = "SELECT script_id, page_key, source_type FROM %i WHERE script_id IN ( {$placeholders} ) ORDER BY page_key";
		$params       = array_merge( array( self::page_scripts_table() ), $ids );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- $placeholders holds only %d tokens (no values), built from the count of an absint()-mapped list; every value is passed through prepare() below.
		$rows = $wpdb->get_results( $wpdb->prepare( $sql, $params ), ARRAY_A );

		$map = array();

		foreach ( (array) $rows as $row ) {
			$script_id = (int) $row['script_id'];
			$page_key  = (string) $row['page_key'];

			if ( ! isset( $map[ $script_id ][ $page_key ] ) ) {
				$map[ $script_id ][ $page_key ] = array();
			}

			$map[ $script_id ][ $page_key ][] = (string) $row['source_type'];
		}

		return $map;
	}

	/**
	 * Authorised-script sources, shaped for a CSP `script-src` allowlist:
	 * every distinct host of an authorised remote script, and every
	 * distinct content hash of an authorised inline script.
	 *
	 * Filtered so an add-on (e.g. a CSP report generator) can extend or
	 * override the list without touching this class.
	 *
	 * @return array{0:array<int,string>,1:array<int,string>} `[hosts, inline hashes]`.
	 */
	public static function authorised_sources(): array {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table read.
		$rows = $wpdb->get_results(
			$wpdb->prepare( "SELECT src_host, src, content_hash FROM %i WHERE status = 'authorised'", self::table() ),
			ARRAY_A
		);

		$hosts  = array();
		$hashes = array();

		foreach ( (array) $rows as $row ) {
			if ( ! empty( $row['src'] ) && ! empty( $row['src_host'] ) ) {
				$hosts[] = (string) $row['src_host'];
			} elseif ( empty( $row['src'] ) && ! empty( $row['content_hash'] ) ) {
				$hashes[] = (string) $row['content_hash'];
			}
		}

		$hosts  = array_values( array_unique( $hosts ) );
		$hashes = array_values( array_unique( $hashes ) );

		$hosts = (array) apply_filters( 'dragoncheckoutguard_authorised_sources', $hosts, $hashes );

		return array( $hosts, $hashes );
	}

	/**
	 * Authorise a script: records the compliance fields, sets `status`
	 * `authorised`, and clears `content_hash_changed` (a fresh authorisation
	 * supersedes any prior drift flag).
	 *
	 * @param int   $id      Script id.
	 * @param int   $user_id Acting user id.
	 * @param array<string,mixed> $fields {
	 *     @type string $justification    Required, minimum 5 characters.
	 *     @type string $owner
	 *     @type string $business_purpose
	 *     @type string $provider
	 *     @type string $integrity_method One of `Script_Store::INTEGRITY_METHODS`.
	 *     @type string $review_due_at    `Y-m-d`. Defaults to +12 months.
	 * }
	 * The row change and its `authorised` audit line are written in one
	 * transaction, so a refused audit insert rolls the row back: an
	 * authorised script with no authorisation on the record is the one thing
	 * an assessor cannot be handed. The hook fires only after the commit.
	 *
	 * `$expected` binds the authorisation to the content the reviewer was
	 * shown: `shown_value()` of the row as it was drawn. When it is given and
	 * the row no longer carries that value (the script changed between the
	 * page being drawn and the click), nothing is written and false comes
	 * back; `is_stale()` tells that apart from a refused write. It is a
	 * separate argument rather than a field because `$fields` is recorded in
	 * the audit line and handed to the frozen hook as posted.
	 *
	 * @param int                 $id       Script id.
	 * @param int                 $user_id  Acting user id.
	 * @param array<string,mixed> $fields   See above.
	 * @param string|null         $expected The `shown_value()` the reviewer saw, or null to skip the check.
	 * @return bool|null True when both landed; null when there is no such script;
	 *                   false when `justification`/`integrity_method` fail validation,
	 *                   the content no longer matches `$expected`, or the row or its
	 *                   audit line could not be written. A caller showing a message
	 *                   needs those apart: one is a record that has gone, the others
	 *                   a record that is still there, unchanged.
	 */
	public static function authorise( int $id, int $user_id, array $fields, ?string $expected = null ): ?bool {
		global $wpdb;

		$justification = isset( $fields['justification'] ) ? trim( (string) $fields['justification'] ) : '';
		if ( strlen( $justification ) < 5 ) {
			return false;
		}

		$integrity_method = isset( $fields['integrity_method'] ) ? (string) $fields['integrity_method'] : 'none';
		if ( ! in_array( $integrity_method, self::INTEGRITY_METHODS, true ) ) {
			return false;
		}

		$review_due_at = self::resolve_review_due_at( $fields['review_due_at'] ?? null );
		$now           = current_time( 'mysql', true );

		$data = array(
			'status'               => 'authorised',
			'justification'        => $justification,
			'owner'                => isset( $fields['owner'] ) ? (string) $fields['owner'] : null,
			'business_purpose'     => isset( $fields['business_purpose'] ) ? (string) $fields['business_purpose'] : null,
			'provider'             => isset( $fields['provider'] ) ? (string) $fields['provider'] : null,
			'integrity_method'     => $integrity_method,
			'review_due_at'        => $review_due_at,
			'content_hash_changed' => 0,
			'authorised_by'        => $user_id,
			'authorised_at'        => $now,
		);

		// Record what was actually written, not what was posted: a blank
		// review date resolves to +12 months on the row, and justification/
		// integrity method are normalised above. The event is the evidence a
		// reviewer reads, so it has to match the row.
		$recorded = array_merge(
			$fields,
			array(
				'justification'    => $justification,
				'integrity_method' => $integrity_method,
				'review_due_at'    => $review_due_at,
			)
		);

		$row   = null;
		$found = true;

		$ok = Events::atomic(
			static function () use ( $wpdb, $id, $data, $recorded, $user_id, $expected, &$row, &$found ): bool {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table update.
				$updated = $wpdb->update(
					self::table(),
					$data,
					array( 'id' => $id ),
					array( '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%d', '%d', '%s' ),
					array( '%d' )
				);

				if ( false === $updated ) {
					return false;
				}

				$row = self::get( $id );

				// The update was accepted and matched nothing, so there is no
				// such script. That is not a refused write, and the caller is
				// told which it was.
				if ( null === $row ) {
					$found = false;

					return false;
				}

				// Read back after the write, inside the transaction, so a
				// change that landed at any point before it rolls this back.
				if ( null !== $expected && ! self::is_current( $row, $expected ) ) {
					return false;
				}

				return Events::record( 'authorised', $id, $recorded, $user_id );
			}
		);

		if ( ! $found ) {
			return null;
		}

		if ( ! $ok || null === $row ) {
			return false;
		}

		// The hook keeps the posted $fields: $row already carries the
		// resolved values, so the frozen seam's signature stays untouched.
		do_action( 'dragoncheckoutguard_script_authorised', $row, $user_id, $fields );

		return true;
	}

	/**
	 * The value a reviewer is shown as a script's content: its content hash,
	 * or an inline block's fingerprint when there is no hash. Pure.
	 *
	 * @param array<string,mixed> $row A `dcg_scripts` row.
	 * @return string
	 */
	public static function shown_value( array $row ): string {
		$value = (string) ( $row['content_hash'] ?? '' );

		return '' !== $value ? $value : (string) ( $row['inline_fingerprint'] ?? '' );
	}

	/**
	 * Whether a row still carries the content a reviewer was shown. Pure.
	 *
	 * @param array<string,mixed> $row      A `dcg_scripts` row.
	 * @param string              $expected The `shown_value()` the reviewer saw.
	 * @return bool
	 */
	public static function is_current( array $row, string $expected ): bool {
		return hash_equals( self::shown_value( $row ), $expected );
	}

	/**
	 * Whether a refused `authorise()` was refused because the script's
	 * content moved on from what the reviewer saw: the row still exists and
	 * no longer matches `$expected`.
	 *
	 * @param int    $id       Script id.
	 * @param string $expected The `shown_value()` the reviewer saw.
	 * @return bool
	 */
	public static function is_stale( int $id, string $expected ): bool {
		$row = self::get( $id );

		return null !== $row && ! self::is_current( $row, $expected );
	}

	/**
	 * Revoke a script's authorisation: back to `status` `new`.
	 *
	 * @param int $id      Script id.
	 * @param int $user_id Acting user id.
	 * @return bool|null True when it landed, null when there is no such script,
	 *                   false when the write was refused.
	 */
	public static function revoke( int $id, int $user_id ): ?bool {
		$result = self::set_status( $id, 'new', 'revoked', $user_id );

		if ( ! $result['found'] ) {
			return null;
		}

		if ( null === $result['row'] ) {
			return false;
		}

		do_action( 'dragoncheckoutguard_script_revoked', $result['row'], $user_id );

		return true;
	}

	/**
	 * Ignore a script: `status` `ignored`.
	 *
	 * @param int $id      Script id.
	 * @param int $user_id Acting user id.
	 * @return bool|null See `revoke()`.
	 */
	public static function ignore( int $id, int $user_id ): ?bool {
		return self::status_result( self::set_status( $id, 'ignored', 'ignored', $user_id ) );
	}

	/**
	 * Un-ignore a script: back to `status` `new`.
	 *
	 * @param int $id      Script id.
	 * @param int $user_id Acting user id.
	 * @return bool|null See `revoke()`.
	 */
	public static function unignore( int $id, int $user_id ): ?bool {
		return self::status_result( self::set_status( $id, 'new', 'unignored', $user_id ) );
	}

	/**
	 * `set_status()`'s outcome as the tri-state the public methods return.
	 *
	 * @param array{found:bool,row:array<string,mixed>|null} $result What `set_status()` reported.
	 * @return bool|null
	 */
	private static function status_result( array $result ): ?bool {
		if ( ! $result['found'] ) {
			return null;
		}

		return null !== $result['row'];
	}

	/**
	 * Set a script's content hash. If it differs from the previously known
	 * hash (and a previous hash existed), flags `content_hash_changed` and
	 * records/fires the `changed` event.
	 *
	 * A drift (flag + `changed` event) is written in one transaction, so a
	 * failed audit insert rolls the flag back and the next refresh
	 * re-detects the drift from the unchanged stored hash.
	 *
	 * @param int         $id       Script id.
	 * @param string|null $old_hash Previously known content hash, or null if none was recorded yet.
	 * @param string      $new_hash New content hash.
	 * @return bool False if the write (or, on drift, the audit insert) failed.
	 */
	public static function set_content_hash( int $id, ?string $old_hash, string $new_hash ): bool {
		global $wpdb;

		$changed = null !== $old_hash && $old_hash !== $new_hash;

		// Clearing `integrity_error` belongs with the hash itself: the row
		// has a hash now, so a leftover "could not be hashed" reason would
		// contradict what is on screen next to it.
		$data    = array(
			'content_hash'    => $new_hash,
			'integrity_error' => null,
		);
		$formats = array( '%s', '%s' );

		if ( ! $changed ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table update.
			return false !== $wpdb->update( self::table(), $data, array( 'id' => $id ), $formats, array( '%d' ) );
		}

		$data['content_hash_changed'] = 1;
		$formats[]                    = '%d';

		$row = null;

		$ok = Events::atomic(
			static function () use ( $wpdb, $id, $data, $formats, $old_hash, $new_hash, &$row ): bool {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table update.
				$updated = $wpdb->update( self::table(), $data, array( 'id' => $id ), $formats, array( '%d' ) );

				if ( false === $updated ) {
					return false;
				}

				$row = self::get( $id );
				if ( null === $row ) {
					return true;
				}

				return Events::record(
					'changed',
					$id,
					array(
						'old' => $old_hash,
						'new' => $new_hash,
					)
				);
			}
		);

		if ( $ok && null !== $row ) {
			do_action( 'dragoncheckoutguard_script_changed', $row, $old_hash, $new_hash );
		}

		return $ok;
	}

	/**
	 * Record why a script could not be hashed, so the inventory can say
	 * "not hashed, because ..." instead of leaving the column blank and the
	 * reason only in the integrity pass's own head.
	 *
	 * Written as NULL when the reason is cleared, so "is there a reason" is
	 * a plain emptiness check at the view.
	 *
	 * @param int         $id   Script id.
	 * @param string|null $code One of the `Integrity` reason codes, or null to clear.
	 * @return bool False if the write was refused.
	 */
	public static function set_integrity_error( int $id, ?string $code ): bool {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table update.
		$updated = $wpdb->update(
			self::table(),
			array( 'integrity_error' => $code ),
			array( 'id' => $id ),
			array( '%s' ),
			array( '%d' )
		);

		return false !== $updated;
	}

	/**
	 * Store an inline block's content fingerprint and preview. If the
	 * fingerprint differs from the previously known one (and a previous one
	 * existed), flags `content_hash_changed` and records/fires the `changed`
	 * event, tagged `inline` so the audit trail says which kind of drift it
	 * was.
	 *
	 * This is how a handle-keyed inline block records a content change: the
	 * block keeps its row, and the change shows on it. Written in one
	 * transaction for the same reason as `set_content_hash()` - a failed
	 * audit insert rolls the flag back, and the next sighting re-detects the
	 * drift from the unchanged stored fingerprint.
	 *
	 * @param int         $id              Script id.
	 * @param string|null $old_fingerprint Previously known fingerprint, or null if none was recorded yet.
	 * @param string      $new_fingerprint New fingerprint.
	 * @param string      $preview         New content preview, already scrubbed for display.
	 * @param array       $detail          Extra fields for the `changed` event payload
	 *                                     (`reason` => `fingerprint_upgrade` when the
	 *                                     stored value was the pre-1.0.7 form).
	 * @return bool False if the write (or, on drift, the audit insert) failed.
	 */
	public static function note_inline_fingerprint( int $id, ?string $old_fingerprint, string $new_fingerprint, string $preview, array $detail = array() ): bool {
		global $wpdb;

		$changed = null !== $old_fingerprint && $old_fingerprint !== $new_fingerprint;

		$data = array(
			'inline_fingerprint' => $new_fingerprint,
			'inline_preview'     => $preview,
		);

		$formats = array( '%s', '%s' );

		if ( ! $changed ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table update.
			return false !== $wpdb->update( self::table(), $data, array( 'id' => $id ), $formats, array( '%d' ) );
		}

		$data['content_hash_changed'] = 1;
		$formats[]                    = '%d';

		$row = null;

		$ok = Events::atomic(
			static function () use ( $wpdb, $id, $data, $formats, $old_fingerprint, $new_fingerprint, $detail, &$row ): bool {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table update.
				$updated = $wpdb->update( self::table(), $data, array( 'id' => $id ), $formats, array( '%d' ) );

				if ( false === $updated ) {
					return false;
				}

				$row = self::get( $id );
				if ( null === $row ) {
					return true;
				}

				return Events::record(
					'changed',
					$id,
					array_merge(
						array(
							'old'  => $old_fingerprint,
							'new'  => $new_fingerprint,
							'kind' => 'inline',
						),
						$detail
					)
				);
			}
		);

		if ( $ok && null !== $row ) {
			/**
			 * Fires when a script's content changed. Extension hook for
			 * add-ons.
			 *
			 * @param array<string,mixed> $row             The `dcg_scripts` row.
			 * @param string|null         $old_fingerprint Previously known fingerprint.
			 * @param string              $new_fingerprint New fingerprint.
			 */
			do_action( 'dragoncheckoutguard_script_changed', $row, $old_fingerprint, $new_fingerprint );
		}

		return $ok;
	}

	/**
	 * Shared status-change helper for `revoke()`/`ignore()`/`unignore()`:
	 * updates `status`, records the event, and reports whether the script
	 * exists and whether both writes landed.
	 *
	 * Both writes go in one transaction, like `authorise()`: a status the
	 * event log cannot account for is a hole in the compliance record, so a
	 * refused audit insert rolls the status back and the caller reports that
	 * nothing happened.
	 *
	 * @param int    $id      Script id.
	 * @param string $status  New `status` value.
	 * @param string $event   Event type to record.
	 * @param int    $user_id Acting user id.
	 * @return array{found:bool,row:array<string,mixed>|null} `found` is false only when
	 *         there is no such script; `row` is the fresh row, or null when nothing
	 *         was written.
	 */
	private static function set_status( int $id, string $status, string $event, int $user_id ): array {
		global $wpdb;

		$row   = null;
		$found = true;

		$ok = Events::atomic(
			static function () use ( $wpdb, $id, $status, $event, $user_id, &$row, &$found ): bool {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table update.
				$updated = $wpdb->update( self::table(), array( 'status' => $status ), array( 'id' => $id ), array( '%s' ), array( '%d' ) );

				if ( false === $updated ) {
					return false;
				}

				$row = self::get( $id );

				// The update was accepted and matched nothing, so there is no
				// such script - which the caller has to be able to tell apart
				// from a write the database refused.
				if ( null === $row ) {
					$found = false;

					return false;
				}

				return Events::record( $event, $id, array(), $user_id );
			}
		);

		return array(
			'found' => $found,
			'row'   => $ok ? $row : null,
		);
	}

	/**
	 * Resolve `authorise()`'s `review_due_at` field: the given `Y-m-d` if
	 * well-formed, otherwise `+12 months` from now.
	 *
	 * Well-formed means a real calendar date, not just the right shape:
	 * `2026-02-31` matches the pattern and no `datetime` column. The admin
	 * form already refuses one, but `authorise()` is a public API an add-on
	 * calls directly, so the check belongs here too.
	 *
	 * @param mixed $raw Raw `review_due_at` input.
	 * @return string `Y-m-d H:i:s`, suitable for the `datetime` column.
	 */
	private static function resolve_review_due_at( $raw ): string {
		if ( is_string( $raw )
			&& 1 === preg_match( '/^(\d{4})-(\d{2})-(\d{2})$/', $raw, $parts )
			&& checkdate( (int) $parts[2], (int) $parts[3], (int) $parts[1] )
		) {
			return $raw . ' 00:00:00';
		}

		$default_ts = strtotime( '+12 months', time() );

		return gmdate( 'Y-m-d', $default_ts ) . ' 00:00:00';
	}

	/**
	 * Build a `WHERE`/`JOIN` clause + parameter lists from `query()`'s filter args.
	 *
	 * @param array<string,mixed> $args See `query()`.
	 * @return array{0:array<int,string>,1:array<int,mixed>,2:string,3:array<int,mixed>}
	 */
	private static function build_filters( array $args ): array {
		global $wpdb;

		$where       = array();
		$params      = array();
		$join        = '';
		$join_params = array();

		if ( ! empty( $args['status'] ) ) {
			$where[]  = 's.status = %s';
			$params[] = (string) $args['status'];
		}

		if ( ! empty( $args['search'] ) ) {
			$like     = '%' . $wpdb->esc_like( (string) $args['search'] ) . '%';
			$where[]  = '( s.src_display LIKE %s OR s.handle LIKE %s OR s.attribution LIKE %s )';
			$params[] = $like;
			$params[] = $like;
			$params[] = $like;
		}

		if ( isset( $args['changed'] ) ) {
			$where[]  = 's.content_hash_changed = %d';
			$params[] = ! empty( $args['changed'] ) ? 1 : 0;
		}

		if ( ! empty( $args['page_key'] ) ) {
			$join          = ' INNER JOIN %i ps ON ps.script_id = s.id';
			$join_params[] = self::page_scripts_table();
			$where[]       = 'ps.page_key = %s';
			$params[]      = (string) $args['page_key'];
		}

		return array( $where, $params, $join, $join_params );
	}

	/**
	 * Sanitize `query()`'s `orderby` arg against an allowlist of columns.
	 *
	 * @param string $orderby Raw `column[ ASC|DESC]`.
	 * @return string Safe `s.<column> ASC|DESC`.
	 */
	private static function sanitize_orderby( string $orderby ): string {
		$allowed = array( 'id', 'script_key', 'status', 'first_seen', 'last_seen', 'seen_count', 'attribution', 'handle', 'src_display', 'review_due_at', 'content_hash_changed' );

		$parts  = preg_split( '/\s+/', trim( $orderby ) );
		$column = isset( $parts[0] ) && in_array( $parts[0], $allowed, true ) ? $parts[0] : 'last_seen';
		$dir    = isset( $parts[1] ) && 'ASC' === strtoupper( $parts[1] ) ? 'ASC' : 'DESC';

		return 's.' . $column . ' ' . $dir;
	}
}
