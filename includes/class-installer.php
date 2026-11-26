<?php
/**
 * Database schema installer + activation/deactivation glue.
 *
 * @package DragonCheckoutGuard
 */

namespace DragonCheckoutGuard;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Creates/upgrades the plugin's tables and (de)schedules its cron.
 *
 * `tables()` is kept pure (takes the prefix and charset clause, touches no
 * globals) so the schema can be asserted in unit tests without a database.
 * `activate()`/`deactivate()` are the WordPress-glue entry points, exercised
 * only via wp-env.
 */
class Installer {

	/**
	 * Schema version. Bump when the table structure changes, so
	 * `maybe_upgrade()` re-runs `dbDelta()` on sites that are already
	 * installed and would otherwise never see the new structure.
	 *
	 * Bump it when the install or upgrade CHECKS change too, not only the table
	 * structure. `maybe_upgrade()` returns early while the stored version matches,
	 * so a site stamped by a build that could stamp over a missing table would
	 * never reach a newly added confirmation: the installations needing the repair
	 * are exactly the ones that would skip it.
	 */
	const DB_VERSION = '7';

	/**
	 * Option holding the installed schema version.
	 */
	const VERSION_OPTION = 'dragoncheckoutguard_db_version';

	/**
	 * Option holding the passive-collector shared secret.
	 */
	const TOKEN_OPTION = 'dragoncheckoutguard_collector_token';

	/**
	 * Option holding the code of the last install step that failed
	 * (`tables`, `cron` or `version`), rendered as an admin notice until a
	 * later `maybe_upgrade()` completes the install. Absent when healthy.
	 */
	const INSTALL_ERROR_OPTION = 'dragoncheckoutguard_install_error';

	/**
	 * Transient set after a failed install; while it exists `maybe_upgrade()`
	 * does not retry, so a broken site is not running dbDelta on every
	 * admin request. Activation ignores it.
	 */
	const INSTALL_RETRY_TRANSIENT = 'dragoncheckoutguard_install_retry';

	/**
	 * How long `maybe_upgrade()` waits before retrying a failed install.
	 */
	const INSTALL_RETRY_TTL = 10 * MINUTE_IN_SECONDS;

	/**
	 * Weekly full-scan cron hook.
	 */
	const WEEKLY_HOOK = 'dragoncheckoutguard_weekly_scan';

	/**
	 * Daily maintenance (retention/prune) cron hook.
	 */
	const DAILY_HOOK = 'dragoncheckoutguard_daily_maintenance';

	/**
	 * The CREATE TABLE statements for all five tables, keyed by short name.
	 *
	 * @param string $prefix  The `$wpdb->prefix`.
	 * @param string $charset The `$wpdb->get_charset_collate()` clause.
	 * @return array<string,string>
	 */
	public static function tables( string $prefix, string $charset ): array {
		return array(
			'scripts'      => self::scripts_sql( $prefix, $charset ),
			'observations' => self::observations_sql( $prefix, $charset ),
			'page_scripts' => self::page_scripts_sql( $prefix, $charset ),
			'headers'      => self::headers_sql( $prefix, $charset ),
			'events'       => self::events_sql( $prefix, $charset ),
		);
	}

	/**
	 * The full table names, keyed the same as `tables()`.
	 *
	 * @param string $prefix The `$wpdb->prefix`.
	 * @return array<string,string>
	 */
	public static function table_names( string $prefix ): array {
		$names = array();

		foreach ( array( 'scripts', 'observations', 'page_scripts', 'headers', 'events' ) as $key ) {
			$names[ $key ] = $prefix . 'dcg_' . $key;
		}

		return $names;
	}

	/**
	 * Registry of confirmed/candidate checkout scripts.
	 *
	 * @param string $prefix  The `$wpdb->prefix`.
	 * @param string $charset The charset/collate clause.
	 * @return string
	 */
	private static function scripts_sql( string $prefix, string $charset ): string {
		$table = $prefix . 'dcg_scripts';

		return "CREATE TABLE {$table} (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			script_key char(64) NOT NULL,
			kind varchar(16) NOT NULL DEFAULT 'script',
			src text NULL,
			src_host varchar(255) NULL,
			src_display text NULL,
			inline_fingerprint char(64) NULL,
			inline_preview varchar(255) NULL,
			handle varchar(191) NULL,
			attribution varchar(191) NOT NULL DEFAULT '',
			content_hash char(64) NULL,
			content_hash_changed tinyint(1) NOT NULL DEFAULT 0,
			integrity_error varchar(32) NULL,
			status varchar(16) NOT NULL DEFAULT 'new',
			justification text NULL,
			owner varchar(191) NULL,
			business_purpose text NULL,
			provider varchar(191) NULL,
			integrity_method varchar(32) NOT NULL DEFAULT 'none',
			review_due_at datetime NULL,
			integrity_checked_at datetime NULL,
			authorised_by bigint(20) unsigned NULL,
			authorised_at datetime NULL,
			first_seen datetime NOT NULL,
			last_seen datetime NOT NULL,
			seen_count int(10) unsigned NOT NULL DEFAULT 1,
			PRIMARY KEY  (id),
			UNIQUE KEY script_key (script_key),
			KEY status (status),
			KEY attribution (attribution(64)),
			KEY last_seen (last_seen),
			KEY review_due_at (review_due_at),
			KEY integrity_checked_at (integrity_checked_at)
		) {$charset};";
	}

	/**
	 * Per-page sightings of scripts, keyed to a script (once confirmed).
	 *
	 * @param string $prefix  The `$wpdb->prefix`.
	 * @param string $charset The charset/collate clause.
	 * @return string
	 */
	private static function observations_sql( string $prefix, string $charset ): string {
		$table = $prefix . 'dcg_observations';

		return "CREATE TABLE {$table} (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			script_key char(64) NOT NULL,
			page_key varchar(64) NOT NULL,
			src text NULL,
			inline_hash char(64) NULL,
			kind varchar(16) NULL,
			dyn tinyint(1) NOT NULL DEFAULT 0,
			first_seen datetime NOT NULL,
			last_seen datetime NOT NULL,
			count int(10) unsigned NOT NULL DEFAULT 1,
			confirmed_script_id bigint(20) unsigned NULL,
			PRIMARY KEY  (id),
			UNIQUE KEY obs (script_key, page_key),
			KEY last_seen (last_seen)
		) {$charset};";
	}

	/**
	 * Confirmed script-to-page linking table (dedup of observations).
	 *
	 * @param string $prefix  The `$wpdb->prefix`.
	 * @param string $charset The charset/collate clause.
	 * @return string
	 */
	private static function page_scripts_sql( string $prefix, string $charset ): string {
		$table = $prefix . 'dcg_page_scripts';

		return "CREATE TABLE {$table} (
			script_id bigint(20) unsigned NOT NULL,
			page_key varchar(64) NOT NULL,
			source_type varchar(24) NOT NULL,
			last_seen datetime NOT NULL,
			PRIMARY KEY  (script_id,page_key,source_type)
		) {$charset};";
	}

	/**
	 * Security-header baselines per page, for drift detection.
	 *
	 * @param string $prefix  The `$wpdb->prefix`.
	 * @param string $charset The charset/collate clause.
	 * @return string
	 */
	private static function headers_sql( string $prefix, string $charset ): string {
		$table = $prefix . 'dcg_headers';

		return "CREATE TABLE {$table} (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			page_key varchar(64) NOT NULL,
			header_name varchar(64) NOT NULL,
			baseline_value text NULL,
			current_value text NULL,
			changed tinyint(1) NOT NULL DEFAULT 0,
			baseline_at datetime NULL,
			last_seen datetime NOT NULL,
			PRIMARY KEY  (id),
			UNIQUE KEY ph (page_key, header_name)
		) {$charset};";
	}

	/**
	 * Audit trail of plugin-observed events (status changes, alerts, etc).
	 *
	 * @param string $prefix  The `$wpdb->prefix`.
	 * @param string $charset The charset/collate clause.
	 * @return string
	 */
	private static function events_sql( string $prefix, string $charset ): string {
		$table = $prefix . 'dcg_events';

		return "CREATE TABLE {$table} (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			event varchar(32) NOT NULL,
			script_id bigint(20) unsigned NULL,
			user_id bigint(20) unsigned NULL,
			payload longtext NULL,
			created_at datetime NOT NULL,
			PRIMARY KEY  (id),
			KEY event (event),
			KEY created_at (created_at),
			KEY script_id (script_id)
		) {$charset};";
	}

	/**
	 * Run `dbDelta()` over every table, then confirm each one exists.
	 *
	 * `dbDelta()` returns a description of what it attempted, not whether
	 * it succeeded, so the return value here comes from `SHOW TABLES` and,
	 * for the newest column, `SHOW COLUMNS`.
	 *
	 * @return bool True only when every table, and the newest column, is present afterwards.
	 */
	private static function create_tables(): bool {
		global $wpdb;

		if ( ! function_exists( 'dbDelta' ) ) {
			require_once ABSPATH . 'wp-admin/includes/upgrade.php';
		}

		dbDelta( array_values( self::tables( $wpdb->prefix, $wpdb->get_charset_collate() ) ) );

		foreach ( self::table_names( $wpdb->prefix ) as $table ) {
			if ( ! self::table_exists( $table ) ) {
				return false;
			}
		}

		/*
		 * dbDelta reports what it attempted for columns as well, so a
		 * scripts table that exists but did not take the newest column would
		 * stamp the version and then refuse every write that uses it. Checked
		 * here so it fails the install the same way a missing table does: an
		 * admin notice and a retry, not a silently half-upgraded site.
		 */
		return self::column_exists( $wpdb->prefix . 'dcg_scripts', 'integrity_error' );
	}

	/**
	 * Whether a column is present on a table.
	 *
	 * @param string $table  Full table name.
	 * @param string $column Column name.
	 * @return bool
	 */
	private static function column_exists( string $table, string $column ): bool {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Schema check immediately after dbDelta(); must not be cached.
		$found = $wpdb->get_var( $wpdb->prepare( 'SHOW COLUMNS FROM %i LIKE %s', $table, $wpdb->esc_like( $column ) ) );

		return is_string( $found ) && strtolower( $found ) === strtolower( $column );
	}

	/**
	 * Whether a table is present in the database.
	 *
	 * @param string $table Full table name.
	 * @return bool
	 */
	private static function table_exists( string $table ): bool {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Schema check immediately after dbDelta(); must not be cached.
		$found = $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $table ) ) );

		return is_string( $found ) && strtolower( $found ) === strtolower( $table );
	}

	/**
	 * Bring an already-installed site's schema up to `DB_VERSION`.
	 *
	 * Hooked on `admin_init`: activation alone is not enough, because an
	 * updated plugin is not re-activated, so a site that installed at an
	 * older schema would keep running without the newer columns/indexes.
	 * The version option gates it, so this is one `get_option()` on a
	 * normal admin request and `dbDelta()` only on the request that
	 * actually crosses a version boundary.
	 */
	public static function maybe_upgrade(): void {
		if ( (string) get_option( self::VERSION_OPTION, '' ) === self::DB_VERSION ) {
			return;
		}

		if ( false !== get_transient( self::INSTALL_RETRY_TRANSIENT ) ) {
			return;
		}

		self::install();
	}

	/**
	 * Activation: generate the collector token if missing, then run the
	 * install (tables, cron, schema version stamp) and store the alert
	 * cursor.
	 */
	public static function activate(): void {
		self::ensure_token();

		self::install();
		self::prime_alert_cursor();
	}

	/**
	 * Per-request self-repair, hooked on `init`: put back a collector token,
	 * the tables or a recurring cron event that has gone missing.
	 *
	 * Activation alone cannot be relied on for any of them. Network
	 * activation runs the activation hook on the main site only, so a
	 * subsite would have no token (its browser collector would never load)
	 * and no tables - and until an administrator opened its dashboard,
	 * every checkout capture on it would write to tables that are not
	 * there. A site whose schema version is not the current one is
	 * therefore installed here, on whichever request comes first, through
	 * the same throttled `maybe_upgrade()` the dashboard uses. A cron event
	 * deleted after install (a cron cleaner, a migrated cron option) would
	 * otherwise stop the weekly 11.6.1 check with nothing to say so. When
	 * nothing is missing all of this is a cached `get_option()` and
	 * `wp_next_scheduled()`.
	 */
	public static function ensure_runtime(): void {
		self::ensure_token();

		if ( (string) get_option( self::VERSION_OPTION, '' ) !== self::DB_VERSION ) {
			// Installs and schedules cron, or records why it could not.
			self::maybe_upgrade();
			self::prime_alert_cursor();

			return;
		}

		self::schedule_cron();
		self::prime_alert_cursor();
	}

	/**
	 * Store the alert cursor if there is none yet (see `Alerts::prime()`),
	 * once the tables are confirmed. Covers a new install, an upgrade from
	 * a version without alerts, and a network-activated subsite. Once the
	 * cursor exists this is one autoloaded `get_option()`.
	 *
	 * Nothing here may break the request that runs it, so a failure is
	 * left for `Scanner`, which primes the cursor again before each scan.
	 */
	private static function prime_alert_cursor(): void {
		if ( (string) get_option( self::VERSION_OPTION, '' ) !== self::DB_VERSION ) {
			return;
		}

		try {
			Alerts::prime();
		} catch ( \Throwable $e ) {
			unset( $e );
		}
	}

	/**
	 * Generate the collector token if this site has none. An existing
	 * token is never replaced: rotating it is an explicit admin action.
	 */
	private static function ensure_token(): void {
		if ( ! get_option( self::TOKEN_OPTION ) ) {
			update_option( self::TOKEN_OPTION, wp_generate_password( 64, false, false ) );
		}
	}

	/**
	 * Create/upgrade the tables, schedule the cron jobs, then stamp the
	 * schema version - in that order, so the version (which gates
	 * `maybe_upgrade()`) is only recorded once everything before it is
	 * confirmed. Any failure is recorded in `INSTALL_ERROR_OPTION` for the
	 * admin notice and leaves the version unstamped, so a later admin
	 * request (after `INSTALL_RETRY_TTL`) retries; success clears both.
	 *
	 * @return bool
	 */
	private static function install(): bool {
		$previous = (string) get_option( self::VERSION_OPTION, '' );

		self::ensure_token();

		if ( ! self::create_tables() ) {
			return self::fail_install( 'tables' );
		}

		if ( ! self::schedule_cron() ) {
			return self::fail_install( 'cron' );
		}

		// Best effort: a row it cannot re-key keeps its old key, and the
		// script is recorded again as a new row on its next sighting.
		Script_Store::rekey_legacy_srcs( home_url( '/' ) );

		// Schema 5 and earlier baselined headers from the scan's own
		// response, which left out the two headers it writes for itself.
		if ( '' !== $previous && (int) $previous < 6 ) {
			Headers::seed_legacy();
		}

		// Schema 6 and earlier recorded Add Payment Method's headers from
		// the login form a logged-out request gets. Best effort: a refused
		// delete leaves the rows as they were and records nothing.
		if ( '' !== $previous && (int) $previous < 7 ) {
			Headers::discard_login_form_rows( 'add_payment_method' );
		}

		update_option( self::VERSION_OPTION, self::DB_VERSION );

		if ( (string) get_option( self::VERSION_OPTION, '' ) !== self::DB_VERSION ) {
			return self::fail_install( 'version' );
		}

		delete_option( self::INSTALL_ERROR_OPTION );
		delete_transient( self::INSTALL_RETRY_TRANSIENT );

		return true;
	}

	/**
	 * Record a failed install step and arm the retry throttle.
	 *
	 * @param string $code One of `tables`, `cron`, `version`.
	 * @return bool Always false, for `return self::fail_install()`.
	 */
	private static function fail_install( string $code ): bool {
		update_option( self::INSTALL_ERROR_OPTION, $code );
		set_transient( self::INSTALL_RETRY_TRANSIENT, time(), self::INSTALL_RETRY_TTL );

		return false;
	}

	/**
	 * Schedule both recurring cron jobs if not already scheduled.
	 *
	 * @return bool False if either could not be scheduled.
	 */
	private static function schedule_cron(): bool {
		$jobs = array(
			self::WEEKLY_HOOK => array( time() + WEEK_IN_SECONDS, 'weekly' ),
			self::DAILY_HOOK  => array( time() + DAY_IN_SECONDS, 'daily' ),
		);

		foreach ( $jobs as $hook => list( $timestamp, $recurrence ) ) {
			if ( wp_next_scheduled( $hook ) ) {
				continue;
			}

			if ( true !== wp_schedule_event( $timestamp, $recurrence, $hook ) ) {
				return false;
			}
		}

		return true;
	}

	/**
	 * The code of the install step that last failed, or null when healthy.
	 *
	 * @return string|null
	 */
	public static function install_error(): ?string {
		$code = get_option( self::INSTALL_ERROR_OPTION, '' );

		return is_string( $code ) && '' !== $code ? $code : null;
	}

	/**
	 * Admin-facing message for an install error code.
	 *
	 * @param string $code Code from `install_error()`.
	 * @return string
	 */
	public static function install_error_message( string $code ): string {
		switch ( $code ) {
			case 'tables':
				return __( 'Dragon Checkout Guard could not create its database tables. Check the database user can CREATE TABLE and reload this page to retry.', 'dragon-checkout-guard' );
			case 'cron':
				return __( 'Dragon Checkout Guard could not schedule its scan jobs. Check WP-Cron is not disabled and reload this page to retry.', 'dragon-checkout-guard' );
			case 'version':
				return __( 'Dragon Checkout Guard could not save its schema version. Check the options table is writable and reload this page to retry.', 'dragon-checkout-guard' );
			default:
				return __( 'Dragon Checkout Guard did not finish installing. Reload this page to retry.', 'dragon-checkout-guard' );
		}
	}

	/**
	 * Render the install-error admin notice, if any step failed.
	 *
	 * Hooked on `admin_notices`. `maybe_upgrade()` runs on `admin_init`
	 * (earlier in the same request), so a retry that succeeds clears the
	 * option before this reads it.
	 */
	public static function render_install_notice(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}

		$code = self::install_error();
		if ( null === $code ) {
			return;
		}

		printf(
			'<div class="notice notice-error"><p>%s</p></div>',
			esc_html( self::install_error_message( $code ) )
		);
	}

	/**
	 * Deactivation: unschedule both cron jobs. Tables and options are left
	 * intact (removed only via `uninstall.php`, and only when opted in).
	 */
	public static function deactivate(): void {
		wp_clear_scheduled_hook( self::WEEKLY_HOOK );
		wp_clear_scheduled_hook( self::DAILY_HOOK );

		// The on-demand scan is scheduled by the admin action, not here, but
		// it is still one of this plugin's events: a plugin deactivated
		// between the click and the run would otherwise leave it in the cron
		// array with nothing listening for it.
		wp_clear_scheduled_hook( Cron::RUN_SCAN_HOOK );
	}
}
