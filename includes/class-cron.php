<?php
/**
 * Cron hook callbacks: weekly scan, on-demand scan, and daily maintenance.
 *
 * @package DragonCheckoutGuard
 */

namespace DragonCheckoutGuard;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * `Installer` schedules the two recurring events,
 * `dragoncheckoutguard_weekly_scan` and
 * `dragoncheckoutguard_daily_maintenance`, on activation; this class only
 * registers their callbacks. The third hook, `dragoncheckoutguard_run_scan`,
 * is a single event scheduled by the admin "Scan now" action rather than on
 * activation, so the request that clicks the button returns immediately;
 * `Installer::deactivate()` and `uninstall.php` clear all three.
 * `Scanner::run()`'s own atomic lock (see its docblock - a summary can
 * carry `status => 'locked'`) is what actually stops any of these three
 * entry points from overlapping each other; nothing here needs to know
 * about that.
 */
class Cron {

	/**
	 * On-demand single-event hook scheduled by the admin "Scan now" action.
	 */
	const RUN_SCAN_HOOK = 'dragoncheckoutguard_run_scan';

	/**
	 * Register cron callbacks.
	 */
	public static function init_hooks(): void {
		add_action( Installer::WEEKLY_HOOK, array( __CLASS__, 'weekly_scan' ) );
		add_action( Installer::DAILY_HOOK, array( __CLASS__, 'daily_maintenance' ) );
		add_action( self::RUN_SCAN_HOOK, array( __CLASS__, 'run_scan' ) );
	}

	/**
	 * Weekly full scan, triggered by the `weekly` cron schedule.
	 */
	public static function weekly_scan(): void {
		Scanner::run( array(), 'weekly' );
	}

	/**
	 * On-demand scan, triggered by the single event the "Scan now" admin
	 * action schedules.
	 */
	public static function run_scan(): void {
		Scanner::run( array(), 'manual' );
	}

	/**
	 * Daily retention/maintenance: prune stale events and unconfirmed
	 * observations, then dig the observations table back out if it has been
	 * flooded. Retention runs first, so rows that have simply aged out are
	 * not counted towards a flood.
	 *
	 * Deliberately does NOT touch `Integrity::BUDGET_OPTION`
	 * (`dragoncheckoutguard_integrity_budget`). That option's private
	 * `budget_state()` reader already compares its stored `date` against
	 * `current_time( 'Y-m-d', true )` on every call and discards a stale
	 * day's counter in place - the daily "reset" is a side effect of the
	 * date key changing under a lazy read, not a separate action that
	 * needs to run at a particular time. Adding an explicit reset here
	 * would only be able to zero the option a few hours into the new UTC
	 * day at best (cron firing isn't exact), which is strictly worse than
	 * a check that is already correct on every single read/write and has
	 * no "midnight" to hit.
	 */
	public static function daily_maintenance(): void {
		Events::prune( (int) Settings::get( 'event_retention_days' ) );
		Observations::prune( 30 );
		Observations::relieve_flood();
	}
}
