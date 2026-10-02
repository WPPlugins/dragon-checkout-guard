<?php
/**
 * Uninstall Dragon Checkout Guard
 *
 * Removes all plugin data when uninstalled through WordPress admin.
 *
 * @package DragonCheckoutGuard
 */

// Exit if not called by WordPress uninstall.
if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

// Respect the site owner's data: nothing is removed unless they explicitly
// opted in (the "Delete all data on uninstall" setting). Without the opt-in,
// tables and options survive so a reinstall picks up exactly where it left off.
// Only a value that says yes counts: the words false, no and off are truthy
// strings.
$dragoncheckoutguard_opt_in = get_option( 'dragoncheckoutguard_delete_data_on_uninstall' );
if ( is_string( $dragoncheckoutguard_opt_in ) ) {
	$dragoncheckoutguard_opt_in = strtolower( trim( $dragoncheckoutguard_opt_in ) );
}
if ( ! in_array( $dragoncheckoutguard_opt_in, array( true, 1, '1', 'true', 'yes', 'on' ), true ) ) {
	return;
}

global $wpdb;

// Drop all plugin tables.
// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.DirectDatabaseQuery.SchemaChange -- Removing plugin's custom tables on uninstall.
$wpdb->query( $wpdb->prepare( 'DROP TABLE IF EXISTS %i', $wpdb->prefix . 'dcg_scripts' ) );
// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.DirectDatabaseQuery.SchemaChange -- Removing plugin's custom tables on uninstall.
$wpdb->query( $wpdb->prepare( 'DROP TABLE IF EXISTS %i', $wpdb->prefix . 'dcg_observations' ) );
// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.DirectDatabaseQuery.SchemaChange -- Removing plugin's custom tables on uninstall.
$wpdb->query( $wpdb->prepare( 'DROP TABLE IF EXISTS %i', $wpdb->prefix . 'dcg_page_scripts' ) );
// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.DirectDatabaseQuery.SchemaChange -- Removing plugin's custom tables on uninstall.
$wpdb->query( $wpdb->prepare( 'DROP TABLE IF EXISTS %i', $wpdb->prefix . 'dcg_headers' ) );
// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.DirectDatabaseQuery.SchemaChange -- Removing plugin's custom tables on uninstall.
$wpdb->query( $wpdb->prepare( 'DROP TABLE IF EXISTS %i', $wpdb->prefix . 'dcg_events' ) );

// Delete all plugin options.
// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Removing plugin options on uninstall.
$wpdb->query( "DELETE FROM {$wpdb->options} WHERE option_name LIKE 'dragoncheckoutguard\_%'" );

// Clear scheduled cron events.
wp_clear_scheduled_hook( 'dragoncheckoutguard_weekly_scan' );
wp_clear_scheduled_hook( 'dragoncheckoutguard_daily_maintenance' );
wp_clear_scheduled_hook( 'dragoncheckoutguard_run_scan' );

// Delete any transients.
// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Removing plugin transients on uninstall.
$wpdb->query( "DELETE FROM {$wpdb->options} WHERE option_name LIKE '%\_transient\_dragoncheckoutguard\_%'" );
// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Removing plugin transients on uninstall.
$wpdb->query( "DELETE FROM {$wpdb->options} WHERE option_name LIKE '%\_transient\_timeout\_dragoncheckoutguard\_%'" );
