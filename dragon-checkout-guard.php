<?php
/**
 * Plugin Name: Dragon Checkout Guard
 * Plugin URI: https://dragoncore.ltd/plugins/dragon-checkout-guard
 * Description: Payment-page script inventory, authorisation record, weekly tamper check and header baseline: PCI DSS 6.4.3 / 11.6.1 and SAQ A evidence. No account.
 * Version: 1.0.8
 * Requires at least: 6.5
 * Requires PHP: 8.0
 * Author: Dragon Core
 * Author URI: https://dragoncore.ltd
 * License: GPL v2 or later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain: dragon-checkout-guard
 * Domain Path: /languages
 */

namespace DragonCheckoutGuard;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// Plugin constants.
define( 'DRAGONCHECKOUTGUARD_VERSION', '1.0.8' );
define( 'DRAGONCHECKOUTGUARD_PLUGIN_FILE', __FILE__ );
define( 'DRAGONCHECKOUTGUARD_PLUGIN_DIR', plugin_dir_path( __FILE__ ) );
define( 'DRAGONCHECKOUTGUARD_PLUGIN_URL', plugin_dir_url( __FILE__ ) );
define( 'DRAGONCHECKOUTGUARD_PLUGIN_BASENAME', plugin_basename( __FILE__ ) );

// Load classes.
require_once DRAGONCHECKOUTGUARD_PLUGIN_DIR . 'includes/class-installer.php';
require_once DRAGONCHECKOUTGUARD_PLUGIN_DIR . 'includes/class-settings.php';
require_once DRAGONCHECKOUTGUARD_PLUGIN_DIR . 'includes/class-scope.php';
require_once DRAGONCHECKOUTGUARD_PLUGIN_DIR . 'includes/class-capture-token.php';
require_once DRAGONCHECKOUTGUARD_PLUGIN_DIR . 'includes/class-url-normaliser.php';
require_once DRAGONCHECKOUTGUARD_PLUGIN_DIR . 'includes/class-site-paths.php';
require_once DRAGONCHECKOUTGUARD_PLUGIN_DIR . 'includes/class-attribution.php';
require_once DRAGONCHECKOUTGUARD_PLUGIN_DIR . 'includes/class-inline-fingerprint.php';
require_once DRAGONCHECKOUTGUARD_PLUGIN_DIR . 'includes/class-html-parser.php';
require_once DRAGONCHECKOUTGUARD_PLUGIN_DIR . 'includes/class-events.php';
require_once DRAGONCHECKOUTGUARD_PLUGIN_DIR . 'includes/class-script-store.php';
require_once DRAGONCHECKOUTGUARD_PLUGIN_DIR . 'includes/class-observations.php';
require_once DRAGONCHECKOUTGUARD_PLUGIN_DIR . 'includes/class-headers.php';
require_once DRAGONCHECKOUTGUARD_PLUGIN_DIR . 'includes/class-integrity.php';
require_once DRAGONCHECKOUTGUARD_PLUGIN_DIR . 'includes/class-report-validator.php';
require_once DRAGONCHECKOUTGUARD_PLUGIN_DIR . 'includes/class-collector.php';
require_once DRAGONCHECKOUTGUARD_PLUGIN_DIR . 'includes/class-server-capture.php';
require_once DRAGONCHECKOUTGUARD_PLUGIN_DIR . 'includes/class-loopback.php';
require_once DRAGONCHECKOUTGUARD_PLUGIN_DIR . 'includes/class-scan-cart.php';
require_once DRAGONCHECKOUTGUARD_PLUGIN_DIR . 'includes/class-scanner.php';
require_once DRAGONCHECKOUTGUARD_PLUGIN_DIR . 'includes/class-cron.php';
require_once DRAGONCHECKOUTGUARD_PLUGIN_DIR . 'includes/class-activity-log.php';
require_once DRAGONCHECKOUTGUARD_PLUGIN_DIR . 'includes/class-csv.php';
require_once DRAGONCHECKOUTGUARD_PLUGIN_DIR . 'includes/class-known-providers.php';
require_once DRAGONCHECKOUTGUARD_PLUGIN_DIR . 'includes/class-export.php';
require_once DRAGONCHECKOUTGUARD_PLUGIN_DIR . 'includes/class-saq-guide.php';
require_once DRAGONCHECKOUTGUARD_PLUGIN_DIR . 'includes/class-admin.php';
require_once DRAGONCHECKOUTGUARD_PLUGIN_DIR . 'includes/class-admin-actions.php';
require_once DRAGONCHECKOUTGUARD_PLUGIN_DIR . 'includes/class-site-health.php';
require_once DRAGONCHECKOUTGUARD_PLUGIN_DIR . 'includes/class-pro-pointer.php';
require_once DRAGONCHECKOUTGUARD_PLUGIN_DIR . 'includes/class-review-prompt.php';

if ( defined( 'WP_CLI' ) && WP_CLI ) {
	require_once DRAGONCHECKOUTGUARD_PLUGIN_DIR . 'includes/class-cli.php';
}

require_once DRAGONCHECKOUTGUARD_PLUGIN_DIR . 'includes/class-plugin.php';

/**
 * Plugin activation.
 */
function dragoncheckoutguard_activate(): void {
	Plugin::get_instance()->activate();
}
register_activation_hook( __FILE__, __NAMESPACE__ . '\dragoncheckoutguard_activate' );

/**
 * Plugin deactivation.
 */
function dragoncheckoutguard_deactivate(): void {
	Plugin::get_instance()->deactivate();
}
register_deactivation_hook( __FILE__, __NAMESPACE__ . '\dragoncheckoutguard_deactivate' );

/**
 * Initialize plugin.
 */
function dragoncheckoutguard_init(): void {
	Plugin::get_instance();
}
add_action( 'plugins_loaded', __NAMESPACE__ . '\dragoncheckoutguard_init' );

/**
 * Add settings link to plugin row.
 *
 * @param array $links Plugin action links.
 * @return array Modified links.
 */
function dragoncheckoutguard_plugin_action_links( array $links ): array {
	$settings_link = sprintf(
		'<a href="%s">%s</a>',
		admin_url( 'tools.php?page=dragon-checkout-guard' ),
		__( 'Settings', 'dragon-checkout-guard' )
	);
	array_unshift( $links, $settings_link );
	return $links;
}
add_filter( 'plugin_action_links_' . DRAGONCHECKOUTGUARD_PLUGIN_BASENAME, __NAMESPACE__ . '\dragoncheckoutguard_plugin_action_links' );
