<?php
/**
 * Main plugin class.
 */

namespace DragonCheckoutGuard;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Plugin {

	private static ?Plugin $instance = null;

	public static function get_instance(): Plugin {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	private function __construct() {
		$this->init_components();
	}

	/**
	 * Wire up plugin components.
	 *
	 * `Server_Capture` hooks itself only outside the admin: it is a
	 * pageview-path component with nothing to do on an admin screen.
	 * `Scan_Cart`, which gives the scan's own Checkout loopback an
	 * in-memory cart, is the same.
	 * `Collector` registers unconditionally - its REST route has to exist
	 * on a REST request, and its enqueue hook only fires on the front end
	 * anyway. `Admin` (the menu, the screens, and every `admin_post_*`/AJAX
	 * handler) is the mirror image: admin-side only. `Loopback` and
	 * `Scanner` are called explicitly (admin action, cron), never
	 * auto-armed. `Cron` registers this plugin's three cron
	 * callbacks (weekly scan, on-demand scan, daily maintenance) - the
	 * hooks themselves are scheduled by `Installer` on activation.
	 * `Installer::maybe_upgrade` runs on `admin_init`, and from
	 * `Installer::ensure_runtime` on `init` for a site whose schema version
	 * is not current - a network-activated subsite has none until then. On
	 * a current site that is one cached `get_option()`.
	 *
	 * `Site_Health` registers unconditionally rather than admin-side only:
	 * the test list is assembled wherever `site_status_tests` is applied,
	 * which includes REST and WP-CLI callers that are not `is_admin()`.
	 * Registering costs one filter callback, and the callback itself does
	 * nothing until something asks for the list.
	 */
	private function init_components(): void {
		Collector::init_hooks();
		Cron::init_hooks();
		add_action( 'init', array( __NAMESPACE__ . '\Installer', 'ensure_runtime' ) );
		$this->init_activity_log_bridge();
		add_filter( 'site_status_tests', array( __NAMESPACE__ . '\Site_Health', 'register' ) );

		// Registered unconditionally, not only under is_admin(): its value
		// hooks (scan_finished, script_changed, headers_changed) fire from
		// scheduled cron events - even an on-demand scan runs via a cron
		// event, never a direct admin-request call to Scanner::run() - so
		// the listeners have to be armed on every request or the event
		// counter never advances and the notice can never become due. The
		// footer/notice/action-link renderers themselves already gate on
		// is_admin()-only concerns via on_own_screen() and current_user_can().
		( new Pro_Pointer() )->init_hooks();

		// Unconditional for the same reason: scan_finished fires from cron.
		( new Review_Prompt() )->init_hooks();

		if ( is_admin() ) {
			Admin::init_hooks();
			add_action( 'admin_init', array( __NAMESPACE__ . '\Installer', 'maybe_upgrade' ) );
			add_action( 'admin_notices', array( __NAMESPACE__ . '\Installer', 'render_install_notice' ) );
			add_action( 'admin_init', array( __CLASS__, 'add_privacy_policy_content' ) );
		} else {
			Server_Capture::init_hooks();
			Scan_Cart::init_hooks();
		}

		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			CLI::register();
		}
	}

	/**
	 * Suggested privacy-policy language, offered on Settings > Privacy.
	 *
	 * What this plugin records - server-rendered/browser-observed script
	 * URLs, hashes and response-header values from its own checkout-page
	 * loads, plus which admin authorised or revoked a script - never
	 * identifies a site visitor: `dcg_observations`/`dcg_events` have no
	 * IP, user-agent or session column. The anonymous browser collector's
	 * per-address rate limit is keyed on a keyed hash of the address and
	 * kept in a transient for two minutes; on sites without a persistent
	 * object cache that transient lives in the options table for that
	 * time. Inline script previews are stored with sensitive values
	 * redacted.
	 */
	public static function add_privacy_policy_content(): void {
		if ( ! function_exists( 'wp_add_privacy_policy_content' ) ) {
			return;
		}

		wp_add_privacy_policy_content(
			__( 'Dragon Checkout Guard', 'dragon-checkout-guard' ),
			wp_kses_post(
				'<p>' . __( 'This site uses Dragon Checkout Guard to record the scripts and response headers loaded on its own checkout pages, as evidence supporting its PCI DSS 6.4.3 / 11.6.1 assessment. It stores script URLs, script content hashes and response-header values, plus which administrator authorised or revoked a script - never a visitor&#8217;s name, email, IP address or any other personal data. The anonymous browser collector&#8217;s per-address rate limit is keyed on a keyed hash of the address and kept in a transient for two minutes; on sites without a persistent object cache that transient lives in the options table for that time. Inline script previews are stored with sensitive values redacted.', 'dragon-checkout-guard' ) . '</p>'
			)
		);
	}

	/**
	 * Wire this plugin's own actions to `Activity_Log::record()`. The
	 * bridge itself no-ops when Dragon Activity Log isn't active, so these
	 * hooks are safe to register unconditionally.
	 */
	private function init_activity_log_bridge(): void {
		add_action(
			'dragoncheckoutguard_script_authorised',
			static function ( array $row, int $user_id ): void {
				unset( $user_id );
				Activity_Log::record(
					'script.authorised',
					array(
						'id'   => (int) $row['id'],
						'name' => self::script_display_name( $row ),
					)
				);
			},
			10,
			2
		);

		add_action(
			'dragoncheckoutguard_script_revoked',
			static function ( array $row, int $user_id ): void {
				unset( $user_id );
				Activity_Log::record(
					'script.revoked',
					array(
						'id'   => (int) $row['id'],
						'name' => self::script_display_name( $row ),
					)
				);
			},
			10,
			2
		);

		add_action(
			'dragoncheckoutguard_script_changed',
			static function ( array $row, ?string $old_hash, string $new_hash ): void {
				Activity_Log::record(
					'script.changed',
					array(
						'id'       => (int) $row['id'],
						'name'     => self::script_display_name( $row ),
						'old_hash' => $old_hash,
						'new_hash' => $new_hash,
					)
				);
			},
			10,
			3
		);

		add_action(
			'dragoncheckoutguard_headers_changed',
			static function ( string $page_key, array $baseline_diff ): void {
				Activity_Log::record(
					'headers.changed',
					array(
						'page_key' => $page_key,
						'diff'     => $baseline_diff,
					)
				);
			},
			10,
			2
		);

		add_action(
			'dragoncheckoutguard_collector_tripped',
			static function ( array $stats ): void {
				Activity_Log::record( 'collector.tripped', $stats );
			},
			10,
			1
		);
	}

	/**
	 * A human-readable name for a `dcg_scripts` row, for the Activity Log
	 * bridge: the most specific non-empty identifier available.
	 *
	 * @param array<string,mixed> $row `dcg_scripts` row.
	 * @return string
	 */
	private static function script_display_name( array $row ): string {
		foreach ( array( 'src_display', 'handle', 'src', 'script_key' ) as $field ) {
			if ( ! empty( $row[ $field ] ) ) {
				return (string) $row[ $field ];
			}
		}

		return '';
	}

	public function activate(): void {
		Installer::activate();
	}

	public function deactivate(): void {
		Installer::deactivate();
	}
}
