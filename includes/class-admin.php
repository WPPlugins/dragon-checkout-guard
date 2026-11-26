<?php
/**
 * Admin UI: Tools → Checkout Guard.
 *
 * @package DragonCheckoutGuard
 */

namespace DragonCheckoutGuard;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Owns the menu entry, the asset enqueue, the tab shell and the per-tab view
 * data. Every state change lives in `Admin_Actions` instead, so this class
 * only ever reads.
 *
 * Views receive one array, `$dragoncheckoutguard_view`, and are responsible
 * for escaping every value in it: each field originates from a checkout page
 * this plugin does not control, so all of it is attacker-influenceable.
 */
class Admin {

	/**
	 * Admin page slug.
	 */
	const PAGE_SLUG = 'dragon-checkout-guard';

	/**
	 * Rows per page in the inventory table.
	 */
	const PER_PAGE = 50;

	/**
	 * PCI SSC FAQ 1588, the source the assessment guide tab cites for the
	 * two routes an e-commerce merchant can take to the SAQ A script
	 * eligibility criterion.
	 */
	const FAQ_1588_URL = 'https://www.pcisecuritystandards.org/faq/articles/Frequently_Asked_Question/how-does-an-e-commerce-merchant-meet-the-saq-a-eligibility-criteria-for-scripts/';

	/**
	 * Reserved input names the settings form owns for its own control and
	 * list-state fields. A `dragoncheckoutguard_settings_fields` descriptor
	 * keyed as any of these is dropped, so an add-on field can never shadow
	 * the save action, the token-rotation checkbox, the uninstall toggle or
	 * the nonce. Part of the extension-hook contract - see
	 * `filter_addon_fields()`.
	 */
	const RESERVED_SETTINGS_KEYS = array(
		'action',
		'rotate_token',
		'tab',
		's',
		'paged',
		'id',
		'delete_data_on_uninstall',
		'_wpnonce',
		'_wp_http_referer',
	);

	/**
	 * The hook suffix `add_management_page()` returned, used to scope the
	 * asset enqueue to this screen only.
	 *
	 * @var string
	 */
	private static string $hook_suffix = '';

	/**
	 * Register hooks.
	 */
	public static function init_hooks(): void {
		add_action( 'admin_menu', array( __CLASS__, 'register_menu' ) );
		add_action( 'admin_enqueue_scripts', array( __CLASS__, 'enqueue' ) );

		Admin_Actions::init_hooks();
	}

	/**
	 * Register the Tools submenu page.
	 */
	public static function register_menu(): void {
		self::$hook_suffix = (string) add_management_page(
			__( 'Dragon Checkout Guard', 'dragon-checkout-guard' ),
			__( 'Checkout Guard', 'dragon-checkout-guard' ),
			'manage_options',
			self::PAGE_SLUG,
			array( __CLASS__, 'render_page' )
		);
	}

	/**
	 * Enqueue the kit, this plugin's styles and the vanilla admin script on
	 * this screen only.
	 *
	 * @param string $hook Current admin page hook suffix.
	 */
	public static function enqueue( string $hook ): void {
		if ( '' === self::$hook_suffix || $hook !== self::$hook_suffix ) {
			return;
		}

		wp_enqueue_style(
			'dragon-checkout-guard-ui',
			DRAGONCHECKOUTGUARD_PLUGIN_URL . 'admin/css/dragon-ui.css',
			array(),
			DRAGONCHECKOUTGUARD_VERSION
		);

		wp_enqueue_style(
			'dragon-checkout-guard-admin',
			DRAGONCHECKOUTGUARD_PLUGIN_URL . 'admin/css/admin.css',
			array( 'dragon-checkout-guard-ui' ),
			DRAGONCHECKOUTGUARD_VERSION
		);

		wp_enqueue_script(
			'dragon-checkout-guard-admin',
			DRAGONCHECKOUTGUARD_PLUGIN_URL . 'admin/js/admin.js',
			array(),
			DRAGONCHECKOUTGUARD_VERSION,
			true
		);

		wp_localize_script(
			'dragon-checkout-guard-admin',
			'dragonCheckoutGuard',
			array(
				'ajaxUrl'      => admin_url( 'admin-ajax.php' ),
				'nonce'        => wp_create_nonce( 'dragoncheckoutguard_scan_progress' ),
				'pollInterval' => 3000,
				'maxPolls'     => 200,
				'strings'      => array(
					'scanning'          => __( 'Scanning…', 'dragon-checkout-guard' ),
					'scanFinished'      => __( 'Scan finished. Reloading…', 'dragon-checkout-guard' ),
					'scanStalled'       => __( 'No progress reported. Reload the page to see the latest inventory.', 'dragon-checkout-guard' ),
					'confirmRevoke'     => __( 'Revoke this authorisation? The script goes back to New and will need a fresh justification.', 'dragon-checkout-guard' ),
					'confirmDismissAll' => __( 'Dismiss every unconfirmed runtime observation? They are deleted, not hidden. Confirmed observations are kept.', 'dragon-checkout-guard' ),
				),
			)
		);
	}

	/**
	 * The tab list. Add-ons append their own tabs through the filter and own
	 * their rendering through `dragoncheckoutguard_admin_tab_<slug>`.
	 *
	 * @return array<string,string> Tab slug => label.
	 */
	public static function tabs(): array {
		$tabs = array(
			'inventory' => __( 'Inventory', 'dragon-checkout-guard' ),
			'pages'     => __( 'Pages', 'dragon-checkout-guard' ),
			'headers'   => __( 'Headers', 'dragon-checkout-guard' ),
			'saq'       => __( 'Assessment guide', 'dragon-checkout-guard' ),
			'settings'  => __( 'Settings', 'dragon-checkout-guard' ),
		);

		/**
		 * Filters the admin tab list. Extension hook for add-ons.
		 *
		 * @param array<string,string> $tabs Tab slug => label.
		 */
		return (array) apply_filters( 'dragoncheckoutguard_admin_tabs', $tabs );
	}

	/**
	 * Render the page shell and the active tab.
	 */
	public static function render_page(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to view this page.', 'dragon-checkout-guard' ) );
		}

		$tabs = self::tabs();

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only tab selection.
		$active = isset( $_GET['tab'] ) ? sanitize_key( wp_unslash( $_GET['tab'] ) ) : 'inventory';

		// Validate before the slug is ever interpolated into a hook name, so
		// a crafted `?tab=` can't pick which action fires.
		if ( ! isset( $tabs[ $active ] ) ) {
			$active = 'inventory';
		}

		$dragoncheckoutguard_view = array(
			'tabs'       => $tabs,
			'active'     => $active,
			'notice'     => self::current_notice(),
			'has_scope'  => Scope::has_any(),
			'woo_active' => Scope::woo_active(),
			'tripped'    => Observations::is_tripped(),
			'addon'      => Alerts::addon_active(),
			'alert'      => self::alert_problem( Alerts::last() ),
		);

		require DRAGONCHECKOUTGUARD_PLUGIN_DIR . 'admin/views/page.php';
	}

	/**
	 * What the screen says about the last alert send, or null when it
	 * reached every recipient, none has been tried, or a later check or
	 * test alert resolved it. Pure apart from
	 * translation and date formatting.
	 *
	 * @param array<string,mixed>|null $last See `Alerts::last()`.
	 * @return string|null
	 */
	public static function alert_problem( ?array $last ): ?string {
		if ( null === $last || ! in_array( $last['outcome'] ?? '', Alerts::PROBLEM_OUTCOMES, true ) || '' !== (string) ( $last['resolved'] ?? '' ) ) {
			return null;
		}

		$when = self::absolute( (string) ( $last['at'] ?? '' ) );

		if ( 'no_recipients' === $last['outcome'] ) {
			$message = sprintf(
				/* translators: %s: date and time of the check. */
				__( 'The change alert for the check on %s was not sent: there is no valid recipient. Add an address under Settings, Email alerts.', 'dragon-checkout-guard' ),
				$when
			);
		} else {
			$missed = max( 0, (int) ( $last['recipients'] ?? 0 ) - (int) ( $last['delivered'] ?? 0 ) );

			$message = sprintf(
				/* translators: 1: date and time of the check, 2: number of recipients the email did not reach. */
				_n(
					'The change alert for the check on %1$s could not be emailed to %2$s recipient. Review the Inventory and Headers tabs for the changes, check this site can send email, and use Send test alert under Settings.',
					'The change alert for the check on %1$s could not be emailed to %2$s recipients. Review the Inventory and Headers tabs for the changes, check this site can send email, and use Send test alert under Settings.',
					$missed,
					'dragon-checkout-guard'
				),
				$when,
				number_format_i18n( $missed )
			);
		}

		$error = (string) ( $last['error'] ?? '' );

		if ( '' !== $error ) {
			$message .= ' ' . sprintf(
				/* translators: %s: the error WordPress reported. */
				__( 'WordPress reported: %s', 'dragon-checkout-guard' ),
				$error
			);
		}

		return $message;
	}

	/**
	 * Render one tab's body.
	 *
	 * Called from `page.php` with a slug already validated against
	 * `tabs()`.
	 *
	 * @param string $tab Active tab slug.
	 */
	public static function render_tab( string $tab ): void {
		switch ( $tab ) {
			case 'pages':
				$dragoncheckoutguard_view = self::pages_view();
				require DRAGONCHECKOUTGUARD_PLUGIN_DIR . 'admin/views/pages.php';
				break;

			case 'headers':
				$dragoncheckoutguard_view = self::headers_view();
				require DRAGONCHECKOUTGUARD_PLUGIN_DIR . 'admin/views/headers.php';
				break;

			case 'saq':
				$dragoncheckoutguard_view = self::saq_view();
				require DRAGONCHECKOUTGUARD_PLUGIN_DIR . 'admin/views/saq.php';
				break;

			case 'settings':
				$dragoncheckoutguard_view = self::settings_view();
				require DRAGONCHECKOUTGUARD_PLUGIN_DIR . 'admin/views/settings.php';
				break;

			case 'inventory':
				$dragoncheckoutguard_view = self::inventory_view();

				// The first-run card replaces the table only when there is
				// genuinely nothing to show: no scripts, no unconfirmed
				// browser observations, and no filter or search narrowing
				// the view. A site with observations but no captured
				// scripts still gets the toolbar, so the Browser-only
				// filter is reachable.
				$dragoncheckoutguard_empty = 0 === (int) $dragoncheckoutguard_view['counts']['total']
					&& 0 === (int) $dragoncheckoutguard_view['browser_only']
					&& '' === $dragoncheckoutguard_view['search']
					&& '' === $dragoncheckoutguard_view['status'];

				if ( $dragoncheckoutguard_empty ) {
					require DRAGONCHECKOUTGUARD_PLUGIN_DIR . 'admin/views/first-run.php';
					break;
				}

				require DRAGONCHECKOUTGUARD_PLUGIN_DIR . 'admin/views/inventory.php';
				break;

			default:
				/**
				 * Renders a tab added through `dragoncheckoutguard_admin_tabs`.
				 * Extension hook for add-ons.
				 */
				do_action( 'dragoncheckoutguard_admin_tab_' . $tab );
				break;
		}
	}

	/**
	 * This screen's URL, optionally with extra query args.
	 *
	 * @param array<string,string|int> $args Extra query args.
	 * @return string
	 */
	public static function url( array $args = array() ): string {
		$args = array_merge( array( 'page' => self::PAGE_SLUG ), $args );

		return add_query_arg( $args, admin_url( 'tools.php' ) );
	}

	/**
	 * Echo a kit pill.
	 *
	 * @param string      $variant Pill variant (`ok`, `warning`, `broken`, `info`, `muted`, `code`, `suspected`).
	 * @param string      $label   Human label.
	 * @param string|null $title   Optional hover text. Omitted entirely when empty, so a
	 *                             pill with nothing to add carries no empty `title`.
	 */
	public static function pill( string $variant, string $label, ?string $title = null ): void {
		$title = null === $title ? '' : trim( $title );

		printf(
			'<span class="dragon-pill dragon-pill--%1$s"%3$s>%2$s</span>',
			esc_attr( $variant ),
			esc_html( $label ),
			'' === $title ? '' : ' title="' . esc_attr( $title ) . '"'
		);
	}

	/**
	 * The pill variant for a script status.
	 *
	 * @param string $status `new`|`authorised`|`ignored`.
	 * @return string
	 */
	public static function status_variant( string $status ): string {
		$variants = array(
			'new'        => 'warning',
			'authorised' => 'ok',
			'ignored'    => 'muted',
		);

		return $variants[ $status ] ?? 'info';
	}

	/**
	 * The human label for a script status.
	 *
	 * @param string $status `new`|`authorised`|`ignored`.
	 * @return string
	 */
	public static function status_label( string $status ): string {
		$labels = array(
			'new'        => __( 'New', 'dragon-checkout-guard' ),
			'authorised' => __( 'Authorised', 'dragon-checkout-guard' ),
			'ignored'    => __( 'Ignored', 'dragon-checkout-guard' ),
		);

		return $labels[ $status ] ?? $status;
	}

	/**
	 * A per-key scan result reduced to what a screen should say about it,
	 * or null when the key scanned cleanly.
	 *
	 * A scan that fails is otherwise invisible: `Scanner` records the
	 * failure in the last-scan summary and the event log, but the screens
	 * only showed "Last scan 2 minutes ago" - indistinguishable from a
	 * scan that worked. `skipped` is not a failure (Order Pay is skipped
	 * on every loopback scan by design), so it gets a muted pill, not a
	 * broken one.
	 *
	 * @param array<string,mixed> $result One entry of the last-scan `keys` map.
	 * @return array{status:string,variant:string,label:string,message:string}|null
	 */
	public static function scan_issue( array $result ): ?array {
		$status = (string) ( $result['status'] ?? '' );

		if ( 'error' !== $status && 'skipped' !== $status ) {
			return null;
		}

		$error    = (string) ( $result['error'] ?? '' );
		$messages = array(
			'needs_order' => __( 'Order Pay only exists for a real order, so a loopback scan cannot reach it. Open a real order-pay URL with capture armed instead.', 'dragon-checkout-guard' ),
			'needs_login' => __( 'This page needs a signed-in customer, and the scan is logged out, so it got the login form and did not read the page. Use Open & capture while logged in instead.', 'dragon-checkout-guard' ),
		);
		$message  = $messages[ $error ] ?? $error;

		return array(
			'status'  => $status,
			'variant' => 'error' === $status ? 'broken' : 'muted',
			'label'   => 'error' === $status
				? __( 'scan failed', 'dragon-checkout-guard' )
				: __( 'not scanned', 'dragon-checkout-guard' ),
			'message' => $message,
		);
	}

	/**
	 * Every key of a last-scan summary that a screen should report on.
	 *
	 * @param array<string,array<string,mixed>> $keys The last-scan `keys` map.
	 * @return array<int,array{key:string,status:string,variant:string,label:string,message:string}>
	 */
	public static function scan_issues( array $keys ): array {
		$issues = array();

		foreach ( $keys as $key => $result ) {
			if ( ! is_array( $result ) ) {
				continue;
			}

			$issue = self::scan_issue( $result );

			if ( null === $issue ) {
				continue;
			}

			$issues[] = array_merge( array( 'key' => (string) $key ), $issue );
		}

		return $issues;
	}

	/**
	 * The human label for an integrity method.
	 *
	 * @param string $method One of `Script_Store::INTEGRITY_METHODS`.
	 * @return string
	 */
	public static function integrity_label( string $method ): string {
		$labels = self::integrity_methods();

		return $labels[ $method ] ?? $method;
	}

	/**
	 * The human explanation for an integrity reason code: why the last
	 * integrity pass could not produce a content hash for a script.
	 *
	 * @param string $code One of the `Integrity` reason codes.
	 * @return string Already-localised plain text; escape it at the echo site.
	 */
	public static function integrity_error_label( string $code ): string {
		$labels = array(
			'insecure_scheme'   => __( 'Only https scripts are fetched', 'dragon-checkout-guard' ),
			'unresolvable'      => __( 'Host did not resolve', 'dragon-checkout-guard' ),
			'private_address'   => __( 'Host resolves to a private address', 'dragon-checkout-guard' ),
			'backed_off'        => __( 'Host temporarily backed off after failures', 'dragon-checkout-guard' ),
			'budget_exhausted'  => __( 'Daily fetch budget exhausted; retried tomorrow', 'dragon-checkout-guard' ),
			'fetch_failed'      => __( 'Fetch failed', 'dragon-checkout-guard' ),
			/* translators: %s: maximum hashed response size, e.g. "2 MB". */
			'too_large'         => sprintf( __( 'Response over %s', 'dragon-checkout-guard' ), size_format( Integrity::MAX_BODY_BYTES ) ),
			'not_found_locally' => __( 'Local file not found', 'dragon-checkout-guard' ),
			'unsupported_type'  => __( 'Unsupported file type', 'dragon-checkout-guard' ),
		);

		return $labels[ $code ] ?? $code;
	}

	/**
	 * The human name for a stored script `kind` other than a plain script,
	 * for the pill the inventory shows beside it.
	 *
	 * @param string $kind One of the `Html_Parser` kinds.
	 * @return string Already-localised plain text; escape it at the echo site.
	 */
	public static function kind_label( string $kind ): string {
		$labels = array(
			'script'    => __( 'script', 'dragon-checkout-guard' ),
			'module'    => __( 'module', 'dragon-checkout-guard' ),
			'importmap' => __( 'import map', 'dragon-checkout-guard' ),
			'json'      => __( 'JSON data', 'dragon-checkout-guard' ),
			'template'  => __( 'template', 'dragon-checkout-guard' ),
			'other'     => __( 'other', 'dragon-checkout-guard' ),
		);

		return $labels[ $kind ] ?? $kind;
	}

	/**
	 * The integrity methods offered on the authorise form.
	 *
	 * @return array<string,string> Method => label.
	 */
	public static function integrity_methods(): array {
		return array(
			'sri'                    => __( 'Subresource Integrity (SRI)', 'dragon-checkout-guard' ),
			'hash_monitored'         => __( 'Hash monitored by this plugin', 'dragon-checkout-guard' ),
			'vendor_managed'         => __( 'Vendor-managed integrity', 'dragon-checkout-guard' ),
			'not_feasible_justified' => __( 'Not feasible - justified below', 'dragon-checkout-guard' ),
			'none'                   => __( 'None yet', 'dragon-checkout-guard' ),
		);
	}

	/**
	 * A short, human "x ago" string for a UTC MySQL timestamp.
	 *
	 * @param string|null $mysql_utc `Y-m-d H:i:s` in UTC, or null/empty.
	 * @return string Already-localised plain text; escape it at the echo site.
	 */
	public static function ago( ?string $mysql_utc ): string {
		if ( null === $mysql_utc || '' === $mysql_utc || '0000-00-00 00:00:00' === $mysql_utc ) {
			return __( 'Never', 'dragon-checkout-guard' );
		}

		$timestamp = strtotime( $mysql_utc . ' UTC' );

		if ( false === $timestamp ) {
			return __( 'Never', 'dragon-checkout-guard' );
		}

		/* translators: %s: human-readable time difference, e.g. "2 hours". */
		return sprintf( __( '%s ago', 'dragon-checkout-guard' ), human_time_diff( $timestamp, time() ) );
	}

	/**
	 * Whether a script has gone unseen long enough that the integrity pass
	 * has stopped refetching it.
	 *
	 * Reads `Integrity::pending_cutoff()` rather than working out its own
	 * window, so the pill and the query that decides which rows are still
	 * fetched can never disagree. A missing or unparseable timestamp is not
	 * evidence of anything and reports false, so the row shows no pill
	 * instead of claiming the script has gone quiet.
	 *
	 * @param string|null $last_seen `Y-m-d H:i:s` in UTC, or null/empty.
	 * @return bool
	 */
	public static function is_stale( ?string $last_seen ): bool {
		if ( null === $last_seen || '' === $last_seen || '0000-00-00 00:00:00' === $last_seen ) {
			return false;
		}

		$timestamp = strtotime( $last_seen . ' UTC' );

		if ( false === $timestamp ) {
			return false;
		}

		// Compared as moments, not as strings. The two are equivalent for the
		// zero-padded `Y-m-d H:i:s` the column stores, but the guard above
		// exists because the value may not be canonical, and a string compare
		// on a non-canonical value would answer confidently and wrongly
		// instead of falling through to the false it was guarded for.
		return $timestamp < strtotime( Integrity::pending_cutoff( time() ) . ' UTC' );
	}

	/**
	 * A local-time absolute timestamp, for the `title` attribute next to
	 * `ago()`.
	 *
	 * @param string|null $mysql_utc `Y-m-d H:i:s` in UTC, or null/empty.
	 * @return string
	 */
	public static function absolute( ?string $mysql_utc ): string {
		// MySQL's zero date is not a time. `strtotime()` turns it into a
		// real moment, so without this the tooltip shows a date from year
		// 1999 (or -0001) beside an `ago()` that correctly reads "Never".
		if ( null === $mysql_utc || '' === $mysql_utc || '0000-00-00 00:00:00' === $mysql_utc ) {
			return '';
		}

		$timestamp = strtotime( $mysql_utc . ' UTC' );

		if ( false === $timestamp ) {
			return '';
		}

		return wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $timestamp );
	}

	/**
	 * The human name for an event type, for the History panel.
	 *
	 * The event log is read by an administrator, and at assessment time by
	 * whoever is looking over their shoulder, so the stored code is not
	 * what belongs on screen. An unknown code - one an add-on wrote - is
	 * shown as the code itself. CSV exports keep the codes: they
	 * are read by machines.
	 *
	 * @param string $code    Event type as `Events::record()` stored it.
	 * @param mixed  $payload The event's decoded payload, when the caller has it.
	 * @return string Already-localised plain text; escape it at the echo site.
	 */
	public static function event_label( string $code, $payload = array() ): string {
		if ( 'changed' === $code && is_array( $payload ) && 'fingerprint_upgrade' === ( $payload['reason'] ?? '' ) ) {
			return __( 'Flagged for re-review: inline fingerprints now include the URLs a block names', 'dragon-checkout-guard' );
		}

		$labels = array(
			'discovered'                => __( 'Discovered', 'dragon-checkout-guard' ),
			'authorised'                => __( 'Authorised', 'dragon-checkout-guard' ),
			'revoked'                   => __( 'Authorisation revoked', 'dragon-checkout-guard' ),
			'ignored'                   => __( 'Ignored', 'dragon-checkout-guard' ),
			'unignored'                 => __( 'Returned to review', 'dragon-checkout-guard' ),
			'changed'                   => __( 'Content changed', 'dragon-checkout-guard' ),
			'rekeyed'                   => __( 'Source address rewritten in canonical form', 'dragon-checkout-guard' ),
			'confirmed'                 => __( 'Confirmed into the inventory', 'dragon-checkout-guard' ),
			'scan_run'                  => __( 'Page checked', 'dragon-checkout-guard' ),
			'scan_failed'               => __( 'Check failed', 'dragon-checkout-guard' ),
			'evidence'                  => __( 'Check record written', 'dragon-checkout-guard' ),
			'headers_baselined'         => __( 'Header baseline recorded', 'dragon-checkout-guard' ),
			'headers_changed'           => __( 'Headers changed', 'dragon-checkout-guard' ),
			'baseline_accepted'         => __( 'New header baseline accepted', 'dragon-checkout-guard' ),
			'headers_discarded'         => __( 'Header records removed: they came from the login form, not the page', 'dragon-checkout-guard' ),
			'collector_tripped'         => __( 'Browser collector paused', 'dragon-checkout-guard' ),
			'settings_changed'          => __( 'Settings changed', 'dragon-checkout-guard' ),
			'observations_cleared'      => __( 'Browser observations cleared', 'dragon-checkout-guard' ),
			'observations_clear_failed' => __( 'Browser observations could not be cleared', 'dragon-checkout-guard' ),
			'alert_sent'                => __( 'Change alert emailed', 'dragon-checkout-guard' ),
			'alert_failed'              => __( 'Change alert could not be emailed to every recipient', 'dragon-checkout-guard' ),
		);

		return $labels[ $code ] ?? $code;
	}

	/**
	 * A plain-language reason for a `changed` event in a script's history,
	 * for the owner and the assessor reading it. The hashes stay in the
	 * event's technical detail.
	 *
	 * The authorisation date is named only when the script is authorised
	 * now and was authorised before the change: a later re-approval must
	 * not make an older change read as a departure from a version nobody
	 * had approved yet.
	 *
	 * @param mixed               $payload  The event's decoded payload.
	 * @param array<string,mixed> $row      The script's `dcg_scripts` row.
	 * @param string              $event_at The event's `created_at`, UTC.
	 * @return string Already-localised plain text, or '' for a change with its own label.
	 */
	public static function change_explanation( $payload, array $row, string $event_at ): string {
		$payload = is_array( $payload ) ? $payload : array();

		if ( 'fingerprint_upgrade' === ( $payload['reason'] ?? '' ) ) {
			return '';
		}

		$inline = 'inline' === ( $payload['kind'] ?? '' ) || '' === (string) ( $row['src'] ?? '' );

		$authorised_at = (string) ( $row['authorised_at'] ?? '' );
		$authorised_ts = '' === $authorised_at || 0 === strpos( $authorised_at, '0000-00-00' ) ? false : strtotime( $authorised_at . ' UTC' );
		$event_ts      = strtotime( $event_at . ' UTC' );

		if ( 'authorised' === (string) ( $row['status'] ?? '' ) && false !== $authorised_ts && false !== $event_ts && $authorised_ts <= $event_ts ) {
			$date = (string) wp_date( (string) get_option( 'date_format' ), $authorised_ts );

			return $inline
				? sprintf(
					/* translators: %s: date the script was authorised. */
					__( "This inline script's contents differ from the version you authorised on %s.", 'dragon-checkout-guard' ),
					$date
				)
				: sprintf(
					/* translators: %s: date the script was authorised. */
					__( "The file's contents differ from the version you authorised on %s.", 'dragon-checkout-guard' ),
					$date
				);
		}

		return $inline
			? __( "This inline script's contents differ from the version last seen on the page.", 'dragon-checkout-guard' )
			: __( "The file's contents differ from the version recorded when it was last checked.", 'dragon-checkout-guard' );
	}

	/**
	 * The calendar date part of a stored `datetime`, for a column that
	 * holds a date rather than a moment.
	 *
	 * `review_due_at` is stored as `Y-m-d 00:00:00`, and it is a day the
	 * admin chose, not an instant: putting it through `absolute()` would
	 * shift it into the site's timezone, so a site in New York would show
	 * the day before, with a time on it that means nothing. This prints the
	 * day as stored, which is the day in the CSV export and on the printed
	 * record.
	 *
	 * @param string|null $mysql_utc `Y-m-d H:i:s`, or null/empty.
	 * @return string `Y-m-d`, or '' when there is no date.
	 */
	public static function date_only( ?string $mysql_utc ): string {
		if ( null === $mysql_utc || '' === $mysql_utc || 0 === strpos( $mysql_utc, '0000-00-00' ) ) {
			return '';
		}

		return substr( $mysql_utc, 0, 10 );
	}

	/**
	 * The label for a page key, falling back to the key itself.
	 *
	 * @param string $page_key Page key.
	 * @return string
	 */
	public static function page_label( string $page_key ): string {
		$keys = Scope::page_keys();

		return isset( $keys[ $page_key ] ) ? (string) $keys[ $page_key ] : $page_key;
	}

	/**
	 * The one-shot notice carried on the redirect back from an action.
	 *
	 * Only a code and a count travel in the URL - never a raw message -
	 * so nothing an attacker influenced can be reflected onto the screen.
	 *
	 * @return array{code:string,count:int,message:string,type:string}|null
	 */
	private static function current_notice(): ?array {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only notice flag; the action it reports was itself nonce-checked.
		$code = isset( $_GET['notice'] ) ? sanitize_key( wp_unslash( $_GET['notice'] ) ) : '';

		if ( '' === $code ) {
			return null;
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only display counter.
		$count = isset( $_GET['count'] ) ? absint( wp_unslash( $_GET['count'] ) ) : 0;

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only display counter.
		$failed = isset( $_GET['failed'] ) ? absint( wp_unslash( $_GET['failed'] ) ) : 0;

		// Only the notice that quotes it takes it: any other screen reading
		// the transient would consume the value before the settings tab got
		// to show it.
		$rejected = 'settings_rejected' === $code ? Settings::take_rejected( get_current_user_id() ) : null;

		// The recipients field has its own wording; paths keep theirs when
		// both were refused, since that notice already quotes the path.
		$fields = self::notice_fields();
		$emails = array( __( 'Alert recipients', 'dragon-checkout-guard' ) ) === $fields;
		$value  = $emails ? (string) ( $rejected['alert_emails'] ?? '' ) : (string) ( $rejected['custom_paths'] ?? '' );

		$messages = self::notice_messages( $count, $fields, $failed, $value, $emails );

		if ( ! isset( $messages[ $code ] ) ) {
			return null;
		}

		return array(
			'code'    => $code,
			'count'   => $count,
			'message' => $messages[ $code ][0],
			'type'    => $messages[ $code ][1],
		);
	}

	/**
	 * The settings fields a notice names, as display labels.
	 *
	 * Only a list of setting **keys** travels in the URL, and each one has
	 * to match a known key before its own label is used - so nothing a
	 * visitor puts in the query string can be reflected onto the screen.
	 *
	 * @return array<int,string>
	 */
	private static function notice_fields(): array {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only notice detail; the action it reports was itself nonce-checked.
		$raw = isset( $_GET['fields'] ) ? sanitize_text_field( wp_unslash( $_GET['fields'] ) ) : '';

		if ( '' === $raw ) {
			return array();
		}

		$labels = self::settings_field_labels();
		$fields = array();

		foreach ( explode( ',', $raw ) as $key ) {
			$key = sanitize_key( $key );

			if ( isset( $labels[ $key ] ) && ! in_array( $labels[ $key ], $fields, true ) ) {
				$fields[] = $labels[ $key ];
			}
		}

		return $fields;
	}

	/**
	 * Settings key => the label the settings form shows for it, so a notice
	 * names the field the admin was looking at rather than its storage key.
	 *
	 * @return array<string,string>
	 */
	private static function settings_field_labels(): array {
		return array(
			'custom_paths'         => __( 'Custom payment-page paths', 'dragon-checkout-guard' ),
			'passive_interval'     => __( 'Passive capture interval', 'dragon-checkout-guard' ),
			'event_retention_days' => __( 'Event retention', 'dragon-checkout-guard' ),
			'redacted_params'      => __( 'Redacted query parameters', 'dragon-checkout-guard' ),
			'alert_emails'         => __( 'Alert recipients', 'dragon-checkout-guard' ),
		);
	}

	/**
	 * Notice code => [ message, notice type ].
	 *
	 * @param int               $count  Affected-row count, for the bulk messages.
	 * @param array<int,string> $fields Field labels a settings notice names.
	 * @param int               $failed Rows a bulk action could not write.
	 * @param string            $value  The entry a refused settings save could not accept.
	 * @param bool              $emails Whether the refused field is the alert recipients list.
	 * @return array<string,array{0:string,1:string}>
	 */
	private static function notice_messages( int $count, array $fields = array(), int $failed = 0, string $value = '', bool $emails = false ): array {
		$field_list = implode( wp_get_list_item_separator(), $fields );

		return array(
			'authorised'             => array(
				sprintf(
					/* translators: %s: number of scripts authorised. */
					_n( '%s script authorised.', '%s scripts authorised.', max( 1, $count ), 'dragon-checkout-guard' ),
					number_format_i18n( max( 1, $count ) )
				),
				'success',
			),
			'justification_short'    => array( __( 'Add a justification of at least 5 characters - it is the evidence a reviewer reads.', 'dragon-checkout-guard' ), 'error' ),
			'method_invalid'         => array( __( 'Choose an integrity method.', 'dragon-checkout-guard' ), 'error' ),
			// Two sentences rather than one string with two placeholders, so
			// each number carries its own plural rule.
			'authorised_partial'     => array(
				sprintf(
					/* translators: %s: number of scripts authorised. */
					_n( '%s script authorised.', '%s scripts authorised.', max( 1, $count ), 'dragon-checkout-guard' ),
					number_format_i18n( max( 1, $count ) )
				) . ' ' . sprintf(
					/* translators: %s: number of scripts whose authorisation could not be saved. */
					_n( '%s was left unchanged: it could not be saved, or it changed after this page was loaded.', '%s were left unchanged: they could not be saved, or they changed after this page was loaded.', max( 1, $failed ), 'dragon-checkout-guard' ),
					number_format_i18n( max( 1, $failed ) )
				),
				'warning',
			),
			'authorise_stale'        => array( __( 'Nothing was authorised: the script changed after this page was loaded, so what you reviewed is no longer what runs. Review the current version and authorise again.', 'dragon-checkout-guard' ), 'error' ),
			'nothing_selected'       => array( __( 'No scripts were selected.', 'dragon-checkout-guard' ), 'warning' ),
			'revoked'                => array( __( 'Authorisation revoked. The script is back in New.', 'dragon-checkout-guard' ), 'success' ),
			'ignored'                => array( __( 'Script ignored. It stays in the record but is out of the review queue.', 'dragon-checkout-guard' ), 'success' ),
			'unignored'              => array( __( 'Script returned to New.', 'dragon-checkout-guard' ), 'success' ),
			'confirmed'              => array( __( 'Observation confirmed into the inventory.', 'dragon-checkout-guard' ), 'success' ),
			'inline_not_confirmable' => array( __( 'Inline scripts are confirmed from server capture, not from a browser report. Use Open & capture on the page it was seen on.', 'dragon-checkout-guard' ), 'warning' ),
			'confirm_failed'         => array( __( 'The observation was not confirmed. The database write failed; check the site error log and try again.', 'dragon-checkout-guard' ), 'error' ),
			'dismissed'              => array( __( 'Observation dismissed.', 'dragon-checkout-guard' ), 'success' ),
			'dismissed_bulk'         => array(
				sprintf(
					/* translators: %s: number of runtime observations dismissed. */
					_n( '%s runtime observation dismissed.', '%s runtime observations dismissed.', $count, 'dragon-checkout-guard' ),
					number_format_i18n( $count )
				),
				'success',
			),
			'dismiss_failed'         => array( __( 'Nothing was dismissed. The database delete failed; check the site error log and try again.', 'dragon-checkout-guard' ), 'error' ),
			'dismiss_confirmed'      => array( __( 'That observation was confirmed into the inventory, so it is kept as part of the audit trail and cannot be dismissed.', 'dragon-checkout-guard' ), 'warning' ),
			'not_found'              => array( __( 'That record no longer exists.', 'dragon-checkout-guard' ), 'error' ),
			'change_failed'          => array( __( 'The change could not be saved, so nothing was changed. The database write failed; check the site error log and try again.', 'dragon-checkout-guard' ), 'error' ),
			'baseline_accepted'      => array( __( 'Current response headers accepted as the new baseline.', 'dragon-checkout-guard' ), 'success' ),
			'baseline_failed'        => array( __( 'The baseline could not be saved. The database update failed; check the site error log and try again.', 'dragon-checkout-guard' ), 'error' ),
			'baseline_empty'         => array( __( 'No headers have been observed for that page yet. Scan it once first.', 'dragon-checkout-guard' ), 'warning' ),
			'settings_saved'         => array( __( 'Settings saved.', 'dragon-checkout-guard' ), 'success' ),
			'settings_save_failed'   => array( __( 'The settings could not be saved. Please try again.', 'dragon-checkout-guard' ), 'error' ),
			'token_rotate_failed'    => array( __( 'Your settings were saved, but a new collector token could not be issued. Tick the box and save again to retry.', 'dragon-checkout-guard' ), 'error' ),
			'settings_rejected'      => array(
				$emails ? self::email_rejection_message( $value ) : self::rejection_message( $field_list, $value ),
				'error',
			),
			'settings_adjusted'      => array(
				'' === $field_list
					? __( 'Settings saved. Some values were adjusted.', 'dragon-checkout-guard' )
					: sprintf(
						/* translators: %s: comma-separated list of settings field names. */
						__( 'Settings saved. Some values were adjusted: %s.', 'dragon-checkout-guard' ),
						$field_list
					),
				'warning',
			),
			'review_date_invalid'    => array( __( 'That review date is not a valid date. Use the date picker or leave it blank for 12 months from today. Nothing was authorised.', 'dragon-checkout-guard' ), 'error' ),
			'token_rotated'          => array(
				'' === $field_list
					? __( 'Settings saved and a new collector token issued. Clear any full-page cache so visitors get the new token.', 'dragon-checkout-guard' )
					: sprintf(
						/* translators: %s: comma-separated list of settings field names. */
						__( 'Settings saved and a new collector token issued. Clear any full-page cache so visitors get the new token. Some values were adjusted: %s.', 'dragon-checkout-guard' ),
						$field_list
					),
				'' === $field_list ? 'success' : 'warning',
			),
			'scan_scheduled'         => array( __( 'Scan queued. Progress appears below as each page is checked.', 'dragon-checkout-guard' ), 'success' ),
			'scan_already_queued'    => array( __( 'A scan is already queued or running.', 'dragon-checkout-guard' ), 'warning' ),
			'scan_not_queued'        => array( __( 'The scan could not be queued. Check that WP-Cron is working on this site.', 'dragon-checkout-guard' ), 'error' ),
			'no_url'                 => array( __( 'That page has no fixed URL to open - Order Pay needs a real order, and WooCommerce pages need WooCommerce active.', 'dragon-checkout-guard' ), 'error' ),
			'bad_page'               => array( __( 'That page is not in scope.', 'dragon-checkout-guard' ), 'error' ),
			'saq_saved'              => array( __( 'Answers saved. The route below is guidance only, and it now travels with the evidence report.', 'dragon-checkout-guard' ), 'success' ),
			'saq_save_failed'        => array( __( 'Your answers could not be saved, so nothing was changed. Try again, and check the database is writable if it keeps failing.', 'dragon-checkout-guard' ), 'error' ),
			'test_alert_sent'        => array(
				sprintf(
					/* translators: %s: number of recipients. */
					_n( 'Test alert sent to %s recipient. If it does not arrive, check the spam folder and this site\'s email setup.', 'Test alert sent to %s recipients. If it does not arrive, check the spam folder and this site\'s email setup.', max( 1, $count ), 'dragon-checkout-guard' ),
					number_format_i18n( max( 1, $count ) )
				),
				'success',
			),
			'test_alert_partial'     => array(
				sprintf(
					/* translators: %s: number of recipients the test alert did not reach. */
					_n( 'The test alert could not be sent to %s recipient. WordPress refused the email; check this site\'s email setup.', 'The test alert could not be sent to %s recipients. WordPress refused the email; check this site\'s email setup.', max( 1, $failed ), 'dragon-checkout-guard' ),
					number_format_i18n( max( 1, $failed ) )
				),
				'warning',
			),
			'test_alert_failed'      => array( __( 'The test alert could not be sent. WordPress refused the email; check this site\'s email setup, for example an SMTP plugin or your host\'s mail service.', 'dragon-checkout-guard' ), 'error' ),
			'test_alert_no_address'  => array( __( 'The test alert was not sent: there is no valid recipient. Add an address under Email alerts, or set a valid administration email address under Settings, General.', 'dragon-checkout-guard' ), 'error' ),
		);
	}

	/**
	 * What a refused settings save says, naming the field and quoting the
	 * entry it could not accept.
	 *
	 * Quoting matters because the textarea holds up to fifty lines: naming
	 * the field alone leaves the admin reading all of them to find the one
	 * at fault. The value is whatever they typed, so it is shown only as
	 * text and escaped at the echo site like every other notice message.
	 *
	 * @param string $field_list Comma-separated field labels, or '' when none are known.
	 * @param string $value      The refused entry, already length-capped, or ''.
	 * @return string
	 */
	private static function rejection_message( string $field_list, string $value ): string {
		if ( '' === $field_list ) {
			return __( 'Settings were not saved: one of the values could not be accepted. Correct it and save again.', 'dragon-checkout-guard' );
		}

		if ( '' === $value ) {
			return sprintf(
				/* translators: %s: comma-separated list of settings field names. */
				__( 'Settings were not saved: %s could not be accepted. A path must belong to this site and contain no spaces. Correct it and save again.', 'dragon-checkout-guard' ),
				$field_list
			);
		}

		return sprintf(
			/* translators: 1: comma-separated list of settings field names, 2: the entry that was refused, as it was typed. */
			__( 'Settings were not saved: %1$s could not be accepted: "%2$s". A path must belong to this site and contain no spaces. Correct it and save again.', 'dragon-checkout-guard' ),
			$field_list,
			$value
		);
	}

	/**
	 * What a refused save says when the recipients list was at fault.
	 *
	 * @param string $value The refused entry, already length-capped, or '' when the field held markup.
	 * @return string
	 */
	private static function email_rejection_message( string $value ): string {
		if ( '' === $value ) {
			return __( 'Settings were not saved: Alert recipients could not be accepted. Enter email addresses only, one per line or separated by commas. Correct it and save again.', 'dragon-checkout-guard' );
		}

		return sprintf(
			/* translators: %s: the entry that was refused, as it was typed. */
			__( 'Settings were not saved: "%s" in Alert recipients is not an email address. Correct it and save again.', 'dragon-checkout-guard' ),
			$value
		);
	}

	/**
	 * Inventory tab data.
	 *
	 * @return array<string,mixed>
	 */
	private static function inventory_view(): array {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only list filter.
		$status = isset( $_GET['status'] ) ? sanitize_key( wp_unslash( $_GET['status'] ) ) : '';

		if ( ! in_array( $status, array( 'new', 'authorised', 'ignored', 'changed', 'browser' ), true ) ) {
			$status = '';
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only list search.
		$search = isset( $_GET['s'] ) ? sanitize_text_field( wp_unslash( $_GET['s'] ) ) : '';

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only pagination.
		$paged = isset( $_GET['paged'] ) ? max( 1, absint( wp_unslash( $_GET['paged'] ) ) ) : 1;

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only notice flag, used to start the progress poll for a scan queued a moment ago.
		$notice = isset( $_GET['notice'] ) ? sanitize_key( wp_unslash( $_GET['notice'] ) ) : '';

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only; the Unix time the scan being waited for was queued, handed back to the progress poll.
		$queued_at = isset( $_GET['queued'] ) ? absint( wp_unslash( $_GET['queued'] ) ) : 0;

		$view = array(
			'just_queued'       => 'scan_scheduled' === $notice,
			'queued_at'         => $queued_at,
			'status'            => $status,
			'search'            => $search,
			'paged'             => $paged,
			'per_page'          => self::PER_PAGE,
			'counts'            => Script_Store::counts(),
			'browser_only'      => Observations::count( array( 'confirmed' => false ) ),
			'last_capture'      => self::last_capture_any(),
			'progress'          => self::scan_progress(),
			'last_scan'         => self::last_scan(),
			'integrity_methods' => self::integrity_methods(),
			'default_review'    => gmdate( 'Y-m-d', strtotime( '+12 months', time() ) ),
			'rows'              => array(),
			'observations'      => array(),
			'total'             => 0,
			'pages_for'         => array(),
			'events'            => array(),
		);

		if ( 'browser' === $status ) {
			$args = array(
				'confirmed' => false,
				'search'    => $search,
			);

			$view['total']        = Observations::count( $args );
			$view['observations'] = Observations::query(
				array_merge(
					$args,
					array(
						'paged'    => $paged,
						'per_page' => self::PER_PAGE,
					)
				)
			);

			return $view;
		}

		$args = array( 'search' => $search );

		if ( 'changed' === $status ) {
			$args['changed'] = true;
		} elseif ( '' !== $status ) {
			$args['status'] = $status;
		}

		$view['total'] = Script_Store::count( $args );
		$view['rows']  = Script_Store::query(
			array_merge(
				$args,
				array(
					'paged'    => $paged,
					'per_page' => self::PER_PAGE,
				)
			)
		);

		$ids = array_map(
			static function ( $row ): int {
				return (int) $row['id'];
			},
			$view['rows']
		);

		$view['pages_for'] = Script_Store::pages_for( $ids );

		foreach ( $view['rows'] as $index => $row ) {
			// Attached to the view row, not to the stored row: a suggestion
			// is screen furniture and has no business in the CSV export or
			// the WP-CLI output. The row's sources decide whether its handle
			// is WordPress's or only the page's.
			$view['rows'][ $index ]['suggestion'] = Known_Providers::match_row(
				$row,
				$view['pages_for'][ (int) $row['id'] ] ?? array()
			);
		}

		foreach ( $ids as $id ) {
			$view['events'][ $id ] = Events::query(
				array(
					'script_id' => $id,
					'per_page'  => 10,
				)
			);
		}

		return $view;
	}

	/**
	 * Pages tab data.
	 *
	 * @return array<string,mixed>
	 */
	private static function pages_view(): array {
		$enabled   = Scope::enabled_keys();
		$last_scan = self::last_scan();
		$cards     = array();

		foreach ( Scope::page_keys() as $key => $label ) {
			$url          = Scope::url_for( $key );
			$last_capture = get_option( Server_Capture::LAST_CAPTURE_OPTION_PREFIX . $key, array() );
			$latest_obs   = Observations::query(
				array(
					'page_key' => $key,
					'per_page' => 1,
				)
			);

			$cards[] = array(
				'key'          => $key,
				'label'        => $label,
				'enabled'      => isset( $enabled[ $key ] ),
				'url'          => $url,
				'https'        => is_string( $url ) && 0 === strpos( $url, 'https://' ),
				'last_capture' => is_array( $last_capture ) ? $last_capture : array(),
				'last_report'  => isset( $latest_obs[0]['last_seen'] ) ? (string) $latest_obs[0]['last_seen'] : '',
				'scripts'      => Script_Store::count( array( 'page_key' => $key ) ),
				'last_scan'    => isset( $last_scan['keys'][ $key ] ) && is_array( $last_scan['keys'][ $key ] ) ? $last_scan['keys'][ $key ] : array(),
			);
		}

		return array(
			'cards'             => $cards,
			'last_scan'         => $last_scan,
			'collector_enabled' => (bool) Settings::get( 'collector_enabled' ),
			'tripped'           => Observations::is_tripped(),
			'custom_paths'      => (array) Settings::get( 'custom_paths' ),
		);
	}

	/**
	 * Headers tab data.
	 *
	 * @return array<string,mixed>
	 */
	private static function headers_view(): array {
		$pages = array();

		foreach ( Scope::enabled_keys() as $key => $label ) {
			$pages[] = array(
				'key'   => $key,
				'label' => $label,
				'rows'  => Headers::for_page( $key ),
			);
		}

		return array(
			'pages'         => $pages,
			'changed_count' => Headers::changed_count(),
		);
	}

	/**
	 * Assessment guide tab data.
	 *
	 * The route card is only built once answers have been saved: an
	 * unanswered self-check has no route, and showing the default one would
	 * read as an answer nobody gave.
	 *
	 * @return array<string,mixed>
	 */
	private static function saq_view(): array {
		$saved   = Saq_Guide::saved();
		$answers = null === $saved ? array() : $saved['answers'];

		return array(
			'questions' => Saq_Guide::questions(),
			'answers'   => $answers,
			'route'     => null === $saved ? null : Saq_Guide::route( $answers ),
			'saved_at'  => null === $saved ? '' : $saved['saved_at'],
			'faq_url'   => self::FAQ_1588_URL,
		);
	}

	/**
	 * Settings tab data.
	 *
	 * @return array<string,mixed>
	 */
	private static function settings_view(): array {
		/**
		 * Filters extra settings fields rendered under the built-in ones.
		 * Extension hook for add-ons.
		 *
		 * Each field is a descriptor this plugin renders and escapes itself
		 * - no raw HTML crosses the hook:
		 *
		 *     array(
		 *         'key'         => 'dragoncheckoutguard_addon_example',
		 *         'label'       => 'Example',
		 *         'type'        => 'checkbox|text|number|select',
		 *         'value'       => '',
		 *         'options'     => array( 'value' => 'Label' ), // select only.
		 *         'description' => '',
		 *     )
		 *
		 * The values themselves are persisted by whoever added the field,
		 * from the `dragoncheckoutguard_settings_saved` action.
		 *
		 * HOOK CONTRACT. These fields render inside the same form as the core
		 * settings and their reserved control inputs, so a field key that
		 * collided with one of those would either hijack the save action or
		 * silently shadow a core setting. To keep the hook collision-proof as
		 * the plugin grows, `filter_addon_fields()` enforces two rules on
		 * every descriptor and drops any that fails:
		 *
		 *   1. The key must be namespaced - it must begin with
		 *      `dragoncheckoutguard`. Core reserves every unprefixed input
		 *      name (`scope_checkout`, `collector_enabled`, ...) and will never
		 *      add a form input under the `dragoncheckoutguard` prefix, so a
		 *      namespaced add-on key can never clash with a current or future
		 *      core field.
		 *   2. The key must not be one of `RESERVED_SETTINGS_KEYS` (the form's
		 *      control and list-state inputs).
		 *
		 * @param array<int,array<string,mixed>> $fields Field descriptors.
		 */
		$addon_fields = self::filter_addon_fields(
			(array) apply_filters( 'dragoncheckoutguard_settings_fields', array() )
		);

		$settings = Settings::all();
		$draft    = self::rejected_draft();

		// A refused submit is shown back to the admin exactly as typed, over
		// the stored values, so the offending field is still there to
		// correct and the rest of that submit is not silently lost. Every
		// field is escaped at its own echo site, as always.
		if ( null !== $draft ) {
			$settings = array_merge( $settings, $draft );
		}

		return array(
			'settings'     => $settings,
			'has_token'    => '' !== (string) get_option( Installer::TOKEN_OPTION, '' ),
			'addon_fields' => $addon_fields,
			'admin_email'  => (string) get_option( 'admin_email', '' ),
			'last_alert'   => Alerts::last(),
		);
	}

	/**
	 * This user's refused settings submit, when the screen is showing the
	 * refusal notice. Read once and cleared, so it never resurfaces on a
	 * later visit.
	 *
	 * @return array<string,mixed>|null
	 */
	private static function rejected_draft(): ?array {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only notice flag; the save it reports was itself nonce-checked.
		$code = isset( $_GET['notice'] ) ? sanitize_key( wp_unslash( $_GET['notice'] ) ) : '';

		if ( 'settings_rejected' !== $code ) {
			return null;
		}

		return Settings::take_draft( get_current_user_id() );
	}

	/**
	 * Enforce the `dragoncheckoutguard_settings_fields` hook contract:
	 * drop any descriptor whose key is empty, not namespaced with the
	 * `dragoncheckoutguard` prefix, or one of the reserved control inputs the
	 * settings form owns. The surviving descriptors carry a `sanitize_key()`d
	 * key, so the check cannot be walked past with POST key mangling.
	 *
	 * @param array<int,array<string,mixed>> $fields Raw descriptors from the filter.
	 * @return array<int,array<string,mixed>> Descriptors safe to render in the form.
	 */
	public static function filter_addon_fields( array $fields ): array {
		$safe = array();

		foreach ( $fields as $field ) {
			if ( ! is_array( $field ) ) {
				continue;
			}

			$key = isset( $field['key'] ) ? sanitize_key( (string) $field['key'] ) : '';

			if ( '' === $key || in_array( $key, self::RESERVED_SETTINGS_KEYS, true ) ) {
				continue;
			}

			if ( 0 !== strpos( $key, 'dragoncheckoutguard' ) ) {
				continue;
			}

			$field['key'] = $key;
			$safe[]       = $field;
		}

		return $safe;
	}

	/**
	 * The most recent capture across every page key, whatever its mode.
	 *
	 * @return array{time:string,page_key:string,mode:string}|null
	 */
	private static function last_capture_any(): ?array {
		$latest = null;

		foreach ( array_keys( Scope::page_keys() ) as $key ) {
			$capture = get_option( Server_Capture::LAST_CAPTURE_OPTION_PREFIX . $key, array() );

			if ( ! is_array( $capture ) || empty( $capture['time'] ) ) {
				continue;
			}

			if ( null === $latest || (string) $capture['time'] > $latest['time'] ) {
				$latest = array(
					'time'     => (string) $capture['time'],
					'page_key' => $key,
					'mode'     => (string) ( $capture['mode'] ?? '' ),
				);
			}
		}

		return $latest;
	}

	/**
	 * The live scan-progress option, normalised.
	 *
	 * @return array{running:bool,total:int,done:int,current:string,trigger:string,updated:string}
	 */
	private static function scan_progress(): array {
		$progress = get_option( Scanner::PROGRESS_OPTION, array() );

		if ( ! is_array( $progress ) ) {
			$progress = array();
		}

		return array(
			'running' => ! empty( $progress['running'] ),
			'total'   => (int) ( $progress['total'] ?? 0 ),
			'done'    => (int) ( $progress['done'] ?? 0 ),
			'current' => (string) ( $progress['current'] ?? '' ),
			'trigger' => (string) ( $progress['trigger'] ?? '' ),
			'updated' => (string) ( $progress['updated'] ?? '' ),
		);
	}

	/**
	 * The last scan summary, normalised.
	 *
	 * Defensive by design: the option is written by a cron worker that can
	 * die mid-run, and `Scanner::run()` never writes it at all on its
	 * `status => locked` path.
	 *
	 * @return array{finished:string,trigger:string,keys:array<string,array<string,mixed>>}
	 */
	private static function last_scan(): array {
		$summary = get_option( Scanner::LAST_SCAN_OPTION, array() );

		if ( ! is_array( $summary ) ) {
			$summary = array();
		}

		$keys = isset( $summary['keys'] ) && is_array( $summary['keys'] ) ? $summary['keys'] : array();

		return array(
			'finished' => (string) ( $summary['finished'] ?? '' ),
			'trigger'  => (string) ( $summary['trigger'] ?? '' ),
			'keys'     => $keys,
		);
	}
}
