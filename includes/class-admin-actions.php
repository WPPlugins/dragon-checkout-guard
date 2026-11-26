<?php
/**
 * Admin write actions: every `admin_post_*` handler and the scan-progress
 * AJAX poll.
 *
 * @package DragonCheckoutGuard
 */

namespace DragonCheckoutGuard;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * One mechanism for every state change: a POST to `admin-post.php` carrying
 * an action-specific nonce, checked here alongside `manage_options`, then a
 * redirect back to the screen with a `notice` **code** - never a message -
 * in the query string, so nothing attacker-influenced is ever reflected.
 */
class Admin_Actions {

	/**
	 * The list-view fields a form posts back alongside its action, so the
	 * admin returns to the view they acted from.
	 */
	private const LIST_FIELDS = array(
		'tab'    => '',
		'status' => '',
		's'      => '',
		'paged'  => '',
	);

	/**
	 * A list textarea with no markup in it. No path or query-parameter name
	 * contains `<` or `>`, and a tag stripper would treat an unclosed `<`
	 * as running to the end of the textarea, dropping every later line.
	 */
	public const NO_MARKUP = '/^[^<>]*$/D';

	/**
	 * Register the action handlers.
	 */
	public static function init_hooks(): void {
		$actions = array(
			'authorise'        => 'handle_authorise',
			'revoke'           => 'handle_revoke',
			'ignore'           => 'handle_ignore',
			'unignore'         => 'handle_unignore',
			'confirm_obs'      => 'handle_confirm_obs',
			'dismiss_obs'      => 'handle_dismiss_obs',
			'dismiss_all_obs'  => 'handle_dismiss_all_obs',
			'accept_baseline'  => 'handle_accept_baseline',
			'save_settings'    => 'handle_save_settings',
			'send_test_alert'  => 'handle_send_test_alert',
			'save_saq'         => 'handle_save_saq',
			'arm_capture'      => 'handle_arm_capture',
			'scan_now'         => 'handle_scan_now',
			// Read-only, but still nonce- and capability-checked: the
			// inventory is a description of this site's payment pages, and
			// nobody without `manage_options` gets to download one.
			'export_inventory' => 'handle_export_inventory',
			'export_evidence'  => 'handle_export_evidence',
		);

		foreach ( $actions as $action => $method ) {
			add_action( 'admin_post_dragoncheckoutguard_' . $action, array( __CLASS__, $method ) );
		}

		add_action( 'wp_ajax_dragoncheckoutguard_scan_progress', array( __CLASS__, 'handle_scan_progress' ) );
	}

	/**
	 * Authorise one script, or every checked script in a bulk submission.
	 */
	public static function handle_authorise(): void {
		check_admin_referer( 'dragoncheckoutguard_authorise' );

		if ( ! current_user_can( 'manage_options' ) ) {
			self::deny();
		}

		$back  = self::list_state( map_deep( wp_unslash( array_intersect_key( $_POST, self::LIST_FIELDS ) ), 'sanitize_text_field' ) );
		$ids   = self::ids(
			isset( $_POST['ids'] ) && is_array( $_POST['ids'] ) ? map_deep( wp_unslash( $_POST['ids'] ), 'absint' ) : array(),
			isset( $_POST['id'] ) ? absint( wp_unslash( $_POST['id'] ) ) : 0
		);
		$shown = self::shown( isset( $_POST['shown'] ) && is_array( $_POST['shown'] ) ? map_deep( wp_unslash( $_POST['shown'] ), 'sanitize_text_field' ) : array() );

		if ( empty( $ids ) ) {
			self::redirect( $back, 'nothing_selected' );
		}

		$fields = self::authorise_fields(
			array(
				'justification'    => isset( $_POST['justification'] ) ? sanitize_textarea_field( wp_unslash( $_POST['justification'] ) ) : '',
				'owner'            => isset( $_POST['owner'] ) ? sanitize_text_field( wp_unslash( $_POST['owner'] ) ) : '',
				'business_purpose' => isset( $_POST['business_purpose'] ) ? sanitize_textarea_field( wp_unslash( $_POST['business_purpose'] ) ) : '',
				'provider'         => isset( $_POST['provider'] ) ? sanitize_text_field( wp_unslash( $_POST['provider'] ) ) : '',
				'integrity_method' => isset( $_POST['integrity_method'] ) ? sanitize_key( wp_unslash( $_POST['integrity_method'] ) ) : '',
				'review_due_at'    => isset( $_POST['review_due_at'] ) ? sanitize_text_field( wp_unslash( $_POST['review_due_at'] ) ) : '',
			)
		);

		// A date that is not a date must not be quietly replaced with the
		// +12 months default: the admin would be shown "authorised" and a
		// review date they never chose, and the row is the evidence.
		if ( false === $fields ) {
			self::redirect( $back, 'review_date_invalid' );
		}

		if ( strlen( trim( (string) $fields['justification'] ) ) < 5 ) {
			self::redirect( $back, 'justification_short' );
		}

		if ( ! in_array( $fields['integrity_method'], Script_Store::INTEGRITY_METHODS, true ) ) {
			self::redirect( $back, 'method_invalid' );
		}

		$user_id = get_current_user_id();
		$done    = 0;
		$failed  = 0;
		$stale   = 0;

		foreach ( $ids as $id ) {
			// A form drawn before the content was posted with it carries
			// nothing to compare, and is authorised as before.
			$expected = isset( $shown[ $id ] ) && '' !== $shown[ $id ] ? $shown[ $id ] : null;
			$result   = Script_Store::authorise( $id, $user_id, $fields, $expected );

			if ( true === $result ) {
				++$done;
			} elseif ( false === $result ) {
				if ( null !== $expected && Script_Store::is_stale( $id, $expected ) ) {
					++$stale;
				} else {
					++$failed;
				}
			}
		}

		$args = array();

		if ( $done > 0 ) {
			$args['count'] = $done;
		}

		if ( $failed + $stale > 0 ) {
			$args['failed'] = $failed + $stale;
		}

		self::redirect( $back, self::authorise_notice( $done, $failed, $stale ), $args );
	}

	/**
	 * The content each posted row showed when its form was drawn: the
	 * `shown[<id>]` fields, id => `Script_Store::shown_value()`. Pure.
	 *
	 * @param array<mixed,mixed> $posted The posted `shown` array, unslashed and sanitized.
	 * @return array<int,string>
	 */
	private static function shown( array $posted ): array {
		$shown = array();

		foreach ( $posted as $raw_id => $raw_value ) {
			$id    = absint( $raw_id );
			$value = is_string( $raw_value ) ? strtolower( trim( $raw_value ) ) : '';

			if ( $id > 0 && 1 === preg_match( '/^[0-9a-f]{1,128}$/', $value ) ) {
				$shown[ $id ] = $value;
			}
		}

		return $shown;
	}

	/**
	 * Which notice a bulk authorisation shows.
	 *
	 * The justification, the integrity method and the review date are all
	 * checked above before a single row is touched, so nothing that reaches
	 * the store can be refused for them: what is left is a write the
	 * database would not take, or a row that is no longer there. Telling an
	 * administrator the record has gone when it is still sitting there,
	 * unchanged, sends them looking for the wrong thing.
	 *
	 * A run where some rows landed and some were refused is neither a
	 * success nor a failure, and reporting only the rows that landed leaves
	 * the others sitting in New with nobody looking for them, so it names
	 * both numbers.
	 *
	 * A row whose content changed after the form was drawn is refused and
	 * reported as such: authorising content the reviewer never saw is the
	 * one thing the check exists to prevent.
	 *
	 * Pure, so the outcomes are testable on their own.
	 *
	 * @param int $done   Rows authorised.
	 * @param int $failed Rows whose write the store refused.
	 * @param int $stale  Rows refused because their content changed since the form was drawn.
	 * @return string Notice code (see `Admin::notice_messages()`).
	 */
	public static function authorise_notice( int $done, int $failed, int $stale = 0 ): string {
		if ( $done > 0 ) {
			return $failed + $stale > 0 ? 'authorised_partial' : 'authorised';
		}

		if ( $stale > 0 ) {
			return 'authorise_stale';
		}

		return $failed > 0 ? 'change_failed' : 'not_found';
	}

	/**
	 * Revoke a script's authorisation.
	 */
	public static function handle_revoke(): void {
		check_admin_referer( 'dragoncheckoutguard_revoke' );

		if ( ! current_user_can( 'manage_options' ) ) {
			self::deny();
		}

		$back = self::list_state( map_deep( wp_unslash( array_intersect_key( $_POST, self::LIST_FIELDS ) ), 'sanitize_text_field' ) );

		$id = isset( $_POST['id'] ) ? absint( wp_unslash( $_POST['id'] ) ) : 0;

		self::redirect( $back, self::row_notice( $id > 0 ? Script_Store::revoke( $id, get_current_user_id() ) : null, 'revoked' ) );
	}

	/**
	 * Ignore a script.
	 */
	public static function handle_ignore(): void {
		check_admin_referer( 'dragoncheckoutguard_ignore' );

		if ( ! current_user_can( 'manage_options' ) ) {
			self::deny();
		}

		$back = self::list_state( map_deep( wp_unslash( array_intersect_key( $_POST, self::LIST_FIELDS ) ), 'sanitize_text_field' ) );

		$id = isset( $_POST['id'] ) ? absint( wp_unslash( $_POST['id'] ) ) : 0;

		self::redirect( $back, self::row_notice( $id > 0 ? Script_Store::ignore( $id, get_current_user_id() ) : null, 'ignored' ) );
	}

	/**
	 * Return an ignored script to the review queue.
	 */
	public static function handle_unignore(): void {
		check_admin_referer( 'dragoncheckoutguard_unignore' );

		if ( ! current_user_can( 'manage_options' ) ) {
			self::deny();
		}

		$back = self::list_state( map_deep( wp_unslash( array_intersect_key( $_POST, self::LIST_FIELDS ) ), 'sanitize_text_field' ) );

		$id = isset( $_POST['id'] ) ? absint( wp_unslash( $_POST['id'] ) ) : 0;

		self::redirect( $back, self::row_notice( $id > 0 ? Script_Store::unignore( $id, get_current_user_id() ) : null, 'unignored' ) );
	}

	/**
	 * Which notice a single-row action shows for what the store reported.
	 *
	 * A script that is not there and a write the database refused are
	 * opposite problems: the first is a record that has gone, the second a
	 * record that is still there in its old state. Reporting the second as
	 * the first tells an administrator to stop looking for a row they can
	 * still see.
	 *
	 * Pure, so the three outcomes are testable on their own.
	 *
	 * @param bool|null $result What the store reported: true, false for a refused
	 *                          write, null for no such script.
	 * @param string    $done   Notice code for the action having worked.
	 * @return string Notice code (see `Admin::notice_messages()`).
	 */
	public static function row_notice( ?bool $result, string $done ): string {
		if ( null === $result ) {
			return 'not_found';
		}

		return $result ? $done : 'change_failed';
	}

	/**
	 * Promote a browser observation into the inventory.
	 */
	public static function handle_confirm_obs(): void {
		check_admin_referer( 'dragoncheckoutguard_confirm_obs' );

		if ( ! current_user_can( 'manage_options' ) ) {
			self::deny();
		}

		$back = self::list_state( map_deep( wp_unslash( array_intersect_key( $_POST, self::LIST_FIELDS ) ), 'sanitize_text_field' ) );

		$id = isset( $_POST['id'] ) ? absint( wp_unslash( $_POST['id'] ) ) : 0;

		if ( $id < 1 ) {
			self::redirect( $back, 'not_found', array( 'status' => 'browser' ) );
		}

		$result = Observations::confirm( $id, get_current_user_id() );

		if ( is_wp_error( $result ) ) {
			// The store's own message is shown from the notice table, keyed
			// by this code - the message itself never travels in the URL.
			// A failed write gets its own code: the record still exists, so
			// reporting it as "no longer exists" would send the admin
			// looking for a row that is still there.
			$codes = array(
				'dragoncheckoutguard_inline_not_confirmable' => 'inline_not_confirmable',
				'dragoncheckoutguard_confirm_failed' => 'confirm_failed',
			);

			$code = $codes[ $result->get_error_code() ] ?? 'not_found';

			self::redirect( $back, $code, array( 'status' => 'browser' ) );
		}

		self::redirect( $back, null === $result ? 'not_found' : 'confirmed', array( 'status' => 'browser' ) );
	}

	/**
	 * Dismiss a browser observation.
	 */
	public static function handle_dismiss_obs(): void {
		check_admin_referer( 'dragoncheckoutguard_dismiss_obs' );

		if ( ! current_user_can( 'manage_options' ) ) {
			self::deny();
		}

		$back = self::list_state( map_deep( wp_unslash( array_intersect_key( $_POST, self::LIST_FIELDS ) ), 'sanitize_text_field' ) );

		$id = isset( $_POST['id'] ) ? absint( wp_unslash( $_POST['id'] ) ) : 0;

		if ( $id < 1 ) {
			self::redirect( $back, 'not_found', array( 'status' => 'browser' ) );
		}

		// A confirmed observation is never dismissed: it is the audit link
		// into the script registry, so the store refuses and the admin is
		// told nothing happened rather than shown a success for a row that
		// is still there.
		self::redirect( $back, self::dismiss_notice( Observations::dismiss_outcome( $id ) ), array( 'status' => 'browser' ) );
	}

	/**
	 * The notice for a single dismissal's outcome (see
	 * `Observations::dismiss_outcome()`). Pure.
	 *
	 * @param string $outcome `dismissed`|`failed`|`confirmed`|`not_found`.
	 * @return string
	 */
	public static function dismiss_notice( string $outcome ): string {
		$notices = array(
			'dismissed' => 'dismissed',
			'failed'    => 'dismiss_failed',
			'confirmed' => 'dismiss_confirmed',
		);

		return $notices[ $outcome ] ?? 'not_found';
	}

	/**
	 * Dismiss every unconfirmed browser observation, or every one reported
	 * for a single page.
	 *
	 * The remediation path for a queue swamped by a flood: without it an
	 * admin clears thousands of rows one form submit at a time, which is no
	 * remedy at all. Confirmed observations are never touched.
	 */
	public static function handle_dismiss_all_obs(): void {
		check_admin_referer( 'dragoncheckoutguard_dismiss_all_obs' );

		if ( ! current_user_can( 'manage_options' ) ) {
			self::deny();
		}

		$back = self::list_state( map_deep( wp_unslash( array_intersect_key( $_POST, self::LIST_FIELDS ) ), 'sanitize_text_field' ) );

		// Every known page key, not just the enabled ones: observations
		// outlive a page leaving scope, and those are the rows most in need
		// of clearing. A missing or unknown key means every page.
		$page_key = self::allowed_page_key( isset( $_POST['page_key'] ) ? sanitize_text_field( wp_unslash( $_POST['page_key'] ) ) : '', Scope::page_keys() );

		$deleted = Observations::dismiss_unconfirmed( $page_key );

		if ( null === $deleted ) {
			self::redirect( $back, 'dismiss_failed', array( 'status' => 'browser' ) );
		}

		self::redirect(
			$back,
			'dismissed_bulk',
			array(
				'status' => 'browser',
				'count'  => $deleted,
			)
		);
	}

	/**
	 * Accept a page's current response headers as its new baseline.
	 */
	public static function handle_accept_baseline(): void {
		check_admin_referer( 'dragoncheckoutguard_accept_baseline' );

		if ( ! current_user_can( 'manage_options' ) ) {
			self::deny();
		}

		$back = self::list_state( map_deep( wp_unslash( array_intersect_key( $_POST, self::LIST_FIELDS ) ), 'sanitize_text_field' ) );

		$page_key = self::allowed_page_key( isset( $_POST['page_key'] ) ? sanitize_text_field( wp_unslash( $_POST['page_key'] ) ) : '', Scope::page_keys() );

		if ( null === $page_key ) {
			self::redirect( $back, 'bad_page', array( 'tab' => 'headers' ) );
		}

		$accepted = Headers::accept_baseline( $page_key, get_current_user_id() );

		if ( null === $accepted ) {
			self::redirect( $back, 'baseline_empty', array( 'tab' => 'headers' ) );
		}

		self::redirect( $back, $accepted ? 'baseline_accepted' : 'baseline_failed', array( 'tab' => 'headers' ) );
	}

	/**
	 * Save the settings form, optionally rotating the collector token.
	 */
	public static function handle_save_settings(): void {
		check_admin_referer( 'dragoncheckoutguard_save_settings' );

		if ( ! current_user_can( 'manage_options' ) ) {
			self::deny();
		}

		$back = self::list_state( map_deep( wp_unslash( array_intersect_key( $_POST, self::LIST_FIELDS ) ), 'sanitize_text_field' ) );

		// The paths textarea is taken byte for byte or not at all: false
		// when it holds markup, which `Settings::validate()` would refuse on
		// whichever line carried it. A text sanitizer would strip the
		// percent-encoded octets a path is made of.
		$typed_paths = isset( $_POST['custom_paths'] ) && is_string( $_POST['custom_paths'] )
			? filter_var( wp_unslash( $_POST['custom_paths'] ), FILTER_VALIDATE_REGEXP, array( 'options' => array( 'regexp' => self::NO_MARKUP ) ) )
			: '';

		// The recipients textarea is taken whole or refused whole, for the
		// same reason: no address contains `<` or `>`.
		$typed_emails = isset( $_POST['alert_emails'] ) && is_string( $_POST['alert_emails'] )
			? filter_var( wp_unslash( $_POST['alert_emails'] ), FILTER_VALIDATE_REGEXP, array( 'options' => array( 'regexp' => self::NO_MARKUP ) ) )
			: '';

		$raw = array(
			'scope_checkout'           => ! empty( $_POST['scope_checkout'] ),
			'scope_order_pay'          => ! empty( $_POST['scope_order_pay'] ),
			'scope_add_payment_method' => ! empty( $_POST['scope_add_payment_method'] ),
			'scope_cart'               => ! empty( $_POST['scope_cart'] ),
			'collector_enabled'        => ! empty( $_POST['collector_enabled'] ),
			'delete_data_on_uninstall' => ! empty( $_POST['delete_data_on_uninstall'] ),
			'alerts_enabled'           => ! empty( $_POST['alerts_enabled'] ),
			'passive_interval'         => isset( $_POST['passive_interval'] ) ? absint( wp_unslash( $_POST['passive_interval'] ) ) : 10,
			'event_retention_days'     => isset( $_POST['event_retention_days'] ) ? absint( wp_unslash( $_POST['event_retention_days'] ) ) : 365,
			// Settings::sanitize() expects lists, not the textareas the form
			// submits: a string here would be dropped and silently wipe the
			// stored list.
			// A comma is a legal path character, so paths split on newlines only.
			'custom_paths'             => is_string( $typed_paths ) ? self::lines( $typed_paths, false ) : array(),
			// Each parameter name is keyed on its own line, exactly as
			// `Settings::validate()` keys it, so nothing on one line can
			// reach another.
			'redacted_params'          => isset( $_POST['redacted_params'] ) && is_string( $_POST['redacted_params'] )
				? self::lines( implode( "\n", map_deep( (array) preg_split( '/[\r\n,]+/', (string) filter_var( wp_unslash( $_POST['redacted_params'] ), FILTER_UNSAFE_RAW ) ), 'sanitize_key' ) ) )
				: array(),
			// One address per line or comma.
			'alert_emails'             => is_string( $typed_emails ) ? self::lines( $typed_emails ) : array(),
		);

		$validated = Settings::validate( $raw );

		if ( false === $typed_paths ) {
			$validated['rejected']['custom_paths']        = 'invalid_path';
			$validated['rejected_values']['custom_paths'] = '';

			// The draft shows the stored paths: the typed ones could not
			// be read without rewriting them.
			unset( $raw['custom_paths'] );
		}

		if ( false === $typed_emails ) {
			$validated['rejected']['alert_emails']        = 'invalid_email';
			$validated['rejected_values']['alert_emails'] = '';

			unset( $raw['alert_emails'] );
		}

		// Nothing is saved when a field was refused: a partial save would
		// store the rest under a notice about the one that failed, and the
		// admin would have to work out which of the values on screen are
		// the ones actually in force.
		if ( ! empty( $validated['rejected'] ) ) {
			// Everything else in this submit is still unsaved, and the
			// screen re-renders from the stored option - so without this the
			// admin loses every other change they made and the value that
			// was refused is no longer in front of them to correct.
			// Best effort: a draft that could not be stored costs a retype,
			// nothing more, and the refusal notice is unaffected.
			Settings::stash_draft( $raw, get_current_user_id() );

			// The offending entry travels in a transient, not the URL: it is
			// whatever was typed into the textarea, and nothing typed into a
			// form belongs in a query string.
			Settings::stash_rejected( $validated['rejected_values'], get_current_user_id() );

			self::redirect(
				$back,
				'settings_rejected',
				array(
					'tab'    => 'settings',
					'fields' => implode( ',', array_keys( $validated['rejected'] ) ),
				)
			);
		}

		$clean = $validated['clean'];

		if ( ! Settings::save( $clean ) ) {
			self::redirect( $back, 'settings_save_failed', array( 'tab' => 'settings' ) );
		}

		$rotated = ! empty( $_POST['rotate_token'] );

		if ( $rotated ) {
			$token = wp_generate_password( 64, false, false );

			update_option( Installer::TOKEN_OPTION, $token );

			// Read back, for the same reason `Settings::save()` does: a
			// rotation the admin is told about but that did not land would
			// leave every visitor reporting against a token this site no
			// longer believes it issued.
			//
			// Its own notice: the settings above are stored, so reporting
			// this as a settings failure would send the admin to re-enter
			// values that are already in force and say nothing about the
			// token they asked for.
			if ( (string) get_option( Installer::TOKEN_OPTION, '' ) !== $token ) {
				self::redirect( $back, 'token_rotate_failed', array( 'tab' => 'settings' ) );
			}
		}

		// The new token itself is deliberately absent from the payload: the
		// events table is a report surface, not a secret store.
		Events::record(
			'settings_changed',
			null,
			array(
				'settings'      => $clean,
				'token_rotated' => $rotated,
				'adjusted'      => array_keys( $validated['adjusted'] ),
			),
			get_current_user_id()
		);

		/**
		 * Fires after the settings form has been saved. Extension hook for
		 * add-ons: a plugin that added fields through
		 * `dragoncheckoutguard_settings_fields` persists them here. The
		 * request's nonce and capability have already been checked.
		 *
		 * @param array<string,mixed> $clean The sanitized settings just saved.
		 */
		do_action( 'dragoncheckoutguard_settings_saved', $clean );

		// A coerced value is saved, but not silently: the number stored is
		// not the number typed, and the screen has to say so. The field list
		// travels whichever notice is shown, so a rotation that also clamped
		// something reports both in one message.
		$args = array( 'tab' => 'settings' );

		if ( ! empty( $validated['adjusted'] ) ) {
			$args['fields'] = implode( ',', array_keys( $validated['adjusted'] ) );
		}

		self::redirect( $back, self::settings_notice( $rotated, $validated['adjusted'] ), $args );
	}

	/**
	 * Email a test alert to every recipient now.
	 */
	public static function handle_send_test_alert(): void {
		check_admin_referer( 'dragoncheckoutguard_send_test_alert' );

		if ( ! current_user_can( 'manage_options' ) ) {
			self::deny();
		}

		$back = self::list_state( map_deep( wp_unslash( array_intersect_key( $_POST, self::LIST_FIELDS ) ), 'sanitize_text_field' ) );

		$result = Alerts::send_test();

		self::redirect(
			$back,
			self::test_alert_notice( $result['delivered'], $result['recipients'] ),
			array(
				'tab'    => 'settings',
				'count'  => $result['delivered'],
				'failed' => max( 0, $result['recipients'] - $result['delivered'] ),
			)
		);
	}

	/**
	 * Which notice the test-alert action shows. Pure.
	 *
	 * @param int $delivered  Recipients `wp_mail()` accepted.
	 * @param int $recipients Recipients tried.
	 * @return string Notice code (see `Admin::notice_messages()`).
	 */
	public static function test_alert_notice( int $delivered, int $recipients ): string {
		$codes = array(
			'sent'          => 'test_alert_sent',
			'partial'       => 'test_alert_partial',
			'failed'        => 'test_alert_failed',
			'no_recipients' => 'test_alert_no_address',
		);

		return $codes[ Alerts::outcome( $delivered, $recipients ) ];
	}

	/**
	 * Which notice a completed settings save shows.
	 *
	 * A rotation always reports itself, even when a value was also clamped:
	 * its message is the only place that tells the admin to clear a
	 * full-page cache, without which the new token never reaches visitors
	 * and every report they send is rejected. The adjusted values ride along
	 * in the same message rather than replacing it.
	 *
	 * Pure, so the precedence is testable on its own.
	 *
	 * @param bool                  $rotated  Whether a new collector token was issued.
	 * @param array<string,string>  $adjusted Fields `Settings::validate()` coerced.
	 * @return string Notice code (see `Admin::notice_messages()`).
	 */
	public static function settings_notice( bool $rotated, array $adjusted ): string {
		if ( $rotated ) {
			return 'token_rotated';
		}

		return empty( $adjusted ) ? 'settings_saved' : 'settings_adjusted';
	}

	/**
	 * Save the SAQ A eligibility self-check.
	 *
	 * Each answer is checked against the option keys its own question
	 * defines, so only a value the form could have offered is ever stored:
	 * these end up on the evidence report, and a route is only as meaningful
	 * as the answers behind it.
	 */
	public static function handle_save_saq(): void {
		check_admin_referer( 'dragoncheckoutguard_save_saq' );

		if ( ! current_user_can( 'manage_options' ) ) {
			self::deny();
		}

		$back = self::list_state( map_deep( wp_unslash( array_intersect_key( $_POST, self::LIST_FIELDS ) ), 'sanitize_text_field' ) );

		$answers = array();

		foreach ( Saq_Guide::questions() as $key => $question ) {
			$value = isset( $_POST[ $key ] ) ? sanitize_key( wp_unslash( $_POST[ $key ] ) ) : '';

			// An unanswered or unrecognised question is stored blank rather
			// than defaulted: a default would put a route on the report that
			// nobody chose.
			$answers[ $key ] = isset( $question['options'][ $value ] ) ? $value : '';
		}

		$record = array(
			'answers'  => $answers,
			'saved_at' => current_time( 'mysql', true ),
			'user_id'  => get_current_user_id(),
		);

		// Not autoloaded: read on one admin tab and on the report, never on
		// a front-end request.
		update_option( Saq_Guide::OPTION, $record, false );

		// update_option() returns false both for a failed write and for a
		// value that was already identical, so the return value cannot tell
		// the two apart. Read it back instead and compare the answers we
		// meant to store.
		$stored = Saq_Guide::saved();

		if ( null === $stored || $stored['answers'] !== $answers ) {
			self::redirect( $back, 'saq_save_failed', array( 'tab' => 'saq' ) );
		}

		// Deliberately no event row: the option carries who answered and
		// when, which is the whole of the record, and an events table that
		// grew a type outside `Events::PRUNABLE_EVENTS` would keep every
		// revision of it for ever.
		self::redirect( $back, 'saq_saved', array( 'tab' => 'saq' ) );
	}

	/**
	 * Arm a full capture and send the admin to the page in their browser.
	 *
	 * The URL is resolved *before* the token is minted: `Scope::url_for()`
	 * returns null for `order_pay` (no order to pay for) and for every
	 * WooCommerce page when WooCommerce is inactive, and minting a
	 * single-use token we then can't use would burn it for nothing.
	 */
	public static function handle_arm_capture(): void {
		check_admin_referer( 'dragoncheckoutguard_arm_capture' );

		if ( ! current_user_can( 'manage_options' ) ) {
			self::deny();
		}

		$back = self::list_state( map_deep( wp_unslash( array_intersect_key( $_POST, self::LIST_FIELDS ) ), 'sanitize_text_field' ) );

		$page_key = self::allowed_page_key( isset( $_POST['page_key'] ) ? sanitize_text_field( wp_unslash( $_POST['page_key'] ) ) : '', Scope::enabled_keys() );

		if ( null === $page_key ) {
			self::redirect( $back, 'bad_page', array( 'tab' => 'pages' ) );
		}

		$url = Scope::url_for( $page_key );

		if ( ! is_string( $url ) || '' === $url ) {
			self::redirect( $back, 'no_url', array( 'tab' => 'pages' ) );
		}

		$token = Capture_Token::mint( 'admin', $page_key );

		wp_safe_redirect( add_query_arg( Capture_Token::REQUEST_PARAM, $token, $url ) );
		exit;
	}

	/**
	 * Queue an immediate scan.
	 *
	 * Scheduling a single cron event rather than calling `Scanner::run()`
	 * here keeps this request short: a scan loops back over every in-scope
	 * page and can outlive an admin request.
	 */
	public static function handle_scan_now(): void {
		check_admin_referer( 'dragoncheckoutguard_scan_now' );

		if ( ! current_user_can( 'manage_options' ) ) {
			self::deny();
		}

		$back = self::list_state( map_deep( wp_unslash( array_intersect_key( $_POST, self::LIST_FIELDS ) ), 'sanitize_text_field' ) );

		$already_queued = false !== wp_next_scheduled( Cron::RUN_SCAN_HOOK );
		$scheduled      = false;
		$queued_after   = false;

		if ( ! $already_queued ) {
			$scheduled = false !== wp_schedule_single_event( time(), Cron::RUN_SCAN_HOOK );

			// Two near-simultaneous submits both get past the check above,
			// core refuses the second, and the loser is handed the same
			// false a real failure gives. Ask the queue again before calling
			// it one: the winner's event is in it by now.
			$queued_after = ! $scheduled && false !== wp_next_scheduled( Cron::RUN_SCAN_HOOK );
		}

		$notice = self::scan_notice( $already_queued, $scheduled, $queued_after );

		// The queued time travels with the redirect so the progress poll can
		// recognise this scan finishing even if it never sees it running.
		self::redirect( $back, $notice, 'scan_not_queued' === $notice ? array() : array( 'queued' => time() ) );
	}

	/**
	 * Which notice the "Scan now" action shows.
	 *
	 * `wp_schedule_single_event()` returns false when scheduling fails as
	 * well as when an identical event is already queued, so the two have to
	 * be told apart before it is called: a failure reported as "already
	 * queued" leaves the admin waiting for a scan that is never going to
	 * run. The other direction matters too - a submit that lost a race to
	 * another one gets that same false, and reporting it as a broken
	 * WP-Cron sends the admin after a problem that is not there - so the
	 * queue is consulted again afterwards.
	 *
	 * Pure, so the four outcomes are testable on their own.
	 *
	 * @param bool $already_queued Whether the hook already had a scheduled event.
	 * @param bool $scheduled      Whether this request scheduled one.
	 * @param bool $queued_after   Whether the hook had one once the refusal came back.
	 * @return string Notice code (see `Admin::notice_messages()`).
	 */
	public static function scan_notice( bool $already_queued, bool $scheduled, bool $queued_after = false ): string {
		if ( $already_queued ) {
			return 'scan_already_queued';
		}

		if ( $scheduled ) {
			return 'scan_scheduled';
		}

		return $queued_after ? 'scan_already_queued' : 'scan_not_queued';
	}

	/**
	 * Download the script inventory as CSV: the 6.4.3 record of what runs
	 * on this site's payment pages and why each script is allowed to.
	 */
	public static function handle_export_inventory(): void {
		check_admin_referer( 'dragoncheckoutguard_export_inventory' );

		if ( ! current_user_can( 'manage_options' ) ) {
			self::deny();
		}

		$inventory = Export::inventory( true );
		$rows      = $inventory['rows'];
		$omitted   = max( 0, (int) $inventory['total'] - count( $rows ) );

		if ( ! empty( $inventory['truncated'] ) ) {
			$rows[] = Export::truncation_row( Export::INVENTORY_COLUMNS, $omitted );
		}

		self::send_csv(
			'inventory',
			Export::csv( $rows, Export::INVENTORY_COLUMNS ),
			! empty( $inventory['truncated'] ),
			count( $rows )
		);
	}

	/**
	 * Download the check record as CSV, or render the printable evidence
	 * report (`format=html`): the 11.6.1 record that the payment pages were
	 * checked, when, and what each check found.
	 */
	public static function handle_export_evidence(): void {
		check_admin_referer( 'dragoncheckoutguard_export_evidence' );

		if ( ! current_user_can( 'manage_options' ) ) {
			self::deny();
		}

		$format = isset( $_GET['format'] ) ? sanitize_key( wp_unslash( $_GET['format'] ) ) : 'csv';

		$evidence = Export::evidence();

		if ( 'html' === $format ) {
			self::send_report( $evidence );
		}

		$rows = $evidence['rows'];

		// The evidence walk stops at a ceiling rather than counting what is
		// behind it, so the row says "further rows" instead of a number it
		// would have to invent.
		if ( ! empty( $evidence['truncated'] ) ) {
			$rows[] = Export::truncation_row( Export::EVIDENCE_COLUMNS, 0 );
		}

		self::send_csv(
			'evidence',
			Export::csv( $rows, Export::EVIDENCE_COLUMNS ),
			! empty( $evidence['truncated'] ),
			count( $rows )
		);
	}

	/**
	 * Send a CSV export and stop.
	 *
	 * `nosniff` matters here: a browser that sniffed an inventory row's
	 * script src back into HTML would render content this plugin captured
	 * off a payment page.
	 *
	 * @param string $name      Fixed export name (`inventory`/`evidence`), never request input.
	 * @param string $body      The CSV, already neutralised cell by cell.
	 * @param bool   $truncated Whether the export stopped short of the full record.
	 * @param int    $rows      Rows the body was built from.
	 */
	private static function send_csv( string $name, string $body, bool $truncated = false, int $rows = 0 ): void {
		// An empty body for a record that has rows means the CSV could not
		// be built. Serving it as a 200 attachment hands the admin an empty
		// file that reads as "nothing runs on your payment pages", so the
		// download fails loudly instead.
		if ( ! self::csv_body_is_valid( $body, $rows ) ) {
			wp_die( esc_html__( 'The export could not be generated.', 'dragon-checkout-guard' ), '', array( 'response' => 500 ) );
		}

		nocache_headers();
		header( 'Content-Type: text/csv; charset=utf-8' );
		header( 'Content-Disposition: attachment; filename="checkout-guard-' . $name . '-' . gmdate( 'Y-m-d' ) . '.csv"' );
		header( 'X-Content-Type-Options: nosniff' );

		// Machine-readable counterpart to the truncation row in the file, so
		// a script fetching the export can tell without parsing it.
		if ( $truncated ) {
			header( 'X-Dragon-Checkout-Guard-Truncated: 1' );
		}

		// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- A CSV body, not markup: escaping it for HTML would corrupt the file. Every cell went through Csv::neutralise().
		echo $body;
		exit;
	}

	/**
	 * Whether a CSV body may be served for the row count it was built from.
	 *
	 * A record with rows must produce a body; a record with none still gets
	 * its header-only file, which is a true answer rather than a failure.
	 *
	 * @param string $body The CSV body.
	 * @param int    $rows Rows it was built from.
	 * @return bool
	 */
	public static function csv_body_is_valid( string $body, int $rows ): bool {
		return 0 === $rows || '' !== $body;
	}

	/**
	 * Render the printable evidence report and stop.
	 *
	 * @param array{rows:array<int,array<string,string>>,since:string,truncated:bool} $evidence The check record.
	 */
	private static function send_report( array $evidence ): void {
		$dragoncheckoutguard_report = array(
			'site'        => (string) get_bloginfo( 'name' ),
			// UTC, like every timestamp in the tables, so the document has
			// one time base and no cell has to be read against another.
			'generated'   => current_time( 'mysql', true ),
			'inventory'   => Export::inventory(),
			'evidence'    => $evidence,
			'headers'     => Export::header_baselines(),
			'outstanding' => Export::outstanding(),
			'days'        => Export::EVIDENCE_DAYS,
			'saq'         => self::saq_context(),
		);

		self::enqueue_report_styles();

		nocache_headers();
		header( 'Content-Type: text/html; charset=utf-8' );
		header( 'X-Content-Type-Options: nosniff' );

		require DRAGONCHECKOUTGUARD_PLUGIN_DIR . 'admin/views/report.php';
		exit;
	}

	/**
	 * Queue the printable report's stylesheet.
	 *
	 * Its own method so the report view can be rendered under test with the
	 * real enqueue behind it: `send_report()` ends in `exit`, and a view
	 * test that never reaches an enqueue would pass just as happily with no
	 * stylesheet at all.
	 */
	public static function enqueue_report_styles(): void {
		wp_enqueue_style(
			'dragoncheckoutguard-report',
			DRAGONCHECKOUTGUARD_PLUGIN_URL . 'admin/css/report.css',
			array(),
			DRAGONCHECKOUTGUARD_VERSION
		);
	}

	/**
	 * The saved self-check, resolved into the text the report prints, or
	 * null when nobody has answered it.
	 *
	 * Resolved here rather than in the view: the report is a printer, and
	 * an answer key or a bare user id is not something an assessor should
	 * be asked to decode.
	 *
	 * @return array{answers:array<int,array{key:string,question:string,answer:string}>,route:array<string,mixed>,saved_at:string,user:string}|null
	 */
	private static function saq_context(): ?array {
		$saved = Saq_Guide::saved();

		if ( null === $saved ) {
			return null;
		}

		$user = get_userdata( $saved['user_id'] );

		return array(
			'answers'  => Saq_Guide::answer_labels( $saved['answers'] ),
			'route'    => Saq_Guide::route( $saved['answers'] ),
			'saved_at' => $saved['saved_at'],
			// A deleted user still has to be attributable, so the id stands
			// in for a display name that no longer exists.
			'user'     => ( $user instanceof \WP_User && '' !== (string) $user->display_name )
				? (string) $user->display_name
				: sprintf(
					/* translators: %d: WordPress user id. */
					__( 'user #%d', 'dragon-checkout-guard' ),
					(int) $saved['user_id']
				),
		);
	}

	/**
	 * Scan-progress poll for the admin script.
	 */
	public static function handle_scan_progress(): void {
		check_ajax_referer( 'dragoncheckoutguard_scan_progress', 'nonce' );

		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( array( 'message' => __( 'Permission denied.', 'dragon-checkout-guard' ) ), 403 );
		}

		$progress = get_option( Scanner::PROGRESS_OPTION, array() );

		// When the scan this screen is waiting for was queued (a Unix time,
		// 0 when unknown), so a scan that finished before the first poll is
		// still recognised as finished.
		$since = isset( $_POST['since'] ) ? absint( wp_unslash( $_POST['since'] ) ) : 0;

		wp_send_json_success( self::progress_payload( is_array( $progress ) ? $progress : array(), get_option( Scanner::LAST_SCAN_OPTION, array() ), $since ) );
	}

	/**
	 * The scan-progress poll answer. Pure.
	 *
	 * A small site's whole scan can start and finish inside one poll
	 * interval, so "not running" alone cannot tell a scan that has not
	 * started from one that has already finished. `finishedSince` settles
	 * it: true when the last scan summary was finished at or after `$since`,
	 * the moment the scan being waited for was queued.
	 *
	 * @param array<string,mixed> $progress Scan-progress option.
	 * @param mixed               $summary  Last-scan summary option.
	 * @param int                 $since    Unix time the scan was queued, or 0.
	 * @return array<string,mixed>
	 */
	public static function progress_payload( array $progress, $summary, int $since ): array {
		$current  = (string) ( $progress['current'] ?? '' );
		$label    = '' === $current ? '' : Admin::page_label( $current );
		$total    = (int) ( $progress['total'] ?? 0 );
		$done     = (int) ( $progress['done'] ?? 0 );
		$finished = is_array( $summary ) ? (string) ( $summary['finished'] ?? '' ) : '';
		$ended_at = '' !== $finished ? strtotime( $finished . ' UTC' ) : false;

		return array(
			'running'       => ! empty( $progress['running'] ),
			'total'         => $total,
			'done'          => $done,
			'current'       => $current,
			'currentLabel'  => $label,
			'message'       => self::progress_message( $label, $done, $total ),
			'updated'       => (string) ( $progress['updated'] ?? '' ),
			'finishedSince' => $since > 0 && false !== $ended_at && $ended_at >= $since,
		);
	}

	/**
	 * The progress line the admin script shows while a scan runs, built
	 * here so the whole sentence is translated as one string.
	 *
	 * @param string $label Label of the page being scanned, or ''.
	 * @param int    $done  Pages finished.
	 * @param int    $total Pages in the run, or 0 when not known yet.
	 * @return string
	 */
	public static function progress_message( string $label, int $done, int $total ): string {
		if ( $total > 0 && '' !== $label ) {
			return sprintf(
				/* translators: 1: name of the page being scanned, e.g. "Checkout", 2: pages finished, 3: pages in the scan. */
				__( 'Scanning %1$s… (%2$s of %3$s)', 'dragon-checkout-guard' ),
				$label,
				number_format_i18n( $done ),
				number_format_i18n( $total )
			);
		}

		if ( $total > 0 ) {
			return sprintf(
				/* translators: 1: pages finished, 2: pages in the scan. */
				__( 'Scanning… (%1$s of %2$s)', 'dragon-checkout-guard' ),
				number_format_i18n( $done ),
				number_format_i18n( $total )
			);
		}

		if ( '' !== $label ) {
			return sprintf(
				/* translators: %s: name of the page being scanned, e.g. "Checkout". */
				__( 'Scanning %s…', 'dragon-checkout-guard' ),
				$label
			);
		}

		return __( 'Scanning…', 'dragon-checkout-guard' );
	}

	/**
	 * Stop a request whose user lacks `manage_options`.
	 */
	private static function deny(): void {
		wp_die( esc_html__( 'You do not have permission to do that.', 'dragon-checkout-guard' ) );
	}

	/**
	 * Redirect back to the admin screen with a notice code, preserving the
	 * list filters the form carried.
	 *
	 * @param array<string,string|int> $back   The list state the form carried (see `list_state()`).
	 * @param string                   $notice Notice code (see `Admin::notice_messages()`).
	 * @param array<string,string|int> $args   Extra query args; `tab` and `status` override the posted ones.
	 */
	private static function redirect( array $back, string $notice, array $args = array() ): void {
		$query = array_merge( $back, $args, array( 'notice' => $notice ) );

		wp_safe_redirect( Admin::url( $query ) );
		exit;
	}

	/**
	 * The list state (tab, filter, search, page) the submitting form carried,
	 * so an action returns the admin to the view they acted from. Pure apart
	 * from the tab list.
	 *
	 * @param array<string,mixed> $posted The posted `LIST_FIELDS`, unslashed and sanitized.
	 * @return array<string,string|int>
	 */
	private static function list_state( array $posted ): array {
		$state = array( 'tab' => 'inventory' );

		if ( isset( $posted['tab'] ) ) {
			$tab = sanitize_key( $posted['tab'] );

			if ( isset( Admin::tabs()[ $tab ] ) ) {
				$state['tab'] = $tab;
			}
		}

		if ( isset( $posted['status'] ) ) {
			$status = sanitize_key( $posted['status'] );

			if ( in_array( $status, array( 'new', 'authorised', 'ignored', 'changed', 'browser' ), true ) ) {
				$state['status'] = $status;
			}
		}

		if ( isset( $posted['s'] ) && is_string( $posted['s'] ) && '' !== $posted['s'] ) {
			$state['s'] = $posted['s'];
		}

		if ( isset( $posted['paged'] ) ) {
			$paged = absint( $posted['paged'] );

			if ( $paged > 1 ) {
				$state['paged'] = $paged;
			}
		}

		return $state;
	}

	/**
	 * Every id a submission carried: the bulk `ids[]` list, or the single
	 * `id` of a row form. Pure.
	 *
	 * @param array<mixed,mixed> $bulk   The posted `ids` list, each item already through `absint()`.
	 * @param int                $single The posted single `id`, or 0.
	 * @return array<int,int>
	 */
	private static function ids( array $bulk, int $single ): array {
		$ids = array();

		foreach ( $bulk as $id ) {
			if ( is_int( $id ) && $id > 0 ) {
				$ids[] = $id;
			}
		}

		if ( $single > 0 ) {
			$ids[] = $single;
		}

		return array_values( array_unique( $ids ) );
	}

	/**
	 * The authorisation fields a form posted, or false when the review date
	 * was given and is not a real `Y-m-d` date. Pure.
	 *
	 * An empty date is fine and stays empty - the store defaults it to
	 * +12 months. A typed one that is malformed (or a calendar impossibility
	 * like `2026-02-30`, which passes the pattern but no MySQL `datetime`
	 * column) is refused rather than silently swapped for the default.
	 *
	 * @param array<string,string> $fields The posted fields, unslashed and sanitized.
	 * @return array<string,string>|false
	 */
	private static function authorise_fields( array $fields ) {
		$review_due_at = (string) ( $fields['review_due_at'] ?? '' );

		if ( '' !== $review_due_at ) {
			if ( 1 !== preg_match( '/^(\d{4})-(\d{2})-(\d{2})$/', $review_due_at, $parts ) ) {
				return false;
			}

			if ( ! checkdate( (int) $parts[2], (int) $parts[3], (int) $parts[1] ) ) {
				return false;
			}
		}

		return $fields;
	}

	/**
	 * A posted `page_key`, validated against an allowlist. Pure.
	 *
	 * `sanitize_key()` is deliberately not used on the read: a custom page
	 * key looks like `custom:<sha1>` and would lose its colon. The allowlist
	 * check is what makes the value safe.
	 *
	 * @param string               $page_key The posted key, unslashed and sanitized.
	 * @param array<string,string> $allowed  Allowed page keys (key => label).
	 * @return string|null
	 */
	private static function allowed_page_key( string $page_key, array $allowed ): ?string {
		return isset( $allowed[ $page_key ] ) ? $page_key : null;
	}

	/**
	 * Split a posted textarea into its values: one per line or comma,
	 * trimmed, blanks dropped.
	 *
	 * The textarea is read with `wp_strip_all_tags()`, deliberately not
	 * `sanitize_textarea_field()`, which removes percent-encoded octets: a
	 * custom payment-page path typed as `/caisse-s%C3%A9curis%C3%A9e` would
	 * arrive as `/caisse-scurise`, a path the site does not serve, and every
	 * scan of that page would 404.
	 * Control characters go here, and each field is then held to its own
	 * allowlist - `Settings::CUSTOM_PATH_PATTERN` for a path,
	 * `sanitize_key()` for a query-parameter name - both of which accept
	 * only ASCII, so nothing else can survive either.
	 *
	 * Pure, so the one place a posted path keeps its encoding is testable
	 * without a request.
	 *
	 * @param string $raw          Raw textarea value.
	 * @param bool   $split_commas Whether a comma also separates values. Off
	 *                             for custom paths, where a comma is a legal
	 *                             path character.
	 * @return array<int,string>
	 */
	public static function lines( string $raw, bool $split_commas = true ): array {
		$lines = preg_split( $split_commas ? '/[\r\n,]+/' : '/[\r\n]+/', preg_replace( '/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/', '', $raw ) ?? $raw );

		if ( ! is_array( $lines ) ) {
			return array();
		}

		$clean = array();

		foreach ( $lines as $line ) {
			$line = trim( $line );

			if ( '' !== $line ) {
				$clean[] = $line;
			}
		}

		return $clean;
	}
}
