<?php
/**
 * Defensive Dragon Activity Log feed: no hard dependency on that plugin.
 *
 * @package DragonCheckoutGuard
 */

namespace DragonCheckoutGuard;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Emits activity events when Dragon Activity Log is present and active.
 * Pattern copied from `dragon-redirect-manager/includes/class-activity-log.php`.
 */
final class Activity_Log {

	/**
	 * Event codes that get severity 2. Everything else this bridge emits
	 * gets severity 1: `script.changed` and `collector.tripped` are the two
	 * codes that represent unexpected drift/abuse rather than a deliberate
	 * admin action (`authorised`/`revoked`) or routine baseline tracking
	 * (`headers.changed`).
	 */
	const ELEVATED_SEVERITY_CODES = array( 'script.changed', 'collector.tripped' );

	/**
	 * Record an activity event, silently doing nothing if Activity Log is absent.
	 *
	 * @param string               $code Event code: script.authorised, script.revoked,
	 *                                   script.changed, headers.changed, or collector.tripped.
	 * @param array<string,mixed>  $data Context. Recognised keys: `id` (script id),
	 *                                   `name` (display name for the object), plus any
	 *                                   other event-specific detail (stored as `context`).
	 * @return void
	 */
	public static function record( string $code, array $data = array() ): void {
		if ( ! class_exists( '\DragonActivityLog\Plugin' ) || ! method_exists( '\DragonActivityLog\Plugin', 'get_instance' ) ) {
			return; // Checkout Guard works fully; there is just no audit row.
		}

		$logger = \DragonActivityLog\Plugin::get_instance()->logger();
		if ( ! is_object( $logger ) || ! method_exists( $logger, 'record' ) ) {
			return;
		}

		$event = array(
			'event_code'  => $code,
			'object_type' => 'checkout_script',
			'object_id'   => (int) ( $data['id'] ?? 0 ),
			'object_name' => (string) ( $data['name'] ?? '' ),
			'severity'    => self::severity( $code ),
			'message'     => self::message( $code, $data ),
			'context'     => $data,
		);

		$logger->record( $event );
	}

	/**
	 * Severity for an event code: 2 for `script.changed`/`collector.tripped`, else 1.
	 *
	 * @param string $code Event code.
	 * @return int
	 */
	private static function severity( string $code ): int {
		return in_array( $code, self::ELEVATED_SEVERITY_CODES, true ) ? 2 : 1;
	}

	/**
	 * Build a short human message for the given event code.
	 *
	 * @param string               $code Event code.
	 * @param array<string,mixed>  $data Context: name, page_key.
	 * @return string
	 */
	private static function message( string $code, array $data ): string {
		$name = (string) ( $data['name'] ?? '' );

		switch ( $code ) {
			case 'script.authorised':
				$message = '' !== $name
					/* translators: %s: script display name. */
					? sprintf( __( 'Checkout script authorised: %s', 'dragon-checkout-guard' ), $name )
					: __( 'Checkout script authorised', 'dragon-checkout-guard' );
				break;
			case 'script.revoked':
				$message = '' !== $name
					/* translators: %s: script display name. */
					? sprintf( __( 'Checkout script authorisation revoked: %s', 'dragon-checkout-guard' ), $name )
					: __( 'Checkout script authorisation revoked', 'dragon-checkout-guard' );
				break;
			case 'script.changed':
				$message = '' !== $name
					/* translators: %s: script display name. */
					? sprintf( __( 'Checkout script content changed: %s', 'dragon-checkout-guard' ), $name )
					: __( 'Checkout script content changed', 'dragon-checkout-guard' );
				break;
			case 'headers.changed':
				$page    = (string) ( $data['page_key'] ?? '' );
				$message = '' !== $page
					/* translators: %s: payment page label. */
					? sprintf( __( 'Security headers changed: %s', 'dragon-checkout-guard' ), Admin::page_label( $page ) )
					: __( 'Security headers changed', 'dragon-checkout-guard' );
				break;
			case 'collector.tripped':
				$message = __( 'Checkout script collector ingestion circuit breaker tripped', 'dragon-checkout-guard' );
				break;
			default:
				$message = $code;
				break;
		}

		return mb_substr( $message, 0, 255 );
	}
}
