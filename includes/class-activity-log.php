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
					? sprintf( 'Checkout script authorised: %s', $name )
					: 'Checkout script authorised';
				break;
			case 'script.revoked':
				$message = '' !== $name
					? sprintf( 'Checkout script authorisation revoked: %s', $name )
					: 'Checkout script authorisation revoked';
				break;
			case 'script.changed':
				$message = '' !== $name
					? sprintf( 'Checkout script content changed: %s', $name )
					: 'Checkout script content changed';
				break;
			case 'headers.changed':
				$page    = (string) ( $data['page_key'] ?? '' );
				$message = '' !== $page
					? sprintf( 'Security headers changed: %s', $page )
					: 'Security headers changed';
				break;
			case 'collector.tripped':
				$message = 'Checkout script collector ingestion circuit breaker tripped';
				break;
			default:
				$message = $code;
				break;
		}

		return mb_substr( $message, 0, 255 );
	}
}
