<?php
/**
 * Plugin settings: defaults, sanitization, and storage.
 *
 * @package DragonCheckoutGuard
 */

namespace DragonCheckoutGuard;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * `sanitize()` is kept pure (no WordPress calls beyond the handful of core
 * helpers stubbed for tests) so it can be unit tested without a database.
 * `get()`/`all()`/`save()` are the WordPress-glue entry points.
 */
class Settings {

	/**
	 * Option holding the settings array.
	 */
	const OPTION = 'dragoncheckoutguard_settings';

	/**
	 * Separate flat option `uninstall.php` reads directly, mirrored from the
	 * `delete_data_on_uninstall` settings key on every save.
	 */
	const DELETE_ON_UNINSTALL_OPTION = 'dragoncheckoutguard_delete_data_on_uninstall';

	/**
	 * Maximum number of custom paths retained.
	 */
	const MAX_CUSTOM_PATHS = 50;

	/**
	 * Maximum length of a single custom path.
	 */
	const MAX_PATH_LENGTH = 255;

	/**
	 * Maximum number of alert recipients retained.
	 */
	const MAX_ALERT_EMAILS = 20;

	/**
	 * What a custom path may contain: a leading `/` followed only by the
	 * characters RFC 3986 allows in a path (unreserved, sub-delims, `:`,
	 * `@`, `%` for percent-encoding and `/` for segments). Anything else -
	 * a space, a quote, a control character - is not a path this site can
	 * ever serve, so keeping it would put a page in scope that is never
	 * matched while the admin believes it is covered.
	 */
	const CUSTOM_PATH_PATTERN = '#^/[A-Za-z0-9._~!$&\'()*+,;=:@%/-]*$#';

	/**
	 * Prefix of the per-user transient holding a refused settings submit, so
	 * the form can be re-rendered with what the admin actually typed instead
	 * of silently reverting to the stored option.
	 */
	const DRAFT_TRANSIENT_PREFIX = 'dragoncheckoutguard_settings_draft_';

	/**
	 * Prefix of the per-user transient holding the values a refused submit
	 * could not accept, so the notice can quote them instead of sending
	 * typed input through the redirect URL.
	 */
	const REJECTED_TRANSIENT_PREFIX = 'dragoncheckoutguard_settings_rejected_';

	/**
	 * How much of a refused value a notice quotes.
	 */
	const MAX_QUOTED_LENGTH = 100;

	/**
	 * How long a refused submit is held, in seconds. Long enough to survive
	 * the redirect and the admin fixing the value, short enough that a draft
	 * never resurfaces in some later visit to the screen.
	 */
	const DRAFT_TTL = 300;

	/**
	 * Default settings.
	 *
	 * @return array<string,mixed>
	 */
	public static function defaults(): array {
		return array(
			'scope_checkout'           => true,
			'scope_order_pay'          => true,
			'scope_add_payment_method' => true,
			'scope_cart'               => false,
			'custom_paths'             => array(),
			'collector_enabled'        => true,
			'passive_interval'         => 10,
			'event_retention_days'     => 365,
			'redacted_params'          => array( 'key', 'token', 'sig', 'signature', 'id', 'account', 'client_id', 'api_key', 'auth', 'session' ),
			'delete_data_on_uninstall' => false,
			'alerts_enabled'           => true,
			'alert_emails'             => array(),
		);
	}

	/**
	 * The stored settings, merged over defaults so a missing/partial option
	 * (fresh install, or a key added by a later version) still resolves.
	 *
	 * @return array<string,mixed>
	 */
	public static function all(): array {
		$stored = get_option( self::OPTION, array() );
		if ( ! is_array( $stored ) ) {
			$stored = array();
		}

		return array_merge( self::defaults(), $stored );
	}

	/**
	 * A single setting value.
	 *
	 * @param string $key Setting key.
	 * @return mixed
	 */
	public static function get( string $key ) {
		$all = self::all();

		return $all[ $key ] ?? null;
	}

	/**
	 * Query param names redacted for display (`Url_Normaliser::display()`),
	 * filterable so an add-on can extend the list beyond the admin-set
	 * one without editing settings storage.
	 *
	 * @return array<string>
	 */
	public static function redacted_params(): array {
		return (array) apply_filters( 'dragoncheckoutguard_redacted_params', (array) self::get( 'redacted_params' ) );
	}

	/**
	 * Sanitize a raw (e.g. `$_POST`) settings array into a clean array with
	 * only known keys, coerced types, and clamped ranges.
	 *
	 * Pure: takes the raw array, returns the clean one. No option reads or
	 * writes here.
	 *
	 * @param array<string,mixed> $raw Raw input.
	 * @return array<string,mixed>
	 */
	public static function sanitize( array $raw ): array {
		$defaults = self::defaults();

		$clean = array(
			'scope_checkout'           => ! empty( $raw['scope_checkout'] ),
			'scope_order_pay'          => ! empty( $raw['scope_order_pay'] ),
			'scope_add_payment_method' => ! empty( $raw['scope_add_payment_method'] ),
			'scope_cart'               => ! empty( $raw['scope_cart'] ),
			'collector_enabled'        => ! empty( $raw['collector_enabled'] ),
			'delete_data_on_uninstall' => ! empty( $raw['delete_data_on_uninstall'] ),
			'alerts_enabled'           => ! empty( $raw['alerts_enabled'] ),
		);

		$clean['custom_paths'] = self::sanitize_custom_paths( $raw['custom_paths'] ?? array() );
		$clean['alert_emails'] = self::sanitize_alert_emails( $raw['alert_emails'] ?? array() );

		$interval                  = isset( $raw['passive_interval'] ) ? (int) $raw['passive_interval'] : (int) $defaults['passive_interval'];
		$clean['passive_interval'] = max( 1, min( 1440, $interval ) );

		$retention                     = isset( $raw['event_retention_days'] ) ? (int) $raw['event_retention_days'] : (int) $defaults['event_retention_days'];
		$clean['event_retention_days'] = max( 30, min( 3650, $retention ) );

		$clean['redacted_params'] = self::sanitize_redacted_params( $raw['redacted_params'] ?? $defaults['redacted_params'] );

		return $clean;
	}

	/**
	 * Sanitize a raw settings array and report what that cost: which values
	 * were coerced into their allowed range, and which were refused
	 * outright.
	 *
	 * `sanitize()` is deliberately silent - it always returns something
	 * storable - which means a typed value can be changed or dropped with
	 * nothing on screen to say so. The admin screens need to be able to
	 * tell the difference, so this wraps it and answers three questions:
	 * the clean array to store, the fields that were adjusted, and the
	 * fields that must not be stored at all.
	 *
	 * `adjusted` and `rejected` are field => reason code; the first failure
	 * for a field wins, since one reason per field is what a notice can
	 * usefully say. `rejected_values` carries the offending entry as it was
	 * typed, so the notice can quote it: the textarea holds up to fifty
	 * lines, and naming the field alone leaves the admin reading all of
	 * them to find the one at fault.
	 *
	 * @param array<string,mixed> $raw Raw input.
	 * @return array{clean:array<string,mixed>,adjusted:array<string,string>,rejected:array<string,string>,rejected_values:array<string,string>}
	 */
	public static function validate( array $raw ): array {
		$clean           = self::sanitize( $raw );
		$adjusted        = array();
		$rejected        = array();
		$rejected_values = array();

		if ( isset( $raw['passive_interval'] ) && (int) $raw['passive_interval'] !== (int) $clean['passive_interval'] ) {
			$adjusted['passive_interval'] = 'clamped';
		}

		if ( isset( $raw['event_retention_days'] ) && (int) $raw['event_retention_days'] !== (int) $clean['event_retention_days'] ) {
			$adjusted['event_retention_days'] = 'clamped';
		}

		$paths_refusal = self::custom_paths_refusal( $raw['custom_paths'] ?? array() );

		if ( null !== $paths_refusal ) {
			$rejected['custom_paths']        = $paths_refusal['reason'];
			$rejected_values['custom_paths'] = $paths_refusal['value'];
		} elseif ( self::custom_paths_were_normalised( $raw['custom_paths'] ?? array(), $clean['custom_paths'] ) ) {
			$adjusted['custom_paths'] = 'normalised';
		}

		$email_refusal = self::alert_emails_refusal( $raw['alert_emails'] ?? array() );

		if ( null !== $email_refusal ) {
			$rejected['alert_emails']        = 'invalid_email';
			$rejected_values['alert_emails'] = $email_refusal;
		} elseif ( self::alert_emails_were_capped( $raw['alert_emails'] ?? array() ) ) {
			$adjusted['alert_emails'] = 'clamped';
		}

		return array(
			'clean'           => $clean,
			'adjusted'        => $adjusted,
			'rejected'        => $rejected,
			'rejected_values' => $rejected_values,
		);
	}

	/**
	 * Hold the values a refused submit could not accept, so the notice can
	 * quote them back.
	 *
	 * Kept in the same per-user transient shape as the draft rather than
	 * sent through the redirect URL: the value is whatever was typed into
	 * the form, and nothing typed into a form belongs in a query string
	 * that ends up in a server log, a Referer header and a browser history.
	 *
	 * @param array<string,string> $values  Field => the offending entry as typed.
	 * @param int                  $user_id Acting user id.
	 * @return bool False if there is no user to key it to, or it could not be written.
	 */
	public static function stash_rejected( array $values, int $user_id ): bool {
		if ( $user_id < 1 || array() === $values ) {
			return false;
		}

		// Only ever quoted back in a notice, so nothing longer is kept.
		$values = array_map(
			static fn( $value ) => is_string( $value ) ? mb_substr( $value, 0, self::MAX_QUOTED_LENGTH ) : $value,
			$values
		);

		return (bool) set_transient( self::REJECTED_TRANSIENT_PREFIX . $user_id, $values, self::DRAFT_TTL );
	}

	/**
	 * Read this user's refused values and clear them, so they are shown
	 * once and never resurface on a later visit to the screen.
	 *
	 * @param int $user_id Acting user id.
	 * @return array<string,string>|null
	 */
	public static function take_rejected( int $user_id ): ?array {
		if ( $user_id < 1 ) {
			return null;
		}

		$key    = self::REJECTED_TRANSIENT_PREFIX . $user_id;
		$values = get_transient( $key );

		if ( ! is_array( $values ) || array() === $values ) {
			return null;
		}

		delete_transient( $key );

		$clean = array();

		foreach ( $values as $field => $value ) {
			if ( is_string( $field ) && is_string( $value ) ) {
				// Capped on the way out as well as in: this is stored input
				// about to be rendered into a notice, and a 255-character
				// path would bury the sentence around it.
				$clean[ $field ] = mb_substr( self::strip_control_chars( $value ), 0, self::MAX_QUOTED_LENGTH );
			}
		}

		return array() === $clean ? null : $clean;
	}

	/**
	 * Hold a refused submit for this user, so the form can show it again.
	 *
	 * @param array<string,mixed> $raw     Raw posted settings.
	 * @param int                 $user_id Acting user id.
	 * @return bool False if there is no user to key it to, or the transient could not be written.
	 */
	public static function stash_draft( array $raw, int $user_id ): bool {
		if ( $user_id < 1 ) {
			return false;
		}

		return (bool) set_transient( self::DRAFT_TRANSIENT_PREFIX . $user_id, self::sanitize_draft( $raw ), self::DRAFT_TTL );
	}

	/**
	 * Read this user's refused submit and clear it, so it is shown once and
	 * never resurfaces on a later visit to the screen.
	 *
	 * Re-sanitized on the way out as well as in: what comes back is stored
	 * input, and it is about to be rendered into form fields.
	 *
	 * @param int $user_id Acting user id.
	 * @return array<string,mixed>|null
	 */
	public static function take_draft( int $user_id ): ?array {
		if ( $user_id < 1 ) {
			return null;
		}

		$key   = self::DRAFT_TRANSIENT_PREFIX . $user_id;
		$draft = get_transient( $key );

		if ( ! is_array( $draft ) || empty( $draft ) ) {
			return null;
		}

		delete_transient( $key );

		return self::sanitize_draft( $draft );
	}

	/**
	 * Clean a raw submit down to the known keys, coerced to the types the
	 * form renders: booleans for the checkboxes, ints for the two numbers,
	 * and lists of plain-text lines for the two textareas.
	 *
	 * Deliberately not `sanitize()`: the point of a draft is to show the
	 * value that was refused, so nothing is clamped or dropped here.
	 *
	 * @param array<string,mixed> $raw Raw posted settings.
	 * @return array<string,mixed>
	 */
	private static function sanitize_draft( array $raw ): array {
		$draft = array();

		foreach ( array( 'scope_checkout', 'scope_order_pay', 'scope_add_payment_method', 'scope_cart', 'collector_enabled', 'delete_data_on_uninstall', 'alerts_enabled' ) as $key ) {
			if ( array_key_exists( $key, $raw ) ) {
				$draft[ $key ] = ! empty( $raw[ $key ] );
			}
		}

		foreach ( array( 'passive_interval', 'event_retention_days' ) as $key ) {
			if ( isset( $raw[ $key ] ) ) {
				$draft[ $key ] = absint( $raw[ $key ] );
			}
		}

		foreach ( array( 'custom_paths', 'redacted_params', 'alert_emails' ) as $key ) {
			if ( ! isset( $raw[ $key ] ) || ! is_array( $raw[ $key ] ) ) {
				continue;
			}

			$lines = array();

			foreach ( $raw[ $key ] as $line ) {
				if ( ! is_string( $line ) ) {
					continue;
				}

				// Control characters only, for the same reason as
				// `sanitize_custom_paths()`: the draft is re-rendered into
				// the form the admin is about to correct and save, so a
				// percent-encoded path must come back as they typed it.
				$line = trim( self::strip_control_chars( $line ) );

				if ( '' !== $line ) {
					$lines[] = substr( $line, 0, self::MAX_PATH_LENGTH );
				}

				if ( count( $lines ) >= self::MAX_CUSTOM_PATHS ) {
					break;
				}
			}

			$draft[ $key ] = $lines;
		}

		return $draft;
	}

	/**
	 * Which entry of a custom-path list cannot be stored and why, or null
	 * if every one of them can.
	 *
	 * Checked against the **raw** entries, not `sanitize()`'s output: the
	 * sanitizer reduces a pasted URL to its path, which destroys the host
	 * before it can be compared - so an off-site URL would otherwise be
	 * stored as this site's own path under the same name.
	 *
	 * @param mixed $raw_paths Raw `custom_paths` input.
	 * @return array{reason:string,value:string}|null The first entry that cannot be
	 *         stored, with the reason (`off_site` or `invalid_path`) and the entry as
	 *         typed, or null when every entry can be.
	 */
	private static function custom_paths_refusal( $raw_paths ): ?array {
		if ( ! is_array( $raw_paths ) ) {
			return null;
		}

		$home_host = self::home_host();

		foreach ( $raw_paths as $raw_path ) {
			if ( ! is_string( $raw_path ) || '' === trim( $raw_path ) ) {
				continue;
			}

			$raw_path = trim( $raw_path );
			$host     = wp_parse_url( $raw_path, PHP_URL_HOST );

			if ( is_string( $host ) && '' !== $host && strtolower( $host ) !== $home_host ) {
				return array(
					'reason' => 'off_site',
					'value'  => $raw_path,
				);
			}

			$path = wp_parse_url( $raw_path, PHP_URL_PATH );

			if ( ! is_string( $path ) || '' === $path ) {
				return array(
					'reason' => 'invalid_path',
					'value'  => $raw_path,
				);
			}

			if ( '/' !== $path[0] ) {
				$path = '/' . $path;
			}

			if ( 1 !== preg_match( self::CUSTOM_PATH_PATTERN, $path ) ) {
				return array(
					'reason' => 'invalid_path',
					'value'  => $raw_path,
				);
			}
		}

		return null;
	}

	/**
	 * Whether the stored paths differ from what was typed - a pasted URL
	 * reduced to its path, a missing leading slash added, an over-long path
	 * truncated, a duplicate dropped. Accepted, but worth saying so.
	 *
	 * @param mixed             $raw_paths   Raw `custom_paths` input.
	 * @param array<int,string> $clean_paths Sanitized paths.
	 * @return bool
	 */
	private static function custom_paths_were_normalised( $raw_paths, array $clean_paths ): bool {
		if ( ! is_array( $raw_paths ) ) {
			return false;
		}

		$typed = array();

		foreach ( $raw_paths as $raw_path ) {
			if ( is_string( $raw_path ) && '' !== trim( $raw_path ) ) {
				$typed[] = trim( $raw_path );
			}
		}

		return $typed !== $clean_paths;
	}

	/**
	 * A value with C0 control characters and DEL removed, and nothing else
	 * touched.
	 *
	 * @param string $value Value to clean.
	 * @return string
	 */
	private static function strip_control_chars( string $value ): string {
		return preg_replace( '/[\x00-\x1F\x7F]/', '', $value ) ?? '';
	}

	/**
	 * This site's own lower-cased home host.
	 *
	 * @return string
	 */
	private static function home_host(): string {
		$host = wp_parse_url( home_url( '/' ), PHP_URL_HOST );

		return is_string( $host ) ? strtolower( $host ) : '';
	}

	/**
	 * Clean a list of custom checkout-like paths.
	 *
	 * Each entry is run through `wp_parse_url()` so a full URL pasted by
	 * mistake is reduced to its path component; anything that doesn't yield
	 * a non-empty path (query strings, fragments, non-strings) is dropped.
	 * Surviving paths are forced to start with `/`, capped at 255 chars, and
	 * the list capped at 50 entries.
	 *
	 * Deliberately not `sanitize_text_field()`, which removes
	 * percent-encoded octets: it stored `/caisse-s%C3%A9curis%C3%A9e` as
	 * `/caisse-scurise`, a path the site does not serve, so every scan of
	 * that page 404s. `CUSTOM_PATH_PATTERN` is the allowlist instead - it
	 * admits only the ASCII characters RFC 3986 allows in a path, and
	 * `wp_parse_url()` has already replaced any control character above.
	 *
	 * @param mixed $raw_paths Raw `custom_paths` input.
	 * @return array<int,string>
	 */
	private static function sanitize_custom_paths( $raw_paths ): array {
		if ( ! is_array( $raw_paths ) ) {
			return array();
		}

		$clean = array();

		foreach ( $raw_paths as $raw_path ) {
			if ( ! is_string( $raw_path ) || '' === trim( $raw_path ) ) {
				continue;
			}

			$path = wp_parse_url( $raw_path, PHP_URL_PATH );
			if ( ! is_string( $path ) || '' === $path ) {
				continue; // Not a path (e.g. a bare query string or fragment).
			}

			if ( '/' !== $path[0] ) {
				$path = '/' . $path;
			}

			if ( strlen( $path ) > self::MAX_PATH_LENGTH ) {
				$path = substr( $path, 0, self::MAX_PATH_LENGTH );
			}

			// The truncation above can cut a percent-escape in half, which
			// the pattern then refuses - the same answer it gives any other
			// path this site could never serve.
			if ( 1 !== preg_match( self::CUSTOM_PATH_PATTERN, $path ) ) {
				continue;
			}

			$clean[] = $path;

			if ( count( $clean ) >= self::MAX_CUSTOM_PATHS ) {
				break;
			}
		}

		return array_values( array_unique( $clean ) );
	}

	/**
	 * The first alert recipient that is not an email address, as typed, or
	 * null when every entry is one.
	 *
	 * @param mixed $raw_emails Raw `alert_emails` input.
	 * @return string|null
	 */
	private static function alert_emails_refusal( $raw_emails ): ?string {
		if ( ! is_array( $raw_emails ) ) {
			return null;
		}

		foreach ( $raw_emails as $raw_email ) {
			if ( ! is_string( $raw_email ) ) {
				continue;
			}

			$raw_email = trim( $raw_email );

			if ( '' !== $raw_email && ! is_email( $raw_email ) ) {
				return $raw_email;
			}
		}

		return null;
	}

	/**
	 * Whether more recipients were typed than are kept.
	 *
	 * @param mixed $raw_emails Raw `alert_emails` input.
	 * @return bool
	 */
	private static function alert_emails_were_capped( $raw_emails ): bool {
		if ( ! is_array( $raw_emails ) ) {
			return false;
		}

		$typed = array();

		foreach ( $raw_emails as $raw_email ) {
			if ( is_string( $raw_email ) && '' !== trim( $raw_email ) ) {
				$typed[ strtolower( trim( $raw_email ) ) ] = true;
			}
		}

		return count( $typed ) > self::MAX_ALERT_EMAILS;
	}

	/**
	 * Clean the list of alert recipients: valid addresses only, without
	 * duplicates, capped at `MAX_ALERT_EMAILS`. An empty list means the
	 * site admin email (see `Alerts::recipients()`).
	 *
	 * @param mixed $raw_emails Raw `alert_emails` input.
	 * @return array<int,string>
	 */
	private static function sanitize_alert_emails( $raw_emails ): array {
		if ( ! is_array( $raw_emails ) ) {
			return array();
		}

		$clean = array();

		foreach ( $raw_emails as $raw_email ) {
			if ( ! is_string( $raw_email ) ) {
				continue;
			}

			$email = sanitize_email( trim( $raw_email ) );

			if ( '' === $email || ! is_email( $email ) || isset( $clean[ strtolower( $email ) ] ) ) {
				continue;
			}

			$clean[ strtolower( $email ) ] = $email;

			if ( count( $clean ) >= self::MAX_ALERT_EMAILS ) {
				break;
			}
		}

		return array_values( $clean );
	}

	/**
	 * Clean the list of query-param names redacted from stored URLs.
	 *
	 * @param mixed $raw_params Raw `redacted_params` input.
	 * @return array<int,string>
	 */
	private static function sanitize_redacted_params( $raw_params ): array {
		if ( ! is_array( $raw_params ) || empty( $raw_params ) ) {
			return self::defaults()['redacted_params'];
		}

		$clean = array();
		foreach ( $raw_params as $param ) {
			if ( ! is_string( $param ) ) {
				continue;
			}

			$param = sanitize_key( $param );
			if ( '' !== $param ) {
				$clean[] = $param;
			}
		}

		return $clean ? array_values( array_unique( $clean ) ) : self::defaults()['redacted_params'];
	}

	/**
	 * Persist an already-sanitized settings array.
	 *
	 * Also mirrors `delete_data_on_uninstall` into its own flat option, since
	 * `uninstall.php` runs with a minimal WordPress load and reads that
	 * option directly rather than unpacking the settings array.
	 *
	 * Both writes are settled by reading them back, not by what
	 * `update_option()` returned: core answers false for a value that was
	 * already identical as well as for a write that failed, so its return
	 * value cannot tell a saved setting from a lost one.
	 *
	 * @param array<string,mixed> $clean Sanitized settings (see `sanitize()`).
	 * @return bool False if either option does not hold what was meant for it.
	 */
	public static function save( array $clean ): bool {
		$delete_on_uninstall = ! empty( $clean['delete_data_on_uninstall'] );

		update_option( self::OPTION, $clean );
		update_option( self::DELETE_ON_UNINSTALL_OPTION, $delete_on_uninstall );

		if ( get_option( self::OPTION ) !== $clean ) {
			return false;
		}

		// A stored false comes back as an empty string, so the mirror is
		// compared as the flag it stands for rather than byte for byte.
		$stored_flag = get_option( self::DELETE_ON_UNINSTALL_OPTION );

		return ! empty( $stored_flag ) === $delete_on_uninstall;
	}
}
