<?php
/**
 * Script-src-to-source attribution (plugin/theme/core/uploads/external).
 *
 * @package DragonCheckoutGuard
 */

namespace DragonCheckoutGuard;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * `attribute()` reads the site's directory layout and nothing else. `label()`
 * calls `get_plugins()`/`wp_get_theme()` - feature-detected
 * with `function_exists()`, since those admin-only functions aren't always
 * loaded - to turn a slug into a display name, falling back to the bare
 * slug when the metadata isn't available (e.g. under test, or a plugin/theme
 * that has since been removed).
 */
class Attribution {

	/**
	 * Classify a normalised script src against the site's own directory
	 * structure: which plugin/theme owns it, whether it's WordPress core or
	 * an upload, or an external host entirely.
	 *
	 * The directories are matched by the URL paths this install really
	 * serves them from (see Site_Paths), so a subdirectory install, a
	 * renamed content directory and WordPress in its own directory all
	 * attribute the same way.
	 *
	 * @param string|null $normalised_src    Normalised src (see Url_Normaliser::normalise()), or null for an inline script.
	 * @param string      $home_url          Site home URL.
	 * @param string|null $owner_attribution Known owner (e.g. `plugin:<slug>`) for a null src, when available.
	 * @return string
	 */
	public static function attribute( ?string $normalised_src, string $home_url, ?string $owner_attribution = null ): string {
		if ( null === $normalised_src || '' === $normalised_src ) {
			return $owner_attribution ?? 'inline';
		}

		$src_parts  = wp_parse_url( $normalised_src );
		$home_parts = wp_parse_url( trim( $home_url ) );

		$src_host  = ( is_array( $src_parts ) && ! empty( $src_parts['host'] ) ) ? strtolower( $src_parts['host'] ) : '';
		$home_host = ( is_array( $home_parts ) && ! empty( $home_parts['host'] ) ) ? strtolower( $home_parts['host'] ) : '';

		if ( '' === $src_host || $src_host !== $home_host ) {
			return 'external:' . $src_host;
		}

		$path  = ( is_array( $src_parts ) && ! empty( $src_parts['path'] ) ) ? $src_parts['path'] : '';
		$paths = Site_Paths::map();

		$below = Site_Paths::remainder( $path, $paths['plugins']['path'] );
		if ( null !== $below && preg_match( '#^/([^/]+)/#', $below, $matches ) ) {
			return 'plugin:' . $matches[1];
		}

		$below = Site_Paths::remainder( $path, $paths['themes']['path'] );
		if ( null !== $below && preg_match( '#^/([^/]+)/#', $below, $matches ) ) {
			return 'theme:' . $matches[1];
		}

		// Must-use plugins load before everything and cannot be deactivated
		// from the admin, so a script one of them prints is the last thing a
		// reviewer should see filed under the generic 'site' bucket with no
		// owner to chase. Both shapes are matched: a mu-plugin in its own
		// subdirectory, and the single-file form that serves its script
		// straight out of mu-plugins/ with no directory to name it, in any
		// of the extensions the inventory records (a classic script, an ES
		// module, or a stylesheet reached through an importmap or preload).
		$below = Site_Paths::remainder( $path, $paths['muplugins']['path'] );
		if ( null !== $below && preg_match( '#^/([^/]+)/#', $below, $matches ) ) {
			return 'muplugin:' . $matches[1];
		}

		if ( null !== $below && preg_match( '#^/([^/]+\.(?:js|mjs|css))$#', $below, $matches ) ) {
			return 'muplugin:' . $matches[1];
		}

		if ( null !== Site_Paths::remainder( $path, $paths['uploads']['path'] ) ) {
			return 'uploads';
		}

		foreach ( Site_Paths::core_paths() as $core_path ) {
			if ( null !== Site_Paths::remainder( $path, $core_path ) ) {
				return 'core';
			}
		}

		// Local (same-host) src that isn't under any recognised WordPress
		// directory - distinct from 'inline' (which means no src at all) so
		// the UI never mislabels a real, fetchable script as inline.
		return 'site';
	}

	/**
	 * A human-readable label for an `attribute()` result.
	 *
	 * @param string $attribution Value from attribute() (e.g. `plugin:foo`).
	 * @return string
	 */
	public static function label( string $attribution ): string {
		if ( 0 === strpos( $attribution, 'plugin:' ) ) {
			return self::plugin_label( substr( $attribution, strlen( 'plugin:' ) ) );
		}

		if ( 0 === strpos( $attribution, 'theme:' ) ) {
			return self::theme_label( substr( $attribution, strlen( 'theme:' ) ) );
		}

		if ( 0 === strpos( $attribution, 'muplugin:' ) ) {
			return sprintf(
				/* translators: %s: must-use plugin directory or file name. */
				__( 'Must-use plugin: %s', 'dragon-checkout-guard' ),
				substr( $attribution, strlen( 'muplugin:' ) )
			);
		}

		if ( 0 === strpos( $attribution, 'external:' ) ) {
			return substr( $attribution, strlen( 'external:' ) );
		}

		$fixed = array(
			'core'    => __( 'WordPress Core', 'dragon-checkout-guard' ),
			'uploads' => __( 'Uploads', 'dragon-checkout-guard' ),
			'inline'  => __( 'Inline script', 'dragon-checkout-guard' ),
			'site'    => __( 'Site', 'dragon-checkout-guard' ),
		);

		return $fixed[ $attribution ] ?? $attribution;
	}

	/**
	 * Resolve a plugin slug to its display Name via `get_plugins()`, when
	 * that admin-only function is loaded; otherwise (or if no installed
	 * plugin's folder matches) falls back to the bare slug.
	 *
	 * @param string $slug Plugin folder slug.
	 * @return string
	 */
	private static function plugin_label( string $slug ): string {
		if ( function_exists( 'get_plugins' ) ) {
			foreach ( get_plugins() as $plugin_file => $plugin_data ) {
				if ( 0 === strpos( $plugin_file, $slug . '/' ) && ! empty( $plugin_data['Name'] ) ) {
					return $plugin_data['Name'];
				}
			}
		}

		return $slug;
	}

	/**
	 * Resolve a theme slug to its display Name via `wp_get_theme()`, when
	 * available and the theme actually exists; otherwise falls back to the
	 * bare slug.
	 *
	 * @param string $slug Theme folder slug.
	 * @return string
	 */
	private static function theme_label( string $slug ): string {
		if ( function_exists( 'wp_get_theme' ) ) {
			$theme = wp_get_theme( $slug );
			if ( $theme && $theme->exists() ) {
				$name = $theme->get( 'Name' );
				if ( ! empty( $name ) ) {
					return (string) $name;
				}
			}
		}

		return $slug;
	}
}
