<?php
/**
 * Where this install serves its own directories from, and where they are on disk.
 *
 * @package DragonCheckoutGuard
 */

namespace DragonCheckoutGuard;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * A site can rename its content directory, move plugins or uploads out of it,
 * or run WordPress from its own subdirectory, so neither the URL path nor the
 * directory is ever assumed: both are read from WordPress. The directory
 * constants are used only where core offers no function for the same value,
 * and only in `map()`. The map is read-only: it turns a script URL this site
 * serves into the file behind it, so the file can be hashed for the tamper
 * check; nothing is ever written to these directories.
 */
class Site_Paths {

	/**
	 * Each of the site's own directories, most specific first.
	 *
	 * Only the site itself can sit at the root of the host. Any other
	 * directory whose URL has no path (uploads offloaded to a bare CDN host,
	 * say) holds nothing this site serves, so its path is null and matches
	 * nothing, rather than an empty prefix that would claim every script.
	 *
	 * @return array<string,array{path:string|null,dir:string}> Kind => URL path and directory, neither with a trailing slash.
	 */
	public static function map(): array {
		$uploads = wp_upload_dir( null, false );

		$pairs = array(
			'uploads'   => array( $uploads['baseurl'], $uploads['basedir'] ),
			'plugins'   => array( plugins_url(), WP_PLUGIN_DIR ),
			'muplugins' => array( WPMU_PLUGIN_URL, WPMU_PLUGIN_DIR ),
			'themes'    => array( get_theme_root_uri(), get_theme_root() ),
			'content'   => array( content_url(), WP_CONTENT_DIR ),
			'site'      => array( site_url(), ABSPATH ),
		);

		$map = array();
		foreach ( $pairs as $kind => $pair ) {
			$path = rtrim( (string) wp_parse_url( $pair[0], PHP_URL_PATH ), '/' );

			$map[ $kind ] = array(
				'path' => ( '' === $path && 'site' !== $kind ) ? null : $path,
				'dir'  => rtrim( $pair[1], '/\\' ),
			);
		}

		return $map;
	}

	/**
	 * The URL paths WordPress serves its own scripts from: wp-includes and
	 * wp-admin, wherever this install puts them.
	 *
	 * @return string[] URL paths, without a trailing slash.
	 */
	public static function core_paths(): array {
		$paths = array();
		foreach ( array( includes_url(), admin_url() ) as $url ) {
			$path = rtrim( (string) wp_parse_url( $url, PHP_URL_PATH ), '/' );
			if ( '' !== $path ) {
				$paths[] = $path;
			}
		}

		return $paths;
	}

	/**
	 * What is left of a URL path below a directory's URL path.
	 *
	 * Matched on whole segments: `/blog` is not a prefix of `/blogging/a.js`.
	 *
	 * @param string      $path   URL path, starting with a slash.
	 * @param string|null $prefix A directory's URL path from map(), without a trailing slash.
	 * @return string|null The remainder, starting with a slash, or null when the path is not below the prefix.
	 */
	public static function remainder( string $path, ?string $prefix ): ?string {
		if ( null === $prefix || 0 !== strpos( $path, $prefix . '/' ) ) {
			return null;
		}

		return substr( $path, strlen( $prefix ) );
	}
}
