<?php
/**
 * Pure DOM extraction of scripts, modulepreloads and importmaps from a
 * page body.
 *
 * @package DragonCheckoutGuard
 */

namespace DragonCheckoutGuard;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Kept pure (no WordPress calls) so it can be unit tested without a
 * database. Uses only DOMDocument/libxml, which are PHP core, not
 * WordPress. Never throws - malformed or non-HTML input returns the same
 * empty-shaped structure a caller can always rely on.
 */
class Html_Parser {

	/**
	 * Executable script `type` essences (an absent/empty `type` is also
	 * executable and is folded into the same 'script' kind as
	 * `text/javascript`). Includes the legacy ECMAScript MIME aliases
	 * browsers also execute, so a script using one of those isn't
	 * silently dropped from both `scripts` and `non_executable`.
	 *
	 * @var array<string>
	 */
	private const EXECUTABLE_SCRIPT_TYPES = array(
		'text/javascript',
		'application/javascript',
		'text/ecmascript',
		'application/ecmascript',
		'text/jscript',
	);

	/**
	 * `type` values whose content is JSON data, not executable.
	 *
	 * @var array<string>
	 */
	private const JSON_TYPES = array( 'application/ld+json', 'application/json' );

	/**
	 * `type` values whose content is a client-side template, not
	 * executable.
	 *
	 * @var array<string>
	 */
	private const TEMPLATE_TYPES = array( 'text/template', 'text/x-template' );

	/**
	 * Parse a page body into its scripts, modulepreloads and importmap.
	 *
	 * @param string $html Raw HTML/page body.
	 * @return array{
	 *     scripts: array<int, array{src: ?string, inline: ?string, type: string, kind: string, id: string, attrs: array{async: bool, defer: bool, nonce: bool}}>,
	 *     modulepreloads: array<int, string>,
	 *     importmap: array{imports: array<string, string>, scopes: array<string, mixed>},
	 *     non_executable: array<int, array{src: ?string, inline: ?string, type: string, kind: string, id: string, attrs: array{async: bool, defer: bool, nonce: bool}}>
	 * }
	 */
	public static function parse( string $html ): array {
		$result = self::empty_result();

		try {
			$dom = self::load_dom( $html );
			if ( null === $dom ) {
				return $result;
			}

			foreach ( iterator_to_array( $dom->getElementsByTagName( 'script' ) ) as $script ) {
				if ( $script instanceof \DOMElement ) {
					self::collect_script( $script, $result );
				}
			}

			foreach ( iterator_to_array( $dom->getElementsByTagName( 'link' ) ) as $link ) {
				if ( $link instanceof \DOMElement ) {
					self::collect_modulepreload( $link, $result );
				}
			}

			return $result;
		} catch ( \Throwable $e ) {
			return self::empty_result();
		}
	}

	/**
	 * The empty result structure returned for garbage/unparseable input.
	 *
	 * @return array
	 */
	private static function empty_result(): array {
		return array(
			'scripts'        => array(),
			'modulepreloads' => array(),
			'importmap'      => array(
				'imports' => array(),
				'scopes'  => array(),
			),
			'non_executable' => array(),
		);
	}

	/**
	 * Load `$html` into a DOMDocument without ever throwing or emitting
	 * warnings, and without triggering PHP 8.2+'s `mb_convert_encoding()`
	 * HTML-ENTITIES deprecation. An `<?xml encoding="utf-8" ?>` prologue
	 * forces UTF-8 interpretation instead; the resulting PI node is
	 * stripped afterwards so it doesn't leak into the parsed tree.
	 *
	 * @param string $html Raw HTML/page body.
	 * @return \DOMDocument|null Null if the document could not be loaded.
	 */
	private static function load_dom( string $html ): ?\DOMDocument {
		$dom = new \DOMDocument();

		$previous_setting = libxml_use_internal_errors( true );

		$loaded = $dom->loadHTML(
			'<?xml encoding="utf-8" ?>' . $html,
			LIBXML_HTML_NOIMPLIED | LIBXML_HTML_NODEFDTD
		);

		libxml_clear_errors();
		libxml_use_internal_errors( $previous_setting );

		if ( ! $loaded ) {
			return null;
		}

		// phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase -- Native DOMNode properties.
		foreach ( iterator_to_array( $dom->childNodes ) as $node ) {
			if ( XML_PI_NODE === $node->nodeType ) { // phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase -- Native DOMNode property.
				$dom->removeChild( $node );
			}
		}

		return $dom;
	}

	/**
	 * Classify one `<script>` element and append it to `scripts` or
	 * `non_executable` (and, for an importmap, also into the top-level
	 * `importmap` key).
	 *
	 * @param \DOMElement $script Script element.
	 * @param array       $result Result structure, by reference.
	 * @return void
	 */
	private static function collect_script( \DOMElement $script, array &$result ): void {
		$type = strtolower( trim( $script->getAttribute( 'type' ) ) );
		$src  = trim( $script->getAttribute( 'src' ) );

		$entry = array(
			'src'    => '' !== $src ? $src : null,
			'inline' => '' === $src ? $script->textContent : null, // phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase -- Native DOMNode property.
			'type'   => $type,
			'kind'   => '',
			'id'     => trim( $script->getAttribute( 'id' ) ),
			'attrs'  => array(
				'async' => $script->hasAttribute( 'async' ),
				'defer' => $script->hasAttribute( 'defer' ),
				'nonce' => $script->hasAttribute( 'nonce' ),
			),
		);

		// `module` and `importmap` are exact keywords in the HTML spec, not
		// MIME types, so they are matched before the essence is taken:
		// `module; charset=utf-8` matches neither the keyword nor a
		// JavaScript MIME type, and the browser runs nothing.
		if ( 'module' === $type ) {
			$entry['kind']       = 'module';
			$result['scripts'][] = $entry;
			return;
		}

		if ( 'importmap' === $type ) {
			$entry['kind']              = 'importmap';
			$result['non_executable'][] = $entry;
			self::apply_importmap( (string) $entry['inline'], $result );
			return;
		}

		// Everything below is a MIME type, which the browser matches on its
		// essence - the part before the first `;` - so `text/javascript;
		// charset=utf-8` executes exactly as `text/javascript` does. A type
		// that is only parameters has no essence and is not a MIME type, so
		// it falls through to `other` rather than being read as the empty
		// (executable) type.
		$essence = trim( explode( ';', $type, 2 )[0] );

		if ( '' === $type || ( '' !== $essence && in_array( $essence, self::EXECUTABLE_SCRIPT_TYPES, true ) ) ) {
			$entry['kind']       = 'script';
			$result['scripts'][] = $entry;
			return;
		}

		if ( in_array( $essence, self::JSON_TYPES, true ) ) {
			$entry['kind']              = 'json';
			$result['non_executable'][] = $entry;
			return;
		}

		if ( in_array( $essence, self::TEMPLATE_TYPES, true ) ) {
			$entry['kind']              = 'template';
			$result['non_executable'][] = $entry;
			return;
		}

		// Nothing recognised it. It is still a script element on a payment
		// page, so it is recorded as non-executable rather than dropped: the
		// class promises every element lands in exactly one of the two lists.
		$entry['kind']              = 'other';
		$result['non_executable'][] = $entry;
	}

	/**
	 * Decode an importmap's inline JSON and merge its `imports`/`scopes`
	 * into the result. Malformed JSON leaves the importmap empty rather
	 * than throwing.
	 *
	 * @param string $inline Importmap script's raw inline JSON text.
	 * @param array  $result Result structure, by reference.
	 * @return void
	 */
	private static function apply_importmap( string $inline, array &$result ): void {
		$decoded = json_decode( trim( $inline ), true );
		if ( ! is_array( $decoded ) ) {
			return;
		}

		if ( isset( $decoded['imports'] ) && is_array( $decoded['imports'] ) ) {
			$result['importmap']['imports'] = $decoded['imports'];
		}

		if ( isset( $decoded['scopes'] ) && is_array( $decoded['scopes'] ) ) {
			$result['importmap']['scopes'] = $decoded['scopes'];
		}
	}

	/**
	 * Record a `<link rel="modulepreload">`'s href.
	 *
	 * @param \DOMElement $link   Link element.
	 * @param array       $result Result structure, by reference.
	 * @return void
	 */
	private static function collect_modulepreload( \DOMElement $link, array &$result ): void {
		if ( 'modulepreload' !== strtolower( trim( $link->getAttribute( 'rel' ) ) ) ) {
			return;
		}

		$href = trim( $link->getAttribute( 'href' ) );
		if ( '' !== $href ) {
			$result['modulepreloads'][] = $href;
		}
	}
}
