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
 * database. Uses only PHP core DOM: on PHP 8.4+ the HTML5-compliant
 * `\Dom\HTMLDocument`, so the tree is the one a browser builds; on older
 * PHP, `DOMDocument`/libxml (see `libxml_nodes()` for what that path cannot
 * see). Never throws - malformed or non-HTML input returns the same
 * empty-shaped structure a caller can always rely on.
 */
class Html_Parser {

	/**
	 * Executable script `type` essences (an absent/empty `type` is also
	 * executable and is folded into the same 'script' kind as
	 * `text/javascript`): the HTML Standard's full list of JavaScript MIME
	 * type essences, legacy aliases included, because a browser runs every
	 * one of them.
	 *
	 * @var array<string>
	 */
	private const EXECUTABLE_SCRIPT_TYPES = array(
		'application/ecmascript',
		'application/javascript',
		'application/x-ecmascript',
		'application/x-javascript',
		'text/ecmascript',
		'text/javascript',
		'text/javascript1.0',
		'text/javascript1.1',
		'text/javascript1.2',
		'text/javascript1.3',
		'text/javascript1.4',
		'text/javascript1.5',
		'text/jscript',
		'text/livescript',
		'text/x-ecmascript',
		'text/x-javascript',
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
	 * HTML namespace.
	 */
	private const NS_HTML = 'http://www.w3.org/1999/xhtml';

	/**
	 * SVG namespace.
	 */
	private const NS_SVG = 'http://www.w3.org/2000/svg';

	/**
	 * ASCII whitespace as HTML defines it (PHP's default `trim()` set also
	 * takes NUL and `\v`, and misses `\f`).
	 */
	private const HTML_WS = " \t\n\f\r";

	/**
	 * Stripped from a script's `type`/`language`: HTML whitespace plus
	 * `\v`, which Chrome also strips there (`type="text/javascript\v"`
	 * runs). Stripping more than the spec only ever over-reports a script.
	 */
	private const TYPE_WS = " \t\n\f\r\v";

	/**
	 * Stripped from a URL-bearing attribute: every C0 control and space,
	 * what the URL parser strips from both ends of its input.
	 */
	private const URL_WS = "\x00..\x20";

	/**
	 * Fallback path only: elements whose content libxml keeps but a
	 * browser never treats as markup here (`<template>` is inert,
	 * `<noscript>` is text while scripting is on), so a `<base>` inside one
	 * is not the document's base.
	 *
	 * @var array<string>
	 */
	private const NO_BASE_ANCESTORS = array( 'template', 'noscript' );

	/**
	 * Fallback path only: foreign-content roots. A `<base>` whose nearest
	 * context element is one of these is an SVG/MathML element, not an
	 * HTML base.
	 *
	 * @var array<string>
	 */
	private const FOREIGN_ROOTS = array( 'svg', 'math' );

	/**
	 * Fallback path only: the HTML start tags that break out of
	 * `<svg>`/`<math>` content altogether.
	 *
	 * @var array<string>
	 */
	private const BREAK_OUT = array(
		'b',
		'big',
		'blockquote',
		'body',
		'br',
		'center',
		'code',
		'dd',
		'div',
		'dl',
		'dt',
		'em',
		'embed',
		'h1',
		'h2',
		'h3',
		'h4',
		'h5',
		'h6',
		'head',
		'hr',
		'i',
		'img',
		'li',
		'listing',
		'menu',
		'meta',
		'nobr',
		'ol',
		'p',
		'pre',
		'ruby',
		's',
		'small',
		'span',
		'strong',
		'strike',
		'sub',
		'sup',
		'table',
		'tt',
		'u',
		'ul',
		'var',
	);

	/**
	 * A `<script` start tag anchored at the match offset. A quote only
	 * delimits an attribute value after `=`, as in the tokenizer; anywhere
	 * else it is part of a name. Possessive throughout, so a long unquoted
	 * value never backtracks.
	 */
	private const START_TAG = '/\G<script(?:[^>=]++|=[\t\n\f\r ]*+(?:"[^"]*+"|\'[^\']*+\'|[^\t\n\f\r >]*+))*+>/i';

	/**
	 * How deep nested `<template>` contents are followed.
	 */
	private const MAX_TEMPLATE_DEPTH = 16;

	/**
	 * Test seam: force the pre-8.4 libxml path so it is exercised on a
	 * PHP that has `\Dom\HTMLDocument`.
	 *
	 * @var bool
	 */
	private static $force_libxml = false;

	/**
	 * Per-parse marker token (see `mark()`), empty outside the HTML5 path.
	 *
	 * @var string
	 */
	private static $marker = '';

	/**
	 * Parse a page body into its scripts, modulepreloads and importmap.
	 *
	 * @param string $html Raw HTML/page body.
	 * @return array{
	 *     scripts: array<int, array{src: ?string, inline: ?string, type: string, kind: string, id: string, attrs: array{async: bool, defer: bool, nonce: bool}, base: ?string}>,
	 *     modulepreloads: array<int, string>,
	 *     modulepreload_bases: array<int, ?string>,
	 *     importmap: array{imports: array<string, string>, scopes: array<string, mixed>},
	 *     importmap_base: ?string,
	 *     non_executable: array<int, array{src: ?string, inline: ?string, type: string, kind: string, id: string, attrs: array{async: bool, defer: bool, nonce: bool}, base: ?string}>,
	 *     base: ?string,
	 *     warnings: array<int, string>
	 * }
	 *     Each script's `base`, each `modulepreload_bases` entry (by the same
	 *     index as `modulepreloads`) and `importmap_base` is the `<base href>`
	 *     in effect where that element sits - null before the first one, or
	 *     when there is none. `base` is the document's first `<base href>`.
	 *     `warnings` lists codes for a parse that may have missed scripts:
	 *     'incomplete_parse' when the libxml path saw fewer script elements
	 *     than the source has start tags, and the rest were recovered by a
	 *     raw scan (see `libxml_supplement()`).
	 */
	public static function parse( string $html ): array {
		try {
			$nodes = null;

			if ( ! self::$force_libxml && class_exists( '\Dom\HTMLDocument' ) ) {
				// A failure here must never blank the inventory: fall back to
				// the libxml path rather than to an empty result.
				try {
					$nodes = self::html5_nodes( $html );
				} catch ( \Throwable $e ) {
					$nodes = null;
				}
			}

			if ( null !== $nodes ) {
				return self::collect( $nodes );
			}

			self::$marker = '';
			$nodes        = self::libxml_nodes( $html );

			if ( null === $nodes ) {
				return self::libxml_supplement( $html, self::empty_result() );
			}

			return self::libxml_supplement( $html, self::collect( $nodes ) );
		} catch ( \Throwable $e ) {
			return self::empty_result();
		} finally {
			self::$marker = '';
		}
	}

	/**
	 * Walk the found elements in document order. A `<base>` only affects
	 * what is parsed after it (a script before it was already fetched
	 * against the document URL), and only the first HTML `<base>` with an
	 * href counts, as in a browser.
	 *
	 * @param array<int, array{el: object, name: string, ns: string, base_ok: bool, html5: bool}> $nodes Elements.
	 * @return array
	 */
	private static function collect( array $nodes ): array {
		$result     = self::empty_result();
		$base_found = false;
		$in_effect  = null;

		foreach ( $nodes as $node ) {
			$element = $node['el'];

			if ( 'base' === $node['name'] ) {
				if ( ! $base_found && $node['base_ok'] && $element->hasAttribute( 'href' ) ) {
					$base_found     = true;
					$href           = trim( self::attr( $element, 'href', $node['html5'] ), self::URL_WS );
					$in_effect      = '' !== $href ? $href : null;
					$result['base'] = $in_effect;
				}
				continue;
			}

			if ( 'script' === $node['name'] ) {
				self::collect_script( $node, $result, $in_effect );
				continue;
			}

			// On the libxml path an element's namespace is only a guess
			// (see `libxml_nodes()`), so every `<link>` is read there.
			if ( 'html' === $node['ns'] || ! $node['html5'] ) {
				self::collect_modulepreload( $node, $result, $in_effect );
			}
		}

		return $result;
	}

	/**
	 * The empty result structure returned for garbage/unparseable input.
	 *
	 * @return array
	 */
	private static function empty_result(): array {
		return array(
			'scripts'             => array(),
			'modulepreloads'      => array(),
			'modulepreload_bases' => array(),
			'importmap'           => array(
				'imports' => array(),
				'scopes'  => array(),
			),
			'importmap_base'      => null,
			'non_executable'      => array(),
			'base'                => null,
			'warnings'            => array(),
		);
	}

	/**
	 * PHP 8.4+: the scripts, bases and links of the HTML5 tree a browser
	 * builds, `<template>` contents included (a script there runs once the
	 * template is cloned into the page; a `<base>` there never counts).
	 *
	 * `\Dom\HTMLDocument` parses with scripting off, where a browser parses
	 * with it on, and lexbor still drops most tags inside `<select>`, which
	 * current Chrome keeps. So before parsing, every `<noscript>` tag is
	 * renamed to `<noframes>` (raw text in every context `<noscript>` is
	 * with scripting on) and every `<select>` tag to an unknown element,
	 * each carrying a per-parse marker that `unmark()` removes from every
	 * string read back, so inline text and attribute values stay
	 * byte-exact.
	 *
	 * @param string $html Raw HTML/page body.
	 * @return array<int, array{el: object, name: string, ns: string, base_ok: bool, html5: bool}>
	 * @throws \RuntimeException When the marker rewrite fails.
	 */
	private static function html5_nodes( string $html ): array {
		// Exactly three letters before a digit: inside script text lexbor
		// drops the letters of `</dcg1...` (see `recover_script_text()`), and
		// `unmark()` recognises what is left.
		self::$marker = 'dcg' . random_int( 1, 9 ) . bin2hex( random_bytes( 4 ) );

		$marked = self::mark( $html );
		if ( null === $marked ) {
			throw new \RuntimeException( 'mark' );
		}

		$class = '\Dom\HTMLDocument';
		$dom   = $class::createFromString( $marked, LIBXML_NOERROR, 'UTF-8' );
		$nodes = array();

		self::html5_walk( $dom, $dom, false, 0, $nodes );

		return self::recover_script_text( $html, $nodes );
	}

	/**
	 * Give each script its exact inline text from the raw source.
	 *
	 * lexbor (PHP 8.4's HTML5 parser) drops the ASCII letters of a
	 * non-matching end tag inside script text when a character other than
	 * whitespace, `/` or `>` follows them, so `"</scr"+"ipt>"` reads back as
	 * `"</"+"ipt>"`. That would change the fingerprint and raw hash of the
	 * common split-tag loader snippet, so a script whose text lost anything
	 * takes its body from the raw source instead. `mark()` tagged every
	 * `<script` start tag in the source with its byte offset, and only a
	 * start tag the tokenizer really opened a script element on carries
	 * that tag as an attribute - never one inside a comment, an attribute
	 * value, or RCDATA/raw text - so the raw body is read from this
	 * element's own start tag. It is used only when it is longer than the
	 * parsed text and identical to it once the letters after each `</` are
	 * set aside, i.e. it differs only by what lexbor drops.
	 *
	 * @param string $html  Raw HTML/page body (unmarked).
	 * @param array  $nodes Found elements.
	 * @return array
	 */
	private static function recover_script_text( string $html, array $nodes ): array {
		$prefix = self::$marker . '-s-';

		foreach ( $nodes as $index => $node ) {
			if ( 'script' !== $node['name'] ) {
				continue;
			}

			$text                    = self::unmark( (string) $node['el']->textContent ); // phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase -- Native DOM property.
			$nodes[ $index ]['text'] = $text;

			if ( false === strpos( $text, '</' ) ) {
				continue;
			}

			$offset = null;
			foreach ( $node['el']->attributes as $attribute ) {
				$name = (string) $attribute->name;
				if ( 0 === strpos( $name, $prefix ) && ctype_digit( substr( $name, strlen( $prefix ) ) ) ) {
					$offset = (int) substr( $name, strlen( $prefix ) );
					break;
				}
			}

			$body = null === $offset ? null : self::raw_script_body( $html, $offset );
			if ( null === $body || strlen( $body ) <= strlen( $text ) ) {
				continue;
			}

			$key = self::end_tag_blind( $text );
			if ( null !== $key && self::end_tag_blind( $body ) === $key ) {
				$nodes[ $index ]['text'] = $body;
			}
		}

		return $nodes;
	}

	/**
	 * The raw body of the script whose `<script` start tag begins at
	 * `$offset`: from the end of that start tag to the first `</script`
	 * end tag (or the end of the input), with newlines and NULs as an
	 * HTML5 parser (and a browser's `textContent`) has them.
	 *
	 * @param string $html   Raw HTML/page body.
	 * @param int    $offset Byte offset of the `<script` start tag.
	 * @return string|null Null when no start tag is found there.
	 */
	private static function raw_script_body( string $html, int $offset ): ?string {
		if ( $offset < 0 || $offset >= strlen( $html ) ) {
			return null;
		}

		if ( 1 !== preg_match( self::START_TAG, $html, $start, 0, $offset ) ) {
			return null;
		}

		$from = $offset + strlen( $start[0] );
		$body = (string) substr( $html, $from, self::script_end( $html, $from ) - $from );

		return str_replace( array( "\r\n", "\r", "\0" ), array( "\n", "\n", "\u{FFFD}" ), $body );
	}

	/**
	 * A script body with the ASCII letters after each `</` removed - what
	 * lexbor drops (see `recover_script_text()`).
	 *
	 * @param string $text Script body.
	 * @return string|null Null on a PCRE failure, which never matches.
	 */
	private static function end_tag_blind( string $text ): ?string {
		return preg_replace( '#</[A-Za-z]+#', '</', $text );
	}

	/**
	 * Collect the matching elements under `$root` in document order,
	 * following each HTML `<template>` into its contents.
	 *
	 * @param object $dom         The `\Dom\HTMLDocument`.
	 * @param object $root        Document or element to search.
	 * @param bool   $in_template Whether `$root` is template content.
	 * @param int    $depth       Template nesting depth.
	 * @param array  $nodes       Found elements, by reference.
	 * @return void
	 */
	private static function html5_walk( $dom, $root, bool $in_template, int $depth, array &$nodes ): void {
		foreach ( $root->querySelectorAll( 'script, base, link, template' ) as $element ) {
			$ns   = self::namespace_key( (string) $element->namespaceURI ); // phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase -- Native DOM property.
			$name = strtolower( (string) $element->localName ); // phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase -- Native DOM property.

			if ( 'template' === $name ) {
				if ( 'html' === $ns && $depth < self::MAX_TEMPLATE_DEPTH ) {
					$content            = $dom->createElement( 'div' );
					$content->innerHTML = (string) $element->innerHTML; // phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase -- Native DOM property.
					self::html5_walk( $dom, $content, true, $depth + 1, $nodes );
				}
				continue;
			}

			$nodes[] = array(
				'el'      => $element,
				'name'    => $name,
				'ns'      => $ns,
				'base_ok' => 'html' === $ns && ! $in_template,
				'html5'   => true,
			);
		}
	}

	/**
	 * Map a namespace URI to 'html', 'svg' or 'math'.
	 *
	 * @param string $uri Namespace URI.
	 * @return string
	 */
	private static function namespace_key( string $uri ): string {
		if ( self::NS_HTML === $uri ) {
			return 'html';
		}

		return self::NS_SVG === $uri ? 'svg' : 'math';
	}

	/**
	 * Rename every `<noscript>` and `<select>` start and end tag (see
	 * `html5_nodes()`), and tag every `<script` start tag with its byte
	 * offset in `$html` as an extra attribute, `/{marker}-s-{offset}` (see
	 * `recover_script_text()`). The `/` is an attribute separator to the
	 * tokenizer, and nothing inserted has whitespace, so it cannot split an
	 * unquoted attribute value it lands in or change how any tag reads.
	 *
	 * @param string $html Raw HTML.
	 * @return string|null Null on a PCRE failure.
	 */
	private static function mark( string $html ): ?string {
		$marker = self::$marker;

		return preg_replace_callback(
			'/<(\/?)(noscript|select)(?=[\t\n\f\r \/>]|$)|<script(?=[\t\n\f\r \/>])/i',
			static function ( array $m ) use ( $marker ): string {
				if ( ! isset( $m[2] ) || '' === $m[2][0] ) {
					return $m[0][0] . '/' . $marker . '-s-' . $m[0][1];
				}

				if ( 'noscript' === strtolower( $m[2][0] ) ) {
					return '<' . $m[1][0] . 'noframes/' . $marker . '-' . $m[2][0];
				}

				return '<' . $m[1][0] . $marker . '-' . $m[2][0];
			},
			$html,
			-1,
			$count,
			PREG_OFFSET_CAPTURE
		);
	}

	/**
	 * Undo `mark()` in a string read back from the tree.
	 *
	 * @param string $text Text or attribute value.
	 * @return string
	 */
	private static function unmark( string $text ): string {
		if ( '' === self::$marker || false === stripos( $text, substr( self::$marker, 3 ) ) ) {
			return $text;
		}

		$unmarked = preg_replace(
			array(
				'/(<script)\/' . self::$marker . '-s-\d+/i',
				'/<(\/?)(?:noframes\/)?' . self::$marker . '-(noscript|select)/i',
				'/<\/' . substr( self::$marker, 3 ) . '-(select)/i',
			),
			array( '$1', '<$1$2', '</$1' ),
			$text
		);

		return null === $unmarked ? $text : $unmarked;
	}

	/**
	 * Pre-8.4 fallback: the scripts, bases and links libxml finds.
	 *
	 * libxml's HTML parser is not an HTML5 parser, and this path cannot
	 * match a browser everywhere: it does not end raw-text or RCDATA
	 * elements (`<noscript>`, `<title>`, `<textarea>`, `<iframe>`...) the
	 * way a browser does, so a `</title><script>` hidden in an attribute
	 * inside one is missed; older libxml ends a script's text at the first
	 * `</` followed by a letter, so an inline body such as
	 * `"</scr"+"ipt>"` is cut short; it reads `<!-->`, `<!--->` and
	 * `<script/src>` differently; it cannot see a `<p>`-style break-out
	 * that closes an `<svg>` early (only one that encloses the element),
	 * which is why an SVG script's `src` is still read; and it knows only
	 * HTML4 named entities, so the rest are decoded afterwards (see
	 * `attr()`), which also decodes an escaped `&amp;name;` a browser would
	 * leave as text. PHP 8.4+ uses `html5_nodes()` instead.
	 *
	 * @param string $html Raw HTML/page body.
	 * @return array<int, array{el: object, name: string, ns: string, base_ok: bool, html5: bool}>|null Null if the document could not be loaded.
	 */
	private static function libxml_nodes( string $html ): ?array {
		$dom = self::load_dom( $html );
		if ( null === $dom ) {
			return null;
		}

		$xpath = new \DOMXPath( $dom );
		$found = $xpath->query( '//script | //base | //link' );
		$nodes = array();

		foreach ( false === $found ? array() : iterator_to_array( $found ) as $element ) {
			if ( ! $element instanceof \DOMElement ) {
				continue;
			}

			$name    = strtolower( $element->nodeName ); // phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase -- Native DOMNode property.
			$foreign = self::foreign_root( $element );

			$nodes[] = array(
				'el'      => $element,
				'name'    => $name,
				'ns'      => 'svg' === $foreign ? 'svg' : 'html',
				'base_ok' => null === $foreign && ! self::has_ancestor( $element, self::NO_BASE_ANCESTORS ),
				'html5'   => false,
			);
		}

		return $nodes;
	}

	/**
	 * Fallback path: make sure libxml dropped no script. libxml abandons
	 * the rest of a document nested deeper than its limit, and older libxml
	 * can swallow the script after an inline body such as
	 * `"</a xx"`, so when the source has more `<script` start tags (outside
	 * comments, script bodies skipped) than libxml returned script
	 * elements, every raw start tag is read on its own and each one whose
	 * src (or inline body) is not already recorded is appended. That can
	 * over-report - a start tag in RCDATA or an attribute value is counted
	 * - but never drops a script, and the result says the parse was
	 * incomplete.
	 *
	 * @param string $html   Raw HTML/page body.
	 * @param array  $result What the libxml parse collected.
	 * @return array
	 */
	private static function libxml_supplement( string $html, array $result ): array {
		$raw = self::raw_script_tags( $html );

		if ( null === $raw ) {
			$result['warnings'][] = 'incomplete_parse';
			return $result;
		}

		if ( count( $raw ) <= count( $result['scripts'] ) + count( $result['non_executable'] ) ) {
			return $result;
		}

		$result['warnings'][] = 'incomplete_parse';

		$srcs    = array_filter( array_column( array_merge( $result['scripts'], $result['non_executable'] ), 'src' ), 'is_string' );
		$inlines = array_filter( array_column( array_merge( $result['scripts'], $result['non_executable'] ), 'inline' ), 'is_string' );

		foreach ( $raw as $tag ) {
			$dom = self::load_dom( $tag[0] . '</script>' );
			$el  = null === $dom ? null : $dom->getElementsByTagName( 'script' )->item( 0 );
			if ( ! $el instanceof \DOMElement ) {
				continue;
			}

			$node = array(
				'el'      => $el,
				'name'    => 'script',
				'ns'      => 'html',
				'base_ok' => false,
				'html5'   => false,
				'text'    => str_replace( array( "\r\n", "\r" ), "\n", $tag[1] ),
			);

			// An SVG script loads from `href`; which one this is cannot be
			// told from the tag alone, so a script with no `src` is read
			// the SVG way.
			if ( ! $el->hasAttribute( 'src' ) ) {
				$node['ns'] = 'svg';
			}

			$entries = self::empty_result();
			self::collect_script( $node, $entries, $result['base'] );

			foreach ( array( 'scripts', 'non_executable' ) as $list ) {
				foreach ( $entries[ $list ] as $entry ) {
					if ( null !== $entry['src'] ? in_array( $entry['src'], $srcs, true ) : in_array( $entry['inline'], $inlines, true ) ) {
						continue;
					}

					$result[ $list ][] = $entry;

					if ( null !== $entry['src'] ) {
						$srcs[] = $entry['src'];
					} else {
						$inlines[] = $entry['inline'];
					}
				}
			}
		}

		return $result;
	}

	/**
	 * Every `<script` start tag in the source with its raw body, in order,
	 * skipping comments and script bodies (so a `<script>` string written
	 * by a script is not counted). A plain string scan, so a 2 MB page
	 * never runs out of PCRE backtracking room.
	 *
	 * @param string $html Raw HTML/page body.
	 * @return array<int, array{0: string, 1: string}>|null Start tag and body
	 *         pairs; null on a PCRE failure.
	 */
	private static function raw_script_tags( string $html ): ?array {
		$tags   = array();
		$length = strlen( $html );
		$pos    = 0;

		while ( $pos < $length ) {
			$comment = strpos( $html, '<!--', $pos );
			$script  = stripos( $html, '<script', $pos );

			if ( false === $script ) {
				break;
			}

			if ( false !== $comment && $comment < $script ) {
				if ( '>' === substr( $html, $comment + 4, 1 ) || '->' === substr( $html, $comment + 4, 2 ) ) {
					$pos = $comment + 4;
					continue;
				}

				$close = strpos( $html, '-->', $comment + 4 );
				if ( false === $close ) {
					break;
				}

				$pos = $close + 3;
				continue;
			}

			if ( false === strpos( "\t\n\f\r />", substr( $html, $script + 7, 1 ) ) || $script + 7 >= $length ) {
				$pos = $script + 7;
				continue;
			}

			$found = preg_match( self::START_TAG, $html, $start, 0, $script );
			if ( false === $found ) {
				return null;
			}

			if ( 1 !== $found ) {
				break;
			}

			$from = $script + strlen( $start[0] );
			$end  = self::script_end( $html, $from );

			$tags[] = array( $start[0], (string) substr( $html, $from, $end - $from ) );
			$pos    = $end;
		}

		return $tags;
	}

	/**
	 * Offset of the `</script` end tag that closes a script body starting at
	 * `$from`, or the input length when there is none.
	 *
	 * @param string $html Raw HTML/page body.
	 * @param int    $from Offset of the body.
	 * @return int
	 */
	private static function script_end( string $html, int $from ): int {
		$length = strlen( $html );

		for ( $at = stripos( $html, '</script', $from ); false !== $at; $at = stripos( $html, '</script', $at + 8 ) ) {
			if ( $at + 8 >= $length || false !== strpos( "\t\n\f\r />", $html[ $at + 8 ] ) ) {
				return $at;
			}
		}

		return $length;
	}

	/**
	 * Load `$html` into a DOMDocument without ever throwing or emitting
	 * warnings, and without triggering PHP 8.2+'s `mb_convert_encoding()`
	 * HTML-ENTITIES deprecation. An `<?xml encoding="utf-8" ?>` prologue
	 * forces UTF-8 interpretation instead; the resulting PI node is
	 * stripped afterwards so it doesn't leak into the parsed tree.
	 * `LIBXML_PARSEHUGE` lifts libxml's 256-level nesting limit, past which
	 * it would silently abandon the rest of the document.
	 *
	 * @param string $html Raw HTML/page body.
	 * @return \DOMDocument|null Null if the document could not be loaded.
	 */
	private static function load_dom( string $html ): ?\DOMDocument {
		$dom = new \DOMDocument();

		$previous_setting = libxml_use_internal_errors( true );

		$loaded = $dom->loadHTML(
			'<?xml encoding="utf-8" ?>' . $html,
			LIBXML_HTML_NOIMPLIED | LIBXML_HTML_NODEFDTD | LIBXML_PARSEHUGE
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
	 * An attribute's value as a string ('' when absent). On the HTML5 path
	 * the markers are removed; on the libxml path the HTML5 named entities
	 * libxml does not know (`&period;`, `&sol;`...) are decoded.
	 *
	 * @param object $element DOM element.
	 * @param string $name    Attribute name.
	 * @param bool   $html5   Whether the element came from the HTML5 path.
	 * @return string
	 */
	private static function attr( $element, string $name, bool $html5 ): string {
		$value = $element->getAttribute( $name );
		$value = is_string( $value ) ? $value : '';

		if ( $html5 ) {
			return self::unmark( $value );
		}

		return false === strpos( $value, '&' ) ? $value : html_entity_decode( $value, ENT_QUOTES | ENT_HTML5, 'UTF-8' );
	}

	/**
	 * Classify one `<script>` element and append it to `scripts` or
	 * `non_executable` (and, for an importmap, also into the top-level
	 * `importmap` key).
	 *
	 * An SVG `<script>` loads from `href` (or the older `xlink:href`); `src`
	 * is read after both, so a script whose context the parser misjudges
	 * (see `libxml_nodes()`) is still recorded. A MathML `<script>` is not a
	 * script at all and is recorded as non-executable.
	 *
	 * @param array       $node   Element entry (see `collect()`).
	 * @param array       $result Result structure, by reference.
	 * @param string|null $base   The `<base href>` in effect here, if any.
	 * @return void
	 */
	private static function collect_script( array $node, array &$result, ?string $base = null ): void {
		$script = $node['el'];
		$html5  = $node['html5'];
		$type   = strtolower( trim( self::attr( $script, 'type', $html5 ), self::TYPE_WS ) );

		$src = '';
		if ( 'html' !== $node['ns'] ) {
			$src = trim( self::attr( $script, 'href', $html5 ), self::URL_WS );
			if ( '' === $src ) {
				$src = trim( self::attr( $script, 'xlink:href', $html5 ), self::URL_WS );
			}
		}
		if ( '' === $src ) {
			$src = trim( self::attr( $script, 'src', $html5 ), self::URL_WS );
		}

		$inline = null;
		if ( '' === $src ) {
			$inline = $node['text'] ?? (string) $script->textContent; // phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase -- Native DOM property.
		}

		$entry = array(
			'src'    => '' !== $src ? $src : null,
			'inline' => $inline,
			'type'   => $type,
			'kind'   => '',
			'id'     => trim( self::attr( $script, 'id', $html5 ), self::HTML_WS ),
			'attrs'  => array(
				'async' => $script->hasAttribute( 'async' ),
				'defer' => $script->hasAttribute( 'defer' ),
				'nonce' => $script->hasAttribute( 'nonce' ),
			),
			'base'   => $base,
		);

		if ( 'math' === $node['ns'] ) {
			$entry['kind']              = 'other';
			$result['non_executable'][] = $entry;
			return;
		}

		// With no `type` attribute, a non-empty `language` names the type
		// as `text/{language}` (so `language="vbscript"` runs nothing).
		$classify = $type;
		if ( ! $script->hasAttribute( 'type' ) ) {
			$language = strtolower( trim( self::attr( $script, 'language', $html5 ), self::TYPE_WS ) );
			$classify = '' !== $language ? 'text/' . $language : '';
		}

		// `module` and `importmap` are exact keywords in the HTML spec, not
		// MIME types, so they are matched before the essence is taken:
		// `module; charset=utf-8` matches neither the keyword nor a
		// JavaScript MIME type, and the browser runs nothing.
		if ( 'module' === $classify ) {
			$entry['kind']       = 'module';
			$result['scripts'][] = $entry;
			return;
		}

		if ( 'importmap' === $classify ) {
			$entry['kind']              = 'importmap';
			$result['non_executable'][] = $entry;
			if ( self::apply_importmap( (string) $entry['inline'], $result ) ) {
				$result['importmap_base'] = $base;
			}
			return;
		}

		// Everything below is a MIME type, classified on its essence - the
		// part before the first `;`. A browser only runs an exact essence
		// match, so `text/javascript; charset=utf-8` is deliberately
		// recorded as executable although it runs nothing: over-reporting a
		// script is safer than missing one. A type that is only parameters
		// has no essence and is not a MIME type, so it falls through to
		// `other` rather than being read as the empty (executable) type.
		$essence = trim( explode( ';', $classify, 2 )[0], self::TYPE_WS );

		if ( '' === $classify || ( '' !== $essence && in_array( $essence, self::EXECUTABLE_SCRIPT_TYPES, true ) ) ) {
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
	 * @return bool Whether the importmap was applied.
	 */
	private static function apply_importmap( string $inline, array &$result ): bool {
		$decoded = json_decode( trim( $inline ), true );
		if ( ! is_array( $decoded ) ) {
			return false;
		}

		if ( isset( $decoded['imports'] ) && is_array( $decoded['imports'] ) ) {
			$result['importmap']['imports'] = $decoded['imports'];
		}

		if ( isset( $decoded['scopes'] ) && is_array( $decoded['scopes'] ) ) {
			$result['importmap']['scopes'] = $decoded['scopes'];
		}

		return true;
	}

	/**
	 * Record a `<link rel="modulepreload">`'s href.
	 *
	 * @param array       $node   Element entry (see `collect()`).
	 * @param array       $result Result structure, by reference.
	 * @param string|null $base   The `<base href>` in effect here, if any.
	 * @return void
	 */
	private static function collect_modulepreload( array $node, array &$result, ?string $base = null ): void {
		$link = $node['el'];

		if ( 'modulepreload' !== strtolower( trim( self::attr( $link, 'rel', $node['html5'] ), self::HTML_WS ) ) ) {
			return;
		}

		$href = trim( self::attr( $link, 'href', $node['html5'] ), self::URL_WS );
		if ( '' !== $href ) {
			$result['modulepreloads'][]      = $href;
			$result['modulepreload_bases'][] = $base;
		}
	}

	/**
	 * Whether an element sits inside any of the named elements.
	 *
	 * @param \DOMElement   $element Element to check.
	 * @param array<string> $names   Lower-case element names.
	 * @return bool
	 */
	private static function has_ancestor( \DOMElement $element, array $names ): bool {
		for ( $node = $element->parentNode; $node instanceof \DOMElement; $node = $node->parentNode ) { // phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase -- Native DOMNode property.
			if ( in_array( strtolower( $node->nodeName ), $names, true ) ) { // phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase -- Native DOMNode property.
				return true;
			}
		}

		return false;
	}

	/**
	 * Fallback path: the foreign-content root ('svg' or 'math') an element
	 * sits in, or null when its context is HTML: no `<svg>`/`<math>`
	 * ancestor, an HTML break-out element nearer than one, or an
	 * integration point that belongs to that root nearer than it
	 * (`<foreignObject>`/`<desc>`/`<title>` only under `<svg>`; `<mi>`,
	 * `<mo>`, `<mn>`, `<ms>`, `<mtext>` and an HTML-encoded
	 * `<annotation-xml>` only under `<math>`).
	 *
	 * @param \DOMElement $element Element.
	 * @return string|null
	 */
	private static function foreign_root( \DOMElement $element ): ?string {
		$point = null;

		for ( $node = $element->parentNode; $node instanceof \DOMElement; $node = $node->parentNode ) { // phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase -- Native DOMNode property.
			$name = strtolower( $node->nodeName ); // phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase -- Native DOMNode property.

			if ( in_array( $name, self::BREAK_OUT, true ) ) {
				return null;
			}

			if ( in_array( $name, self::FOREIGN_ROOTS, true ) ) {
				return $point === $name ? null : $name;
			}

			if ( null !== $point ) {
				continue;
			}

			if ( in_array( $name, array( 'foreignobject', 'desc', 'title' ), true ) ) {
				$point = 'svg';
			} elseif ( in_array( $name, array( 'mi', 'mo', 'mn', 'ms', 'mtext' ), true ) ) {
				$point = 'math';
			} elseif ( 'annotation-xml' === $name && in_array( strtolower( trim( $node->getAttribute( 'encoding' ), self::HTML_WS ) ), array( 'text/html', 'application/xhtml+xml' ), true ) ) {
				$point = 'math';
			}
		}

		return null;
	}
}
