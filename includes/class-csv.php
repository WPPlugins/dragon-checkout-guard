<?php
/**
 * CSV cell neutralisation for exported evidence.
 *
 * @package DragonCheckoutGuard
 */

namespace DragonCheckoutGuard;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Every value this plugin stores - a script src, a handle, a justification -
 * originates outside the site, so any of them can reach an export as a cell
 * beginning with a formula character. Excel, LibreOffice and Google Sheets all
 * evaluate such a cell on open, which turns a compliance export into code
 * execution on the reviewer's machine.
 *
 * `neutralise()` is pure (no WordPress calls) and is unit tested.
 */
class Csv {

	/**
	 * First characters that make a spreadsheet treat a cell as a formula.
	 *
	 * Tab and carriage return are included because several importers strip
	 * leading whitespace, exposing the formula character behind it.
	 */
	const FORMULA_PREFIXES = array( '=', '+', '-', '@', "\t", "\r" );

	/**
	 * Neutralise one CSV cell: prefix a single quote when the value opens
	 * with a formula character, otherwise return it byte-identical.
	 *
	 * @param string $cell Raw cell value.
	 * @return string
	 */
	public static function neutralise( string $cell ): string {
		if ( '' === $cell ) {
			return $cell;
		}

		if ( in_array( $cell[0], self::FORMULA_PREFIXES, true ) ) {
			return "'" . $cell;
		}

		return $cell;
	}
}
