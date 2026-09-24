/**
 * Dragon Checkout Guard - browser collector.
 *
 * Reports the scripts that actually execute on an in-scope checkout page,
 * including the ones a tag manager injects at runtime and which therefore
 * never appear in the server-rendered HTML.
 *
 * `dyn` means "appeared after the opening snapshot": every script already in
 * the document when this file first runs is reported with dyn 0, and anything
 * the MutationObserver sees arriving afterwards - the scripts a tag container
 * pulls in once it has loaded, which is where third-party checkout risk
 * actually lives - is reported with dyn 1. The tag container's own loader
 * snippet usually runs during parsing, ahead of this deferred file, so the
 * loader itself is part of the opening snapshot; what it goes on to inject is
 * not.
 *
 * Deliberately conservative: it runs on a live checkout page, so it writes
 * nothing to the DOM, touches no cookies or storage, sends no credentials,
 * declares no globals, and wraps every entry point in try/catch. A failure
 * here must cost a shopper nothing.
 *
 * @package DragonCheckoutGuard
 */

( function () {
	'use strict';

	var cfg = window.dragoncheckoutguardCollector;

	if ( ! cfg || ! cfg.endpoint || ! cfg.token || ! cfg.pageKey ) {
		return;
	}

	var MAX_SENDS = 3;
	var MAX_ROWS = 300;
	var DEBOUNCE = 1500;

	/**
	 * Byte budget for one batch. The endpoint rejects a body over 64 KB with
	 * 413, and 300 rows of long WordPress asset URLs comfortably exceed that,
	 * so a naive 300-row batch would be thrown away *and* burn one of the
	 * three sends. The margin under 64 KB covers the envelope (token, page
	 * key, JSON punctuation) and any multi-byte characters in a URL, since
	 * String#length counts UTF-16 units rather than bytes.
	 */
	var MAX_BATCH_CHARS = 56000;

	/**
	 * Inline <script> type attributes the browser will actually execute.
	 * Anything else (application/json, text/template, an unknown type) is
	 * data, not code, and is not reported.
	 */
	var EXECUTABLE = [ '', 'text/javascript', 'application/javascript', 'text/ecmascript', 'application/ecmascript', 'module' ];

	/**
	 * PerformanceObserver initiator types that can pull JavaScript.
	 */
	var INITIATORS = [ 'script', 'other', 'link' ];

	var rows = [];
	var seen = {};
	var sends = 0;
	var timer = null;

	var canHash = !! ( window.isSecureContext && window.crypto && window.crypto.subtle && window.TextEncoder );

	/**
	 * Queue one row, de-duplicated by identity. A repeat sighting only
	 * upgrades the dynamic flag.
	 *
	 * @param {Object}  row     Row with either src or hash, plus kind and dyn.
	 * @param {boolean} newOnly True to ignore the row entirely if this identity
	 *                          has already been seen, rather than upgrading it.
	 */
	function add( row, newOnly ) {
		var key = row.src ? 's|' + row.src : 'h|' + row.hash;
		var existing = seen[ key ];

		if ( existing ) {
			if ( row.dyn && ! newOnly ) {
				existing.dyn = 1;
			}
			return;
		}

		seen[ key ] = row;

		if ( rows.length < MAX_ROWS ) {
			rows.push( row );
		}
	}

	/**
	 * Hash an inline script's body and queue it.
	 *
	 * crypto.subtle is asynchronous and only exists in a secure context, so
	 * the row is queued from the promise, not inline - queueing first would
	 * ship a row with no identity at all.
	 *
	 * @param {HTMLScriptElement} el   The inline script.
	 * @param {string}            kind 'script' or 'module'.
	 * @param {number}            dyn  1 if injected at runtime.
	 */
	function hashInline( el, kind, dyn ) {
		var text = el.textContent || '';

		if ( ! text ) {
			return;
		}

		if ( ! canHash ) {
			return;
		}

		window.crypto.subtle.digest( 'SHA-256', new window.TextEncoder().encode( text ) ).then( function ( buffer ) {
			var bytes = new window.Uint8Array( buffer );
			var hex = '';
			var i;

			for ( i = 0; i < bytes.length; i++ ) {
				hex += ( bytes[ i ] < 16 ? '0' : '' ) + bytes[ i ].toString( 16 );
			}

			add( { hash: hex, kind: kind, dyn: dyn } );
			schedule();
		} ).catch( function () {
			// An inline script that could not be hashed is not reported: the
			// server has no way to identify a row without one.
		} );
	}

	/**
	 * Inspect one <script> element.
	 *
	 * @param {Node}   el  Candidate node.
	 * @param {number} dyn 1 if injected at runtime.
	 */
	function scanScript( el, dyn ) {
		if ( ! el || 'SCRIPT' !== el.nodeName ) {
			return;
		}

		var type = ( el.type || '' ).toLowerCase().split( ';' )[ 0 ].trim();
		var kind = 'module' === type ? 'module' : 'script';

		if ( el.src ) {
			add( { src: el.src, kind: kind, dyn: dyn } );
			return;
		}

		if ( -1 !== EXECUTABLE.indexOf( type ) ) {
			hashInline( el, kind, dyn );
		}
	}

	/**
	 * Inspect every script currently in the document. document.scripts is a
	 * live collection, so it is copied before iterating.
	 *
	 * @param {number} dyn 1 if injected at runtime.
	 */
	function scanAll( dyn ) {
		var list = Array.prototype.slice.call( document.scripts );
		var i;

		for ( i = 0; i < list.length; i++ ) {
			scanScript( list[ i ], dyn );
		}
	}

	/**
	 * How many leading rows fit in one batch, by row count and by size.
	 * Does not mutate the queue - the rows are only removed once the batch
	 * has actually been handed to a transport.
	 *
	 * @return {number} Row count to take, at least 1 while the queue is non-empty.
	 */
	function batchSize() {
		var size = 0;
		var i;

		for ( i = 0; i < rows.length && i < MAX_ROWS; i++ ) {
			size += JSON.stringify( rows[ i ] ).length + 1;

			if ( size > MAX_BATCH_CHARS ) {
				// Always take at least one row: a single row that somehow
				// exceeds the budget on its own would otherwise wedge the
				// queue forever.
				return i > 0 ? i : 1;
			}
		}

		return i;
	}

	/**
	 * Send the queued rows, oldest first, one budgeted batch at a time.
	 *
	 * @param {boolean} unloading True when the page is going away, in which
	 *                            case sendBeacon is the only reliable transport.
	 */
	function flush( unloading ) {
		if ( sends >= MAX_SENDS || ! rows.length ) {
			return;
		}

		var take = batchSize();
		var batch = rows.slice( 0, take );
		var json = JSON.stringify( { token: cfg.token, page_key: cfg.pageKey, rows: batch } );

		if ( unloading && window.navigator && window.navigator.sendBeacon ) {
			// sendBeacon returns false when the user agent refuses to queue the
			// request (over its beacon budget, for instance). Treat that as
			// "nothing was sent": leave the rows queued and do not spend one of
			// the three sends on it. Re-arm the debounce as well - the pagehide
			// handler has just cancelled the pending timer, and a page that is
			// only being frozen for the back/forward cache still gets to run
			// afterwards.
			if ( ! window.navigator.sendBeacon( cfg.endpoint, new window.Blob( [ json ], { type: 'application/json' } ) ) ) {
				schedule();
				return;
			}

			rows.splice( 0, take );
			sends++;
			return;
		}

		rows.splice( 0, take );
		sends++;

		window.fetch( cfg.endpoint, {
			method: 'POST',
			keepalive: true,
			credentials: 'omit',
			headers: { 'Content-Type': 'application/json' },
			body: json
		} ).catch( function () {} );

		// A budgeted batch can leave a remainder behind; give it its own send.
		if ( rows.length && sends < MAX_SENDS ) {
			schedule();
		}
	}

	/**
	 * Debounce a send, so a burst of injected scripts costs one request.
	 */
	function schedule() {
		if ( timer ) {
			window.clearTimeout( timer );
		}

		timer = window.setTimeout( function () {
			timer = null;

			try {
				flush( false );
			} catch ( e ) {}
		}, DEBOUNCE );
	}

	try {
		scanAll( 0 );
		schedule();
	} catch ( e ) {}

	try {
		new window.MutationObserver( function ( mutations ) {
			try {
				var i;
				var j;
				var k;

				for ( i = 0; i < mutations.length; i++ ) {
					var added = mutations[ i ].addedNodes;

					for ( j = 0; j < added.length; j++ ) {
						var node = added[ j ];

						if ( 1 !== node.nodeType ) {
							continue;
						}

						if ( 'SCRIPT' === node.nodeName ) {
							scanScript( node, 1 );
						} else if ( node.querySelectorAll ) {
							var nested = node.querySelectorAll( 'script' );

							for ( k = 0; k < nested.length; k++ ) {
								scanScript( nested[ k ], 1 );
							}
						}
					}
				}

				schedule();
			} catch ( e ) {}
		} ).observe( document.documentElement, { childList: true, subtree: true } );
	} catch ( e ) {}

	try {
		new window.PerformanceObserver( function ( list ) {
			try {
				var entries = list.getEntries();
				var i;

				for ( i = 0; i < entries.length; i++ ) {
					var entry = entries[ i ];

					if ( -1 === INITIATORS.indexOf( entry.initiatorType ) ) {
						continue;
					}

					if ( ! /\.m?js(\?|$)/.test( entry.name ) ) {
						continue;
					}

					// newOnly: the observer is registered with buffered:true,
					// so its first callback replays every resource the page has
					// already loaded - including the ordinary static scripts
					// the opening scan has just recorded. Those must not be
					// re-flagged as dynamic. What is worth catching here is a
					// script that loaded but is *not* in document.scripts: one
					// injected and then removed from the DOM, a favourite trick
					// of skimmers, which the opening scan cannot see at all.
					add( { src: entry.name, kind: 'script', dyn: 1 }, true );
				}

				schedule();
			} catch ( e ) {}
		} ).observe( { type: 'resource', buffered: true } );
	} catch ( e ) {}

	try {
		window.addEventListener( 'pagehide', function () {
			try {
				if ( timer ) {
					window.clearTimeout( timer );
					timer = null;
				}

				flush( true );
			} catch ( e ) {}
		} );
	} catch ( e ) {}
}() );
