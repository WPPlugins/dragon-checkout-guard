/**
 * Dragon Checkout Guard admin.
 *
 * Four small jobs, no jQuery: poll the scan-progress option while a scan
 * runs, drive the select-all checkbox, confirm a revoke, and fill a row's
 * authorisation fields from the known-provider suggestion.
 */
( function () {
	'use strict';

	var settings = window.dragonCheckoutGuard || {};
	var strings = settings.strings || {};
	var polls = 0;

	// A scan queued from this screen starts a beat later, so "not running"
	// on the first polls means "not started yet", not "finished". Only a
	// scan this page actually watched running is worth reloading for.
	var sawRunning = false;
	var startupPolls = 10;

	/**
	 * The progress element, if this screen has one.
	 *
	 * @return {Element|null} The element.
	 */
	function progressEl() {
		return document.querySelector( '[data-dragoncheckoutguard-progress]' );
	}

	/**
	 * This screen's URL with the one-shot notice params dropped.
	 *
	 * Reloading the queued-scan URL as-is would re-show "Scan queued" and
	 * set the just-queued marker again, so the poller would re-arm on a
	 * screen with no scan running and settle on "No progress reported"
	 * after a scan that actually succeeded.
	 *
	 * @return {string} The URL to load once the scan has finished.
	 */
	function finishedUrl() {
		var url;

		try {
			url = new window.URL( window.location.href );
		} catch ( e ) {
			return window.location.href;
		}

		url.searchParams.delete( 'notice' );
		url.searchParams.delete( 'count' );
		url.searchParams.delete( 'queued' );

		return url.toString();
	}

	/**
	 * Ask the server where the running scan has got to.
	 *
	 * @return {Promise<Object>} The decoded response.
	 */
	function fetchProgress() {
		var body = new FormData();

		var el = progressEl();

		body.append( 'action', 'dragoncheckoutguard_scan_progress' );
		body.append( 'nonce', settings.nonce );
		body.append( 'since', ( el && el.getAttribute( 'data-dragoncheckoutguard-since' ) ) || '0' );

		return fetch( settings.ajaxUrl, {
			method: 'POST',
			credentials: 'same-origin',
			body: body,
		} ).then( function ( response ) {
			return response.json();
		} );
	}

	/**
	 * Poll until the scan reports it has stopped running, then reload so the
	 * inventory shows what it found. Bounded: the progress option has no
	 * expiry, so a worker that died mid-scan would otherwise leave this
	 * spinning for ever.
	 */
	function poll() {
		var el = progressEl();

		if ( ! el ) {
			return;
		}

		if ( polls >= ( settings.maxPolls || 200 ) ) {
			el.textContent = strings.scanStalled || '';
			return;
		}

		polls++;

		fetchProgress()
			.then( function ( response ) {
				if ( ! response || ! response.success || ! response.data ) {
					el.textContent = strings.scanStalled || '';
					return;
				}

				var data = response.data;

				if ( ! data.running ) {
					// A scan that finished before the first poll, or between
					// two polls, was never seen running; the server says it
					// finished after it was queued.
					if ( sawRunning || data.finishedSince ) {
						el.textContent = strings.scanFinished || '';
						window.location.replace( finishedUrl() );
						return;
					}

					if ( polls >= startupPolls ) {
						el.textContent = strings.scanStalled || '';
						return;
					}

					window.setTimeout( poll, settings.pollInterval || 3000 );
					return;
				}

				sawRunning = true;

				// The server builds the whole line, so it is translated as
				// one sentence rather than assembled here.
				el.textContent = data.message || strings.scanning || '';

				window.setTimeout( poll, settings.pollInterval || 3000 );
			} )
			.catch( function () {
				el.textContent = strings.scanStalled || '';
			} );
	}

	/**
	 * Tick or untick every row checkbox with the header one.
	 */
	function bindSelectAll() {
		var master = document.querySelector( '[data-dragoncheckoutguard-select-all]' );

		if ( ! master ) {
			return;
		}

		master.addEventListener( 'change', function () {
			var boxes = document.querySelectorAll( '[data-dragoncheckoutguard-row-checkbox]' );

			Array.prototype.forEach.call( boxes, function ( box ) {
				box.checked = master.checked;
			} );
		} );
	}

	/**
	 * Confirm before anything destructive: a revoke drops an authorisation
	 * and its evidence back to New, and a bulk dismiss deletes every
	 * unconfirmed observation on the screen.
	 *
	 * Keyed off the attribute value, so a button with an unknown key still
	 * asks (with an empty prompt) rather than silently going through.
	 */
	function bindConfirms() {
		var messages = {
			revoke: strings.confirmRevoke,
			dismiss_all: strings.confirmDismissAll
		};

		var buttons = document.querySelectorAll( '[data-dragoncheckoutguard-confirm]' );

		Array.prototype.forEach.call( buttons, function ( button ) {
			button.addEventListener( 'click', function ( event ) {
				var key = button.getAttribute( 'data-dragoncheckoutguard-confirm' );

				if ( ! window.confirm( messages[ key ] || '' ) ) {
					event.preventDefault();
				}
			} );
		} );
	}

	/**
	 * Set one authorisation field, leaving it alone when the suggestion has
	 * nothing to say about it.
	 *
	 * @param {Element} fields The row's field wrapper.
	 * @param {string}  name   The field's name attribute.
	 * @param {*}       value  The suggested value.
	 */
	function setField( fields, name, value ) {
		var el = fields.querySelector( '[name="' + name + '"]' );

		if ( ! el || typeof value !== 'string' || value === '' ) {
			return;
		}

		el.value = value;
	}

	/**
	 * Select the suggested integrity method, but only when the form really
	 * offers it: setting a select to a value it has no option for silently
	 * blanks it, which would post an empty method.
	 *
	 * @param {Element} fields The row's field wrapper.
	 * @param {*}       value  The suggested method key.
	 */
	function setMethod( fields, value ) {
		var select = fields.querySelector( 'select[name="integrity_method"]' );

		if ( ! select || typeof value !== 'string' || value === '' ) {
			return;
		}

		var offered = Array.prototype.some.call( select.options, function ( option ) {
			return option.value === value;
		} );

		if ( offered ) {
			select.value = value;
		}
	}

	/**
	 * Fill a row's authorisation fields from the known-provider suggestion
	 * carried on the button that was clicked.
	 *
	 * Delegated from the document because the fields live inside a
	 * <details> panel, and the suggestion travels as JSON on the button
	 * rather than in a lookup table, so nothing has to be kept in sync.
	 *
	 * Owner is deliberately left alone: only the site knows who owns a
	 * script, and a guess there is worse than a blank.
	 */
	function bindPrefill() {
		document.addEventListener( 'click', function ( event ) {
			var target = event.target;

			if ( ! target || ! target.closest ) {
				return;
			}

			var button = target.closest( '[data-dragoncheckoutguard-prefill]' );

			if ( ! button ) {
				return;
			}

			// Scoped to this row's own form, never a walk up to the
			// document: a miss must do nothing rather than quietly fill the
			// bulk panel's copy of the same fields.
			var form = button.closest( 'form' );
			var fields = form ? form.querySelector( '.dragoncheckoutguard-fields' ) : null;

			if ( ! fields ) {
				return;
			}

			var suggestion;

			try {
				suggestion = JSON.parse( button.getAttribute( 'data-dragoncheckoutguard-prefill' ) || '' );
			} catch ( e ) {
				return;
			}

			if ( ! suggestion || typeof suggestion !== 'object' ) {
				return;
			}

			setField( fields, 'justification', suggestion.justification );
			setField( fields, 'provider', suggestion.provider );
			setField( fields, 'business_purpose', suggestion.purpose );
			setMethod( fields, suggestion.integrity_method );
		} );
	}

	document.addEventListener( 'DOMContentLoaded', function () {
		bindSelectAll();
		bindConfirms();
		bindPrefill();

		var el = progressEl();

		// Only poll when a scan is running or was just queued - the marker
		// the view sets. Polling an idle screen would reload it for nothing.
		if ( el && el.getAttribute( 'data-dragoncheckoutguard-progress' ) === '1' ) {
			window.setTimeout( poll, 1000 );
		}
	} );
}() );
