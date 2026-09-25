<?php
/**
 * The known-provider library: what a recognised checkout script is, and a
 * starting justification for it.
 *
 * @package DragonCheckoutGuard
 */

namespace DragonCheckoutGuard;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * A lookup from a script's src or enqueue handle to a known provider, used
 * to label a row and to offer the admin a first draft of the justification
 * they are about to record.
 *
 * It is a suggestion, never a decision: nothing here authorises a script,
 * and the admin edits the text before saving it as their own evidence. A
 * wrong suggestion is worse than none, so matching is deliberately narrow
 * and the most specific entry always wins.
 *
 * The table is built by `entries()` rather than held in a `const` so every
 * user-facing string is a literal argument to `__()` and is therefore picked
 * up by `wp i18n make-pot`. It is memoised, so the array is built once per
 * request however many rows the inventory shows.
 *
 * Matching itself is pure apart from `wp_parse_url()`, so it is unit tested
 * without a database.
 */
class Known_Providers {

	/**
	 * The built table, or null before the first call.
	 *
	 * @var array<int,array<string,mixed>>|null
	 */
	private static $entries = null;

	/**
	 * Shared note for anything that can pull further scripts onto the page.
	 *
	 * @return string
	 */
	private static function tag_note(): string {
		return __( 'A tag manager can inject any script into the payment page; every tag it loads must be individually justified. Consider excluding this container from checkout.', 'dragon-checkout-guard' );
	}

	/**
	 * Shared note for support widgets.
	 *
	 * @return string
	 */
	private static function chat_note(): string {
		return __( 'A chat widget can read the page it runs on. Keep it off the pages where card details are entered unless support genuinely needs it there.', 'dragon-checkout-guard' );
	}

	/**
	 * The library, for anything that wants to read the whole table.
	 *
	 * @return array<int,array<string,mixed>>
	 */
	public static function all(): array {
		return self::entries();
	}

	/**
	 * The library.
	 *
	 * Each entry:
	 * - `id`               Stable key for the entry.
	 * - `category`         A key of `category_label()` below.
	 * - `provider`         Display name, prefilled into the Provider field. A
	 *                      proper noun, so it is not translated.
	 * - `purpose`          Short business purpose, prefilled into Business purpose.
	 * - `justification`    First-draft justification, prefilled and then edited.
	 * - `integrity_method` A key of `Admin::integrity_methods()`.
	 * - `note`             Reviewer warning shown on the row pill, or ''.
	 * - `hosts`            Host specs: `host` or `host/path/prefix`. A host
	 *                      spec matches exactly or as a dot suffix, so
	 *                      `stripe.com` matches `js.stripe.com` but not
	 *                      `notstripe.com`.
	 * - `paths`            Path fragments matched anywhere in the src path,
	 *                      for scripts served from this site's own host.
	 * - `handles`          Enqueue-handle prefixes.
	 *
	 * @return array<int,array<string,mixed>>
	 */
	private static function entries(): array {
		if ( null !== self::$entries ) {
			return self::$entries;
		}

		self::$entries = array(
			array(
				'id'               => 'stripe',
				'category'         => 'payment',
				'provider'         => 'Stripe',
				'purpose'          => __( 'Payment form and tokenisation', 'dragon-checkout-guard' ),
				'justification'    => __( "Loaded by the Stripe gateway to render hosted card fields and tokenise card data on Stripe's origin; cannot be pinned with SRI (Stripe rotates the bundle)", 'dragon-checkout-guard' ),
				'integrity_method' => 'vendor_managed',
				'note'             => '',
				'hosts'            => array( 'js.stripe.com', 'checkout.stripe.com' ),
				'paths'            => array(),
				'handles'          => array( 'stripe', 'wc-stripe' ),
			),
			array(
				'id'               => 'stripe_radar',
				'category'         => 'fraud',
				'provider'         => 'Stripe Radar',
				'purpose'          => __( 'Fraud signals for the payment', 'dragon-checkout-guard' ),
				'justification'    => __( "Loaded by Stripe to collect device signals for Stripe Radar's fraud decision on this payment; the bundle is served and rotated by Stripe, so it is not pinned with SRI.", 'dragon-checkout-guard' ),
				'integrity_method' => 'vendor_managed',
				'note'             => '',
				'hosts'            => array( 'js.stripe.com/v3/fingerprinted', 'm.stripe.network' ),
				'paths'            => array(),
				'handles'          => array(),
			),
			array(
				'id'               => 'paypal',
				'category'         => 'payment',
				'provider'         => 'PayPal',
				'purpose'          => __( 'Payment buttons and approval flow', 'dragon-checkout-guard' ),
				'justification'    => __( "Loaded by the PayPal gateway to render the PayPal buttons and run the approval flow on PayPal's own origin; PayPal builds this bundle per request, so it is not pinned with SRI.", 'dragon-checkout-guard' ),
				'integrity_method' => 'vendor_managed',
				'note'             => '',
				'hosts'            => array( 'www.paypal.com/sdk/js', 'www.paypalobjects.com' ),
				'paths'            => array(),
				'handles'          => array(),
			),
			array(
				'id'               => 'braintree',
				'category'         => 'payment',
				'provider'         => 'Braintree',
				'purpose'          => __( 'Hosted card fields and tokenisation', 'dragon-checkout-guard' ),
				'justification'    => __( "Loaded by the Braintree gateway to render hosted card fields and exchange card details for a payment nonce on Braintree's origin; the bundle is versioned and updated by Braintree.", 'dragon-checkout-guard' ),
				'integrity_method' => 'vendor_managed',
				'note'             => '',
				'hosts'            => array( 'js.braintreegateway.com', 'assets.braintreegateway.com' ),
				'paths'            => array(),
				'handles'          => array(),
			),
			array(
				'id'               => 'adyen',
				'category'         => 'payment',
				'provider'         => 'Adyen',
				'purpose'          => __( 'Drop-in payment component', 'dragon-checkout-guard' ),
				'justification'    => __( "Loaded by the Adyen gateway to render the drop-in payment component so card details are entered against Adyen's origin; the bundle is versioned and updated by Adyen.", 'dragon-checkout-guard' ),
				'integrity_method' => 'vendor_managed',
				'note'             => '',
				'hosts'            => array( 'checkoutshopper-live.adyen.com', 'adyen.com' ),
				'paths'            => array(),
				'handles'          => array(),
			),
			array(
				'id'               => 'klarna',
				'category'         => 'payment',
				'provider'         => 'Klarna',
				'purpose'          => __( 'Klarna payment options and messaging', 'dragon-checkout-guard' ),
				'justification'    => __( "Loaded by the Klarna gateway to render Klarna's payment options and on-site messaging; the bundle is served and updated by Klarna.", 'dragon-checkout-guard' ),
				'integrity_method' => 'vendor_managed',
				'note'             => '',
				'hosts'            => array( 'x.klarnacdn.net', 'js.klarna.com' ),
				'paths'            => array(),
				'handles'          => array(),
			),
			array(
				'id'               => 'mollie',
				'category'         => 'payment',
				'provider'         => 'Mollie',
				'purpose'          => __( 'Hosted card component', 'dragon-checkout-guard' ),
				'justification'    => __( "Loaded by the Mollie gateway to render Mollie's hosted card component so card details are entered against Mollie's origin; the bundle is served and updated by Mollie.", 'dragon-checkout-guard' ),
				'integrity_method' => 'vendor_managed',
				'note'             => '',
				'hosts'            => array( 'js.mollie.com' ),
				'paths'            => array(),
				'handles'          => array(),
			),
			array(
				'id'               => 'square',
				'category'         => 'payment',
				'provider'         => 'Square',
				'purpose'          => __( 'Hosted card form and tokenisation', 'dragon-checkout-guard' ),
				'justification'    => __( "Loaded by the Square gateway to render Square's hosted card form and tokenise card details on Square's origin; the bundle is served and updated by Square.", 'dragon-checkout-guard' ),
				'integrity_method' => 'vendor_managed',
				'note'             => '',
				'hosts'            => array( 'js.squareup.com', 'web.squarecdn.com' ),
				'paths'            => array(),
				'handles'          => array(),
			),
			array(
				'id'               => 'google_pay',
				'category'         => 'payment',
				'provider'         => 'Google Pay',
				'purpose'          => __( 'Google Pay button and payment sheet', 'dragon-checkout-guard' ),
				'justification'    => __( 'Loaded to offer Google Pay at checkout: it renders the Google Pay button and opens the payment sheet, and the bundle is served and updated by Google.', 'dragon-checkout-guard' ),
				'integrity_method' => 'vendor_managed',
				'note'             => '',
				'hosts'            => array( 'pay.google.com' ),
				'paths'            => array(),
				'handles'          => array(),
			),
			array(
				'id'               => 'apple_pay',
				'category'         => 'payment',
				'provider'         => 'Apple Pay',
				'purpose'          => __( 'Apple Pay button and payment sheet', 'dragon-checkout-guard' ),
				'justification'    => __( 'Loaded to offer Apple Pay at checkout: it renders the Apple Pay button and opens the payment sheet, and the bundle is served and updated by Apple.', 'dragon-checkout-guard' ),
				'integrity_method' => 'vendor_managed',
				'note'             => '',
				'hosts'            => array( 'applepay.cdn-apple.com' ),
				'paths'            => array(),
				'handles'          => array(),
			),
			array(
				'id'               => 'woopayments',
				'category'         => 'payment',
				'provider'         => 'WooPayments',
				'purpose'          => __( 'Payment fields and tokenisation', 'dragon-checkout-guard' ),
				'justification'    => __( 'Shipped by the WooPayments plugin to render the payment fields and tokenise card details; it is served from this site and updated with the plugin.', 'dragon-checkout-guard' ),
				'integrity_method' => 'hash_monitored',
				'note'             => '',
				'hosts'            => array(),
				'paths'            => array( 'plugins/woocommerce-payments/' ),
				'handles'          => array( 'wcpay' ),
			),
			array(
				'id'               => 'woocommerce',
				'category'         => 'wordpress',
				'provider'         => 'WooCommerce',
				'purpose'          => __( 'Store front end', 'dragon-checkout-guard' ),
				'justification'    => __( 'Shipped by WooCommerce core; updated with the plugin', 'dragon-checkout-guard' ),
				'integrity_method' => 'hash_monitored',
				'note'             => '',
				'hosts'            => array(),
				'paths'            => array( 'plugins/woocommerce/' ),
				'handles'          => array( 'wc-', 'woocommerce', 'wc-blocks' ),
			),
			array(
				'id'               => 'google_tag_manager',
				'category'         => 'tag_manager',
				'provider'         => 'Google Tag Manager',
				'purpose'          => __( 'Tag container', 'dragon-checkout-guard' ),
				'justification'    => __( "Loaded to run the site's Google Tag Manager container. Record which tags the container is allowed to load on the payment pages, and review it again whenever the container changes.", 'dragon-checkout-guard' ),
				'integrity_method' => 'vendor_managed',
				'note'             => self::tag_note(),
				'hosts'            => array( 'www.googletagmanager.com' ),
				'paths'            => array(),
				'handles'          => array(),
			),
			array(
				'id'               => 'google_analytics',
				'category'         => 'analytics',
				'provider'         => 'Google Analytics',
				'purpose'          => __( 'Site analytics', 'dragon-checkout-guard' ),
				'justification'    => __( 'Loaded to record page and event analytics. It is not needed to take a payment, so drop it from the payment pages unless the measurement is genuinely required there.', 'dragon-checkout-guard' ),
				'integrity_method' => 'vendor_managed',
				'note'             => '',
				'hosts'            => array( 'www.google-analytics.com', 'googletagmanager.com/gtag/js' ),
				'paths'            => array(),
				'handles'          => array(),
			),
			array(
				'id'               => 'meta_pixel',
				'category'         => 'analytics',
				'provider'         => 'Meta Pixel',
				'purpose'          => __( 'Advertising measurement', 'dragon-checkout-guard' ),
				'justification'    => __( 'Loaded to measure advertising conversions. It is not needed to take a payment, so drop it from the payment pages unless the measurement is genuinely required there.', 'dragon-checkout-guard' ),
				'integrity_method' => 'vendor_managed',
				'note'             => self::tag_note(),
				'hosts'            => array( 'connect.facebook.net' ),
				'paths'            => array(),
				'handles'          => array(),
			),
			array(
				'id'               => 'hotjar',
				'category'         => 'analytics',
				'provider'         => 'Hotjar',
				'purpose'          => __( 'Session recording and heatmaps', 'dragon-checkout-guard' ),
				'justification'    => __( 'Loaded to record sessions and build heatmaps. It is not needed to take a payment; if it stays on the payment pages, confirm every input is masked.', 'dragon-checkout-guard' ),
				'integrity_method' => 'vendor_managed',
				'note'             => __( 'Session recording on a payment page records keystrokes; confirm it is masked or excluded', 'dragon-checkout-guard' ),
				'hosts'            => array( 'static.hotjar.com', 'script.hotjar.com' ),
				'paths'            => array(),
				'handles'          => array(),
			),
			array(
				'id'               => 'intercom',
				'category'         => 'chat',
				'provider'         => 'Intercom',
				'purpose'          => __( 'Customer chat widget', 'dragon-checkout-guard' ),
				'justification'    => __( 'Loaded to offer live chat support during checkout; the widget is served and updated by Intercom.', 'dragon-checkout-guard' ),
				'integrity_method' => 'vendor_managed',
				'note'             => self::chat_note(),
				'hosts'            => array( 'widget.intercom.io', 'js.intercomcdn.com' ),
				'paths'            => array(),
				'handles'          => array(),
			),
			array(
				'id'               => 'zendesk',
				'category'         => 'chat',
				'provider'         => 'Zendesk',
				'purpose'          => __( 'Customer chat widget', 'dragon-checkout-guard' ),
				'justification'    => __( 'Loaded to offer live chat support during checkout; the widget is served and updated by Zendesk.', 'dragon-checkout-guard' ),
				'integrity_method' => 'vendor_managed',
				'note'             => self::chat_note(),
				'hosts'            => array( 'static.zdassets.com' ),
				'paths'            => array(),
				'handles'          => array(),
			),
			array(
				'id'               => 'livechat',
				'category'         => 'chat',
				'provider'         => 'LiveChat',
				'purpose'          => __( 'Customer chat widget', 'dragon-checkout-guard' ),
				'justification'    => __( 'Loaded to offer live chat support during checkout; the widget is served and updated by LiveChat.', 'dragon-checkout-guard' ),
				'integrity_method' => 'vendor_managed',
				'note'             => self::chat_note(),
				'hosts'            => array( 'cdn.livechatinc.com' ),
				'paths'            => array(),
				'handles'          => array(),
			),
			array(
				'id'               => 'threatmetrix',
				'category'         => 'fraud',
				'provider'         => 'ThreatMetrix',
				'purpose'          => __( 'Device fingerprinting for fraud checks', 'dragon-checkout-guard' ),
				'justification'    => __( 'Loaded by the fraud-screening service to profile the device behind the order before the payment is taken; the bundle is served and updated by the vendor.', 'dragon-checkout-guard' ),
				'integrity_method' => 'vendor_managed',
				'note'             => '',
				'hosts'            => array( 'h.online-metrix.net' ),
				'paths'            => array(),
				'handles'          => array(),
			),
		);

		return self::$entries;
	}

	/**
	 * The known provider behind a script, or null when nothing in the
	 * library recognises it.
	 *
	 * Most specific wins: a host spec that also names a path prefix beats a
	 * bare host on the same host, which is what separates the tag container
	 * on `googletagmanager.com` from `gtag/js` sitting beside it. A host
	 * match is final, so a Stripe bundle enqueued under a WooCommerce handle
	 * is still reported as Stripe.
	 *
	 * A plugin-directory path or an enqueue handle proves nothing about a
	 * script served from somebody else's host: anyone can publish a file at
	 * `/wp-content/plugins/woocommerce/...` or enqueue a script under the
	 * handle `stripe`. Those two fallbacks therefore only apply to a script
	 * with no host (inline or relative) or one served from one of the
	 * site's own hosts, compared exactly and case-insensitively - a
	 * subdomain or a CDN host is not the site unless the caller says so.
	 *
	 * The handle is taken on trust, so a caller holding a stored row passes
	 * it through `match_row()`, which drops any handle that came from page
	 * markup rather than WordPress's script registry.
	 *
	 * @param string|null        $src        Normalised script src, or null for an inline script.
	 * @param string|null        $handle     Enqueue handle, when one is known.
	 * @param array<string>|null $site_hosts The site's own hosts; null reads them from
	 *                                       `home_url()`, `site_url()`, `content_url()` and `plugins_url()`.
	 * @return array{id:string,category:string,provider:string,purpose:string,justification:string,integrity_method:string,note:string}|null
	 */
	public static function match( ?string $src, ?string $handle, ?array $site_hosts = null ): ?array {
		$src  = null === $src ? '' : trim( $src );
		$host = '';
		$path = '';

		$site = '';

		if ( '' !== $src ) {
			// Host, port and path as a browser parses them, so a stored src
			// recorded before srcs were normalised that way (`evil.com\@js.
			// stripe.com`) is judged by where the browser really loaded it.
			$site = Url_Normaliser::site( $src );
			$full = '' !== $site ? Url_Normaliser::path_of( $src ) : null;

			if ( null !== $full ) {
				$host = strtolower( (string) preg_replace( '/:\d+$/', '', $site ) );
				// Dot segments in every spelling a browser or server
				// resolves (`%2e%2e`, `..\`, `..%2f`) are resolved before
				// matching, so a path that passes through
				// `plugins/woocommerce/` on its way to somewhere else is not
				// labelled WooCommerce.
				$path = Url_Normaliser::served_path( $full );
			} elseif ( 0 === strpos( $src, '/' ) ) {
				// A root-relative src is the site's own path. Any other text
				// (a `data:` URI, a src nothing could parse) names no
				// directory the site serves.
				$path = Url_Normaliser::served_path( (string) wp_parse_url( $src, PHP_URL_PATH ) );
			}
		}

		$found = '' !== $host ? self::match_host( $host, $path ) : null;

		if ( null !== $found ) {
			return self::present( $found );
		}

		if ( '' !== $site && ! in_array( $site, self::normalise_sites( $site_hosts ), true ) ) {
			return null;
		}

		if ( '' !== $path ) {
			$found = self::match_path( $path );
		}

		if ( null === $found && null !== $handle && '' !== $handle ) {
			$found = self::match_handle( strtolower( $handle ) );
		}

		return null === $found ? null : self::present( $found );
	}

	/**
	 * The known provider behind a stored `dcg_scripts` row, trusting its
	 * handle only where WordPress itself vouched for it.
	 *
	 * @param array<string,mixed>            $row        The `dcg_scripts` row.
	 * @param array<string,array<int,string>> $pages      This row's `page_key => source types`
	 *                                                   map, from `Script_Store::pages_for()`.
	 * @param array<string>|null             $site_hosts As for `match()`.
	 * @return array{id:string,category:string,provider:string,purpose:string,justification:string,integrity_method:string,note:string}|null
	 */
	public static function match_row( array $row, array $pages, ?array $site_hosts = null ): ?array {
		$src = isset( $row['src'] ) && is_string( $row['src'] ) && '' !== $row['src'] ? $row['src'] : null;

		return self::match( $src, self::trusted_handle( $row, $pages ), $site_hosts );
	}

	/**
	 * A row's handle, or null when nothing but the page itself vouches for it.
	 *
	 * The stored handle can come from three places. The `registry` tier reads
	 * it from WordPress's script registry, which page output cannot write to.
	 * The `html` tier reads it from the rendered markup: an inline block's
	 * `id="{handle}-js-extra|before|after|translations"`, or an importmap
	 * specifier - both attributes anything on the page can print, so
	 * `<script id="stripe-js-extra">` would otherwise earn Stripe's label and
	 * justification. A browser-confirmed row never carries one.
	 *
	 * So a handle is used only when the `registry` tier has recorded the row
	 * too. An inline block's key is built from its handle and position, so a
	 * registry sighting of that key proves WordPress printed that exact
	 * handle's block. An `importmap` row keeps the specifier it was first
	 * recorded with even after the registry sees the same src as a module,
	 * so its handle is never used.
	 *
	 * @param array<string,mixed>            $row   The `dcg_scripts` row.
	 * @param array<string,array<int,string>> $pages This row's `page_key => source types` map.
	 * @return string|null
	 */
	public static function trusted_handle( array $row, array $pages ): ?string {
		$handle = isset( $row['handle'] ) && is_string( $row['handle'] ) ? $row['handle'] : '';

		if ( '' === $handle || 'importmap' === ( $row['kind'] ?? '' ) ) {
			return null;
		}

		foreach ( $pages as $types ) {
			if ( is_array( $types ) && in_array( 'registry', $types, true ) ) {
				return $handle;
			}
		}

		return null;
	}

	/**
	 * The sites this site serves its own scripts from, as
	 * `Url_Normaliser::site()` writes them (host, plus a non-default port).
	 *
	 * @return array<int,string>
	 */
	private static function site_hosts(): array {
		$hosts = array();

		foreach ( array( 'home_url', 'site_url', 'content_url', 'plugins_url' ) as $source ) {
			if ( ! function_exists( $source ) ) {
				continue;
			}

			$site = Url_Normaliser::site( (string) $source() );

			if ( '' !== $site ) {
				$hosts[] = $site;
			}
		}

		return array_values( array_unique( $hosts ) );
	}

	/**
	 * A caller's list of the site's hosts in `Url_Normaliser::site()` form,
	 * or the site's own when there is none.
	 *
	 * @param array<string>|null $site_hosts Hosts (optionally `host:port`), or null.
	 * @return array<int,string>
	 */
	private static function normalise_sites( ?array $site_hosts ): array {
		if ( null === $site_hosts ) {
			return self::site_hosts();
		}

		$sites = array();

		foreach ( $site_hosts as $host ) {
			$site = Url_Normaliser::site( '//' . ltrim( (string) $host, '/' ) );

			if ( '' !== $site ) {
				$sites[] = $site;
			}
		}

		return $sites;
	}

	/**
	 * The pill variant for a category.
	 *
	 * Payment, WordPress and fraud scripts belong on a payment page, so they
	 * are informational. A tag manager, analytics or a chat widget does not
	 * have to be there and gets the warning tint. An unlisted category falls
	 * back to `info` so the row can never emit a class the kit has not got.
	 *
	 * @param string $category Category key.
	 * @return string
	 */
	public static function category_variant( string $category ): string {
		$variants = array(
			'payment'     => 'info',
			'wordpress'   => 'info',
			'fraud'       => 'info',
			'tag_manager' => 'warning',
			'analytics'   => 'warning',
			'chat'        => 'warning',
		);

		return $variants[ $category ] ?? 'info';
	}

	/**
	 * The human label for a category, falling back to the key itself.
	 *
	 * @param string $category Category key.
	 * @return string
	 */
	public static function category_label( string $category ): string {
		$labels = array(
			'payment'     => __( 'Payment', 'dragon-checkout-guard' ),
			'wordpress'   => __( 'WordPress', 'dragon-checkout-guard' ),
			'fraud'       => __( 'Fraud checks', 'dragon-checkout-guard' ),
			'tag_manager' => __( 'Tag manager', 'dragon-checkout-guard' ),
			'analytics'   => __( 'Analytics', 'dragon-checkout-guard' ),
			'chat'        => __( 'Chat', 'dragon-checkout-guard' ),
		);

		return $labels[ $category ] ?? $category;
	}

	/**
	 * The best host-spec match, scored so a longer path prefix, then a
	 * longer host, wins.
	 *
	 * @param string $host Lower-case src host.
	 * @param string $path Src path.
	 * @return array<string,mixed>|null
	 */
	private static function match_host( string $host, string $path ): ?array {
		$best       = null;
		$best_score = -1;

		foreach ( self::entries() as $entry ) {
			foreach ( $entry['hosts'] as $spec ) {
				$slash     = strpos( $spec, '/' );
				$spec_host = false === $slash ? $spec : substr( $spec, 0, $slash );
				$spec_path = false === $slash ? '' : substr( $spec, $slash );

				if ( ! self::host_matches( $host, strtolower( $spec_host ) ) ) {
					continue;
				}

				// Paths are compared case-sensitively: only the host part of
				// a URL is case-insensitive.
				if ( '' !== $spec_path && 0 !== strpos( $path, $spec_path ) ) {
					continue;
				}

				$score = ( strlen( $spec_path ) * 1000 ) + strlen( $spec_host );

				if ( $score > $best_score ) {
					$best       = $entry;
					$best_score = $score;
				}
			}
		}

		return $best;
	}

	/**
	 * Whether a src host is, or sits under, an entry's host.
	 *
	 * Exact or dot suffix only, so `adyen.com` matches `pay.adyen.com` but
	 * never `notadyen.com`.
	 *
	 * @param string $host      Lower-case src host.
	 * @param string $spec_host Lower-case entry host.
	 * @return bool
	 */
	private static function host_matches( string $host, string $spec_host ): bool {
		if ( '' === $spec_host ) {
			return false;
		}

		if ( $host === $spec_host ) {
			return true;
		}

		$suffix = '.' . $spec_host;

		return strlen( $host ) > strlen( $suffix )
			&& substr( $host, -strlen( $suffix ) ) === $suffix;
	}

	/**
	 * The entry for the plugin folder a site path is served from, when the
	 * path is below this install's real plugins directory URL
	 * (`plugins_url()`, see Site_Paths) - never a folder name found anywhere
	 * else in it, so `/wp-content/uploads/x/plugins/woocommerce/skim.js` is
	 * not WooCommerce. Each entry's `paths` names whole folders
	 * (`plugins/<folder>/`), so `woocommerce-payments` is never read as
	 * `woocommerce`.
	 *
	 * @param string $path Src path, dot segments already resolved.
	 * @return array<string,mixed>|null
	 */
	private static function match_path( string $path ): ?array {
		$paths = Site_Paths::map();
		$below = Site_Paths::remainder( $path, $paths['plugins']['path'] );

		if ( null === $below || 1 !== preg_match( '#^/([^/]+)/#', $below, $matches ) ) {
			return null;
		}

		$folder = 'plugins/' . $matches[1] . '/';

		foreach ( self::entries() as $entry ) {
			if ( in_array( $folder, $entry['paths'], true ) ) {
				return $entry;
			}
		}

		return null;
	}

	/**
	 * The best handle-prefix match, longest prefix first.
	 *
	 * Longest wins for a reason: `wc-stripe-payment-request` starts with
	 * WooCommerce's `wc-`, and attributing a gateway's script to "shipped by
	 * WooCommerce core" would put a false statement in the admin's record.
	 *
	 * @param string $handle Lower-case enqueue handle.
	 * @return array<string,mixed>|null
	 */
	private static function match_handle( string $handle ): ?array {
		$best       = null;
		$best_score = -1;

		foreach ( self::entries() as $entry ) {
			foreach ( $entry['handles'] as $prefix ) {
				if ( '' === $prefix || 0 !== strpos( $handle, $prefix ) ) {
					continue;
				}

				if ( strlen( $prefix ) > $best_score ) {
					$best       = $entry;
					$best_score = strlen( $prefix );
				}
			}
		}

		return $best;
	}

	/**
	 * An entry reduced to the fields a screen shows.
	 *
	 * @param array<string,mixed> $entry Library entry.
	 * @return array{id:string,category:string,provider:string,purpose:string,justification:string,integrity_method:string,note:string}
	 */
	private static function present( array $entry ): array {
		return array(
			'id'               => (string) $entry['id'],
			'category'         => (string) $entry['category'],
			'provider'         => (string) $entry['provider'],
			'purpose'          => (string) $entry['purpose'],
			'justification'    => (string) $entry['justification'],
			'integrity_method' => (string) $entry['integrity_method'],
			'note'             => (string) $entry['note'],
		);
	}
}
