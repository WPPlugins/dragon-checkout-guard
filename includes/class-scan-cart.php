<?php
/**
 * An in-memory cart for the scan's own checkout loopback.
 *
 * @package DragonCheckoutGuard
 */

namespace DragonCheckoutGuard;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * WooCommerce redirects an empty-cart checkout to the cart, and a scan's
 * loopback is anonymous and cart-less, so without help a scan never reads
 * Checkout. For a request carrying a live scan token minted for Checkout
 * (`loopback` for the capture, `probe` for the header probe), this puts one
 * product in the cart, in memory only, before WooCommerce decides to
 * redirect, so the page renders the way a shopper with an item in the cart
 * sees it.
 *
 * Nothing persists:
 * - WooCommerce's session handler is swapped for `Scan_Session`, which
 *   never writes a `woocommerce_sessions` row and never sets a cookie;
 * - every WooCommerce cookie is refused for the request;
 * - the item goes in with `WC_Cart::set_cart_contents()`, not
 *   `add_to_cart()`, so no `woocommerce_add_to_cart` listener (persistent
 *   cart, analytics, cart abandonment) runs;
 * - the request is anonymous, so there is no persistent-cart user meta;
 * - no order is created, so no stock is reserved or held.
 *
 * An ordinary visitor never gets any of this: the token is 128 random bits,
 * minted server-side for one page, lives 60 seconds, and is consumed by the
 * first request that presents it. A request with the admin bar's
 * `admin` token (an administrator's own browser) is never touched.
 */
class Scan_Cart {

	/**
	 * Token purpose for the scan's tokenless-capture header probe.
	 */
	const PURPOSE_PROBE = 'probe';

	/**
	 * Token purposes that may get the scan cart.
	 */
	const SEEDING_PURPOSES = array( 'loopback', self::PURPOSE_PROBE );

	/**
	 * The only page key the scan cart is for.
	 */
	const PAGE_KEY = 'checkout';

	/**
	 * Response header telling the scan what the serving request did with
	 * the cart. It is not a monitored header.
	 */
	const STATE_HEADER = 'X-Dragon-Checkout-Guard-Cart';

	/**
	 * `STATE_HEADER` value: an item was put in the cart.
	 */
	const STATE_SEEDED = 'seeded';

	/**
	 * `STATE_HEADER` value: no product could go in the cart.
	 */
	const STATE_NO_PRODUCT = 'no-product';

	/**
	 * Candidate products read per page when choosing one.
	 */
	const CANDIDATE_LIMIT = 20;

	/**
	 * Pages of candidates read before giving up, so a catalogue whose first
	 * products are all free or unbuyable still finds one without the scan
	 * walking every product.
	 */
	const CANDIDATE_PAGES = 5;

	/**
	 * Whether this request's WooCommerce session is the in-memory one.
	 *
	 * @var bool
	 */
	private static bool $armed = false;

	/**
	 * Register the hooks. Front end only, like `Server_Capture`.
	 */
	public static function init_hooks(): void {
		add_filter( 'woocommerce_session_handler', array( __CLASS__, 'session_handler' ), PHP_INT_MAX );
		// Before `wc_template_redirect()` (priority 10), which sends an
		// empty-cart checkout to the cart.
		add_action( 'template_redirect', array( __CLASS__, 'maybe_seed' ), 0 );
	}

	/**
	 * Whether a request may get the scan cart. Pure.
	 *
	 * @param array<string,mixed>|null $payload   The request's token payload, or null without a live token.
	 * @param string|null              $page_key  The request's in-scope page key.
	 * @param bool                     $logged_in Whether a user is signed in.
	 * @param string                   $method    HTTP method.
	 * @return bool
	 */
	public static function may_seed( ?array $payload, ?string $page_key, bool $logged_in, string $method ): bool {
		if ( null === $payload || $logged_in || 'GET' !== strtoupper( $method ) || self::PAGE_KEY !== $page_key ) {
			return false;
		}

		return in_array( $payload['purpose'] ?? null, self::SEEDING_PURPOSES, true )
			&& self::PAGE_KEY === ( $payload['page_key'] ?? null );
	}

	/**
	 * Whether a product can stand in for a shopper's cart. Pure.
	 *
	 * It has to reach a checkout that takes payment: published, purchasable,
	 * in stock, a simple product or a single variation, with a price above
	 * zero (a zero total needs no payment, and gateways load nothing).
	 *
	 * @param array<string,mixed> $facts `type`, `status`, `purchasable`, `in_stock`, `price`.
	 * @return bool
	 */
	public static function product_eligible( array $facts ): bool {
		if ( ! in_array( $facts['type'] ?? '', array( 'simple', 'variation' ), true ) ) {
			return false;
		}

		if ( 'publish' !== ( $facts['status'] ?? '' ) || empty( $facts['purchasable'] ) || empty( $facts['in_stock'] ) ) {
			return false;
		}

		$price = (string) ( $facts['price'] ?? '' );

		return is_numeric( $price ) && (float) $price > 0;
	}

	/**
	 * The lowest-id eligible product among candidates, or 0. Pure.
	 *
	 * @param array<int,array<string,mixed>> $candidates Product facts, each with an `id`.
	 * @return int
	 */
	public static function choose( array $candidates ): int {
		$chosen = 0;

		foreach ( $candidates as $facts ) {
			$id = (int) ( $facts['id'] ?? 0 );

			if ( $id < 1 || ! self::product_eligible( $facts ) ) {
				continue;
			}

			if ( 0 === $chosen || $id < $chosen ) {
				$chosen = $id;
			}
		}

		return $chosen;
	}

	/**
	 * Swap in the in-memory session for a request carrying a live scan
	 * token for Checkout.
	 *
	 * WooCommerce picks its session handler on `init`, before the page is
	 * known, so this looks at the token without consuming it; `maybe_seed()`
	 * consumes it once the page is known to be Checkout. A request that
	 * only gets this far has a session that simply saves nothing.
	 *
	 * @param mixed $handler Session handler class name.
	 * @return mixed
	 */
	public static function session_handler( $handler ) {
		if ( ! class_exists( 'WC_Session_Handler' ) || ! is_string( $handler ) || ! is_a( $handler, 'WC_Session_Handler', true ) ) {
			return $handler;
		}

		$payload = Capture_Token::peek_request();

		if ( ! self::may_seed( $payload, self::PAGE_KEY, is_user_logged_in(), self::request_method() ) ) {
			return $handler;
		}

		require_once __DIR__ . '/class-scan-session.php';

		self::$armed = true;

		add_filter( 'woocommerce_set_cookie_enabled', '__return_false', PHP_INT_MAX );

		return Scan_Session::class;
	}

	/**
	 * Put one product in the in-memory cart on a scan's Checkout request.
	 */
	public static function maybe_seed(): void {
		if ( ! self::$armed || ! function_exists( 'WC' ) ) {
			return;
		}

		$session = WC()->session;
		$cart    = WC()->cart;

		if ( ! $session instanceof Scan_Session || ! $cart instanceof \WC_Cart ) {
			return;
		}

		// Resolve the page before consuming: a token spent on the wrong page
		// would cost the scan its capture.
		$page_key = Scope::current_page_key();

		if ( self::PAGE_KEY !== $page_key ) {
			return;
		}

		if ( ! self::may_seed( Capture_Token::from_request(), $page_key, is_user_logged_in(), self::request_method() ) ) {
			return;
		}

		$product = self::product();

		if ( null === $product ) {
			self::send_state( self::STATE_NO_PRODUCT );
			return;
		}

		$product_id   = $product->is_type( 'variation' ) ? $product->get_parent_id() : $product->get_id();
		$variation_id = $product->is_type( 'variation' ) ? $product->get_id() : 0;
		$variation    = $product->is_type( 'variation' ) ? $product->get_variation_attributes() : array();
		$item_key     = $cart->generate_cart_id( $product_id, $variation_id, $variation );

		$cart->set_cart_contents(
			array(
				$item_key => array(
					'key'          => $item_key,
					'product_id'   => $product_id,
					'variation_id' => $variation_id,
					'variation'    => $variation,
					'quantity'     => 1,
					'data'         => $product,
					'data_hash'    => function_exists( 'wc_get_cart_item_data_hash' ) ? wc_get_cart_item_data_hash( $product ) : '',
				),
			)
		);
		$cart->calculate_totals();

		self::send_state( $cart->is_empty() ? self::STATE_NO_PRODUCT : self::STATE_SEEDED );
	}

	/**
	 * The product that goes in the scan cart, or null when none can.
	 *
	 * @return \WC_Product|null
	 */
	private static function product(): ?\WC_Product {
		$default = self::default_product_id();

		/**
		 * Filters which product the scan puts in its in-memory cart to read
		 * Checkout. Return 0 to leave the cart empty, which on a stock store
		 * means the scan is redirected to the cart and does not read Checkout.
		 * The product must be published, purchasable, in stock and priced
		 * above zero, or it is not used.
		 *
		 * @param int $product_id Lowest-id eligible simple product, or 0 when there is none.
		 */
		$product_id = (int) apply_filters( 'dragoncheckoutguard_scan_cart_product', $default );

		if ( $product_id < 1 ) {
			return null;
		}

		$product = wc_get_product( $product_id );

		if ( ! $product instanceof \WC_Product || ! self::product_eligible( self::facts( $product ) ) ) {
			return null;
		}

		return $product;
	}

	/**
	 * The lowest-id eligible simple product, read a page of
	 * `CANDIDATE_LIMIT` at a time for up to `CANDIDATE_PAGES` pages.
	 *
	 * @return int Product id, or 0.
	 */
	private static function default_product_id(): int {
		if ( ! function_exists( 'wc_get_products' ) ) {
			return 0;
		}

		for ( $page = 1; $page <= self::CANDIDATE_PAGES; $page++ ) {
			$products = wc_get_products(
				array(
					'status'       => 'publish',
					'type'         => 'simple',
					'stock_status' => array( 'instock', 'onbackorder' ),
					'limit'        => self::CANDIDATE_LIMIT,
					'page'         => $page,
					'orderby'      => 'ID',
					'order'        => 'ASC',
				)
			);

			$products   = is_array( $products ) ? $products : array();
			$candidates = array();

			foreach ( $products as $product ) {
				if ( $product instanceof \WC_Product ) {
					$candidates[] = self::facts( $product );
				}
			}

			$chosen = self::choose( $candidates );

			if ( $chosen > 0 || count( $products ) < self::CANDIDATE_LIMIT ) {
				return $chosen;
			}
		}

		return 0;
	}

	/**
	 * The facts `product_eligible()` reads, from a product.
	 *
	 * @param \WC_Product $product Product.
	 * @return array<string,mixed>
	 */
	private static function facts( \WC_Product $product ): array {
		$status = $product->get_status();

		if ( $product->is_type( 'variation' ) ) {
			$parent = wc_get_product( $product->get_parent_id() );
			$status = $parent instanceof \WC_Product && 'publish' === $parent->get_status() && 'publish' === $status ? 'publish' : 'private';
		}

		return array(
			'id'          => $product->get_id(),
			'type'        => $product->get_type(),
			'status'      => $status,
			'purchasable' => $product->is_purchasable(),
			'in_stock'    => $product->is_in_stock(),
			'price'       => (string) $product->get_price(),
		);
	}

	/**
	 * Tell the scan what happened to the cart.
	 *
	 * @param string $state `STATE_SEEDED` or `STATE_NO_PRODUCT`.
	 */
	private static function send_state( string $state ): void {
		if ( ! headers_sent() ) {
			header( self::STATE_HEADER . ': ' . $state );
		}
	}

	/**
	 * The request's HTTP method, upper-cased.
	 *
	 * @return string
	 */
	private static function request_method(): string {
		return isset( $_SERVER['REQUEST_METHOD'] ) && is_string( $_SERVER['REQUEST_METHOD'] )
			? strtoupper( sanitize_key( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) )
			: 'GET';
	}
}
