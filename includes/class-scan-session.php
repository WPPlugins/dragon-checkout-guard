<?php
/**
 * A WooCommerce session that lives only in memory.
 *
 * Loaded by `Scan_Cart::session_handler()` only when WooCommerce's own
 * handler class exists.
 *
 * @package DragonCheckoutGuard
 */

namespace DragonCheckoutGuard;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * The scan's Checkout request gets this in place of WooCommerce's handler:
 * reads and writes work for the rest of the request, but it registers no
 * hooks, never touches the `woocommerce_sessions` table, never sets or
 * clears a cookie, and never reports a session a later request could pick
 * up. Everything is forgotten when the request ends.
 */
class Scan_Session extends \WC_Session_Handler {

	/**
	 * Start an empty guest session with a fresh id.
	 */
	public function init() {
		$this->_customer_id = $this->generate_customer_id();
		$this->_data        = array();
		$this->_dirty       = false;
	}

	/**
	 * No cookie, so nothing to read.
	 */
	public function init_session_cookie() {
		$this->init();
	}

	/**
	 * No session cookie is ever set.
	 *
	 * @param bool $set Ignored.
	 */
	public function set_customer_session_cookie( $set ) {
		unset( $set );
	}

	/**
	 * There is never a session a later request could resume.
	 *
	 * @return bool
	 */
	public function has_session() {
		return false;
	}

	/**
	 * No cookie to read.
	 *
	 * @return bool
	 */
	public function get_session_cookie() {
		return false;
	}

	/**
	 * Nothing is stored.
	 *
	 * @param string|mixed $old_session_key Ignored.
	 */
	public function save_data( $old_session_key = '' ) {
		unset( $old_session_key );
		$this->_dirty = false;
	}

	/**
	 * Forget the in-memory data.
	 */
	public function destroy_session() {
		$this->forget_session();
	}

	/**
	 * Forget the in-memory data, without a cookie or a table write.
	 */
	public function forget_session() {
		$this->_data        = array();
		$this->_dirty       = false;
		$this->_customer_id = $this->generate_customer_id();
	}

	/**
	 * No stored session to read.
	 *
	 * @param string $customer_id   Ignored.
	 * @param mixed  $default_value Returned as is.
	 * @return mixed
	 */
	public function get_session( $customer_id, $default_value = false ) {
		unset( $customer_id );

		return $default_value;
	}

	/**
	 * No stored session to delete.
	 *
	 * @param string $customer_id Ignored.
	 */
	public function delete_session( $customer_id ) {
		unset( $customer_id );
	}

	/**
	 * No stored session to touch.
	 *
	 * @param string $customer_id Ignored.
	 * @param int    $timestamp   Ignored.
	 */
	public function update_session_timestamp( $customer_id, $timestamp ) {
		unset( $customer_id, $timestamp );
	}

	/**
	 * Nothing to clean up.
	 */
	public function cleanup_sessions() {
	}

	/**
	 * Nothing to destroy.
	 */
	public function destroy_session_if_empty() {
	}
}
