<?php
/**
 * First-run card, shown on Inventory while nothing has been captured yet.
 *
 * @package DragonCheckoutGuard
 * @var array $dragoncheckoutguard_view
 */

namespace DragonCheckoutGuard;

defined( 'ABSPATH' ) || exit;

$dragoncheckoutguard_first_key = '';

foreach ( array_keys( Scope::enabled_keys() ) as $dragoncheckoutguard_key ) {
	if ( is_string( Scope::url_for( $dragoncheckoutguard_key ) ) ) {
		$dragoncheckoutguard_first_key = $dragoncheckoutguard_key;
		break;
	}
}
?>
<div class="dragon-card dragon-firstrun">
	<h2><?php esc_html_e( 'Nothing captured yet', 'dragon-checkout-guard' ); ?></h2>
	<p>
		<?php esc_html_e( 'Open your checkout once, or run a scan, and every script element the page loads (external, inline, module preloads and import maps) is recorded here for you to authorise. Event-handler attributes and iframe srcdoc documents are not inventoried. Cross-origin gateway iframes (a hosted payment form on the provider\'s own domain) are outside this plugin\'s reach and are not inventoried.', 'dragon-checkout-guard' ); ?>
	</p>

	<div class="dragoncheckoutguard-actions">
		<?php if ( '' !== $dragoncheckoutguard_first_key ) : ?>
			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="dragoncheckoutguard-inline-form">
				<?php wp_nonce_field( 'dragoncheckoutguard_arm_capture' ); ?>
				<input type="hidden" name="action" value="dragoncheckoutguard_arm_capture" />
				<input type="hidden" name="page_key" value="<?php echo esc_attr( $dragoncheckoutguard_first_key ); ?>" />
				<button type="submit" class="button button-primary"><?php esc_html_e( 'Open &amp; capture checkout', 'dragon-checkout-guard' ); ?></button>
			</form>
		<?php endif; ?>

		<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="dragoncheckoutguard-inline-form">
			<?php wp_nonce_field( 'dragoncheckoutguard_scan_now' ); ?>
			<input type="hidden" name="action" value="dragoncheckoutguard_scan_now" />
			<button type="submit" class="button"><?php esc_html_e( 'Scan now', 'dragon-checkout-guard' ); ?></button>
		</form>
	</div>

	<?php if ( '' === $dragoncheckoutguard_first_key ) : ?>
		<p class="description">
			<?php esc_html_e( 'No in-scope page has a URL to open yet. Activate WooCommerce, or add a custom path under Settings.', 'dragon-checkout-guard' ); ?>
		</p>
	<?php endif; ?>

	<?php if ( $dragoncheckoutguard_view['progress']['running'] || $dragoncheckoutguard_view['just_queued'] ) : ?>
		<p class="dragoncheckoutguard-progress" data-dragoncheckoutguard-progress="1" data-dragoncheckoutguard-since="<?php echo esc_attr( (string) (int) ( $dragoncheckoutguard_view['queued_at'] ?? 0 ) ); ?>" aria-live="polite">
			<?php esc_html_e( 'Scanning…', 'dragon-checkout-guard' ); ?>
		</p>
	<?php endif; ?>
</div>
