<?php
/**
 * Admin page shell: title, scope warnings, tabs, active tab body.
 *
 * @package DragonCheckoutGuard
 * @var array $dragoncheckoutguard_view
 */

namespace DragonCheckoutGuard;

defined( 'ABSPATH' ) || exit;

?>
<div class="wrap dragon-ui dragon-ui--dense dragoncheckoutguard-wrap">
	<h1 class="dragon-title"><span class="dragon-mark" aria-hidden="true"></span><?php esc_html_e( 'Dragon Checkout Guard', 'dragon-checkout-guard' ); ?></h1>
	<p class="dragon-sub"><?php esc_html_e( 'Script inventory, authorisation and integrity observations for your payment pages - evidence supporting your PCI DSS 6.4.3 / 11.6.1 assessment.', 'dragon-checkout-guard' ); ?></p>

	<?php if ( null !== $dragoncheckoutguard_view['notice'] ) : ?>
		<div class="notice notice-<?php echo esc_attr( $dragoncheckoutguard_view['notice']['type'] ); ?> is-dismissible">
			<p><?php echo esc_html( $dragoncheckoutguard_view['notice']['message'] ); ?></p>
		</div>
	<?php endif; ?>

	<?php if ( ! $dragoncheckoutguard_view['has_scope'] ) : ?>
		<div class="dragon-finding dragon-finding--warning">
			<strong><?php esc_html_e( 'No payment pages in scope', 'dragon-checkout-guard' ); ?></strong>
			<p>
				<?php esc_html_e( 'Nothing is being watched. Enable a WooCommerce page, or add a custom path for your payment page, under Settings.', 'dragon-checkout-guard' ); ?>
			</p>
		</div>
	<?php endif; ?>

	<?php if ( ! $dragoncheckoutguard_view['woo_active'] ) : ?>
		<div class="notice notice-info inline">
			<p>
				<?php esc_html_e( 'WooCommerce is not active, so the Checkout, Cart, Order Pay and Add Payment Method pages cannot be resolved. Add the path of your payment page under Settings to watch it anyway.', 'dragon-checkout-guard' ); ?>
			</p>
		</div>
	<?php endif; ?>

	<?php if ( $dragoncheckoutguard_view['addon'] ) : ?>
		<div class="notice notice-warning inline">
			<p>
				<?php esc_html_e( 'Dragon Checkout Guard Pro is active. Email alerts are now built into Dragon Checkout Guard, so this plugin sends none while the add-on runs. Deactivate Dragon Checkout Guard Pro on the Plugins screen to use the built-in alerts.', 'dragon-checkout-guard' ); ?>
			</p>
		</div>
	<?php endif; ?>

	<?php if ( null !== $dragoncheckoutguard_view['alert'] ) : ?>
		<div class="dragon-finding dragon-finding--warning">
			<strong><?php esc_html_e( 'Change alert not delivered', 'dragon-checkout-guard' ); ?></strong>
			<p><?php echo esc_html( $dragoncheckoutguard_view['alert'] ); ?></p>
		</div>
	<?php endif; ?>

	<?php if ( $dragoncheckoutguard_view['tripped'] ) : ?>
		<div class="notice notice-warning inline">
			<p>
				<?php esc_html_e( 'The browser collector is paused: more runtime reports arrived in the last hour than the ingestion budget allows. Server-side capture is unaffected and the pause lifts automatically.', 'dragon-checkout-guard' ); ?>
			</p>
		</div>
	<?php endif; ?>

	<nav class="nav-tab-wrapper">
		<?php foreach ( $dragoncheckoutguard_view['tabs'] as $dragoncheckoutguard_slug => $dragoncheckoutguard_label ) : ?>
			<a
				href="<?php echo esc_url( Admin::url( array( 'tab' => $dragoncheckoutguard_slug ) ) ); ?>"
				class="nav-tab<?php echo $dragoncheckoutguard_view['active'] === $dragoncheckoutguard_slug ? ' nav-tab-active' : ''; ?>"
			><?php echo esc_html( (string) $dragoncheckoutguard_label ); ?></a>
		<?php endforeach; ?>
	</nav>

	<?php Admin::render_tab( (string) $dragoncheckoutguard_view['active'] ); ?>
</div>
