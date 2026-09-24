<?php
/**
 * Pages tab: one card per recognised payment page.
 *
 * @package DragonCheckoutGuard
 * @var array $dragoncheckoutguard_view
 */

namespace DragonCheckoutGuard;

defined( 'ABSPATH' ) || exit;

$dragoncheckoutguard_post = admin_url( 'admin-post.php' );
?>

<div class="dragon-finding dragon-finding--ok">
	<strong><?php esc_html_e( 'What is in scope', 'dragon-checkout-guard' ); ?></strong>
	<p>
		<?php esc_html_e( 'These are the pages this plugin captures scripts and response headers from - the pages that make up your PCI DSS 6.4.3 / 11.6.1 evidence. A payment form served inside a cross-origin gateway iframe runs on the provider\'s own domain: its contents cannot be read from here and are not inventoried. That distinction is what separates a SAQ A page from a SAQ A-EP one, so record which model you use in your assessment.', 'dragon-checkout-guard' ); ?>
	</p>
</div>

<div class="dragoncheckoutguard-cards">
	<?php foreach ( $dragoncheckoutguard_view['cards'] as $dragoncheckoutguard_card ) : ?>
		<?php
		$dragoncheckoutguard_capture = $dragoncheckoutguard_card['last_capture'];
		$dragoncheckoutguard_report  = (string) $dragoncheckoutguard_card['last_report'];
		$dragoncheckoutguard_stale   = false;
		$dragoncheckoutguard_issue   = Admin::scan_issue( (array) $dragoncheckoutguard_card['last_scan'] );

		if ( $dragoncheckoutguard_view['collector_enabled'] && $dragoncheckoutguard_card['enabled'] ) {
			$dragoncheckoutguard_report_ts = '' === $dragoncheckoutguard_report ? false : strtotime( $dragoncheckoutguard_report . ' UTC' );
			$dragoncheckoutguard_stale     = false === $dragoncheckoutguard_report_ts || $dragoncheckoutguard_report_ts < ( time() - DAY_IN_SECONDS );
		}
		?>
		<div class="dragon-card dragoncheckoutguard-page-card">
			<h2>
				<?php echo esc_html( Admin::page_label( (string) $dragoncheckoutguard_card['key'] ) ); ?>
				<?php if ( $dragoncheckoutguard_card['enabled'] ) : ?>
					<?php Admin::pill( 'ok', __( 'in scope', 'dragon-checkout-guard' ) ); ?>
				<?php else : ?>
					<?php Admin::pill( 'muted', __( 'not watched', 'dragon-checkout-guard' ) ); ?>
				<?php endif; ?>
			</h2>

			<p>
				<?php if ( is_string( $dragoncheckoutguard_card['url'] ) ) : ?>
					<a href="<?php echo esc_url( (string) $dragoncheckoutguard_card['url'] ); ?>" target="_blank" rel="noopener noreferrer">
						<code class="dragon-mono dragoncheckoutguard-wrap-anywhere"><?php echo esc_html( (string) $dragoncheckoutguard_card['url'] ); ?></code>
					</a>
					<?php if ( $dragoncheckoutguard_card['https'] ) : ?>
						<?php Admin::pill( 'ok', __( 'HTTPS', 'dragon-checkout-guard' ) ); ?>
					<?php else : ?>
						<?php Admin::pill( 'broken', __( 'not HTTPS', 'dragon-checkout-guard' ) ); ?>
					<?php endif; ?>
				<?php else : ?>
					<span class="dragoncheckoutguard-muted"><?php esc_html_e( 'No fixed URL - Order Pay needs a real order, and WooCommerce pages need WooCommerce active.', 'dragon-checkout-guard' ); ?></span>
				<?php endif; ?>
			</p>

			<ul class="dragoncheckoutguard-kv">
				<li>
					<span><?php esc_html_e( 'Scripts recorded', 'dragon-checkout-guard' ); ?></span>
					<?php echo esc_html( number_format_i18n( (int) $dragoncheckoutguard_card['scripts'] ) ); ?>
				</li>
				<li>
					<span><?php esc_html_e( 'Last capture', 'dragon-checkout-guard' ); ?></span>
					<?php if ( empty( $dragoncheckoutguard_capture['time'] ) ) : ?>
						<?php esc_html_e( 'Never', 'dragon-checkout-guard' ); ?>
					<?php else : ?>
						<span title="<?php echo esc_attr( Admin::absolute( (string) $dragoncheckoutguard_capture['time'] ) ); ?>">
							<?php echo esc_html( Admin::ago( (string) $dragoncheckoutguard_capture['time'] ) ); ?>
						</span>
						<?php Admin::pill( 'muted', 'full' === (string) ( $dragoncheckoutguard_capture['mode'] ?? '' ) ? __( 'full', 'dragon-checkout-guard' ) : __( 'passive', 'dragon-checkout-guard' ) ); ?>
					<?php endif; ?>
				</li>
				<li>
					<span><?php esc_html_e( 'Last browser report', 'dragon-checkout-guard' ); ?></span>
					<?php echo esc_html( Admin::ago( $dragoncheckoutguard_report ) ); ?>
					<?php if ( $dragoncheckoutguard_stale ) : ?>
						<?php Admin::pill( 'warning', __( 'none in 24 h', 'dragon-checkout-guard' ) ); ?>
					<?php endif; ?>
				</li>
				<?php if ( null !== $dragoncheckoutguard_issue ) : ?>
					<li>
						<span><?php esc_html_e( 'Last scan', 'dragon-checkout-guard' ); ?></span>
						<?php Admin::pill( $dragoncheckoutguard_issue['variant'], $dragoncheckoutguard_issue['label'] ); ?>
						<?php if ( '' !== $dragoncheckoutguard_issue['message'] ) : ?>
							<span class="dragoncheckoutguard-muted"><?php echo esc_html( $dragoncheckoutguard_issue['message'] ); ?></span>
						<?php endif; ?>
					</li>
				<?php endif; ?>
			</ul>

			<?php if ( $dragoncheckoutguard_card['enabled'] && is_string( $dragoncheckoutguard_card['url'] ) ) : ?>
				<form method="post" action="<?php echo esc_url( $dragoncheckoutguard_post ); ?>" class="dragoncheckoutguard-inline-form">
					<?php wp_nonce_field( 'dragoncheckoutguard_arm_capture' ); ?>
					<input type="hidden" name="action" value="dragoncheckoutguard_arm_capture" />
					<input type="hidden" name="tab" value="pages" />
					<input type="hidden" name="page_key" value="<?php echo esc_attr( (string) $dragoncheckoutguard_card['key'] ); ?>" />
					<button type="submit" class="button"><?php esc_html_e( 'Open &amp; capture', 'dragon-checkout-guard' ); ?></button>
				</form>
				<?php if ( 'checkout' === (string) $dragoncheckoutguard_card['key'] ) : ?>
					<p class="dragoncheckoutguard-muted"><?php esc_html_e( 'Checkout redirects to the cart when your cart is empty; add a product in this browser before Open & capture.', 'dragon-checkout-guard' ); ?></p>
				<?php endif; ?>
			<?php endif; ?>
		</div>
	<?php endforeach; ?>
</div>

<?php if ( $dragoncheckoutguard_view['tripped'] ) : ?>
	<p class="dragoncheckoutguard-muted">
		<?php esc_html_e( 'Browser reporting is paused for up to an hour after the ingestion budget was exceeded, so "none in 24 h" is expected until it resumes.', 'dragon-checkout-guard' ); ?>
	</p>
<?php endif; ?>

<p>
	<?php
	printf(
		/* translators: %s: link to the Settings tab. */
		esc_html__( 'Which pages are watched, and any custom payment-page paths, are managed under %s.', 'dragon-checkout-guard' ),
		'<a href="' . esc_url( Admin::url( array( 'tab' => 'settings' ) ) ) . '">' . esc_html__( 'Settings', 'dragon-checkout-guard' ) . '</a>'
	);
	?>
</p>
