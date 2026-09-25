<?php
/**
 * Headers tab: baseline vs current response headers, per page key.
 *
 * @package DragonCheckoutGuard
 * @var array $dragoncheckoutguard_view
 */

namespace DragonCheckoutGuard;

defined( 'ABSPATH' ) || exit;

$dragoncheckoutguard_post = admin_url( 'admin-post.php' );
?>

<div class="dragon-finding dragon-finding--ok">
	<strong><?php esc_html_e( 'Why these headers', 'dragon-checkout-guard' ); ?></strong>
	<p>
		<?php esc_html_e( 'The response headers your payment pages send - Content-Security-Policy, Permissions-Policy, framing and referrer controls - are integrity observations you can hand to an assessor alongside the script inventory. A change against the accepted baseline is flagged here; accept the new values once you have reviewed them. Headers set inside a cross-origin gateway iframe belong to the provider and are out of scope.', 'dragon-checkout-guard' ); ?>
	</p>
</div>

<?php if ( $dragoncheckoutguard_view['changed_count'] > 0 ) : ?>
	<div class="notice notice-warning inline">
		<p>
			<?php
			printf(
				/* translators: %s: number of changed headers. */
				esc_html( _n( '%s header has changed since its baseline.', '%s headers have changed since their baseline.', (int) $dragoncheckoutguard_view['changed_count'], 'dragon-checkout-guard' ) ),
				esc_html( number_format_i18n( (int) $dragoncheckoutguard_view['changed_count'] ) )
			);
			?>
		</p>
	</div>
<?php endif; ?>

<?php if ( empty( $dragoncheckoutguard_view['pages'] ) ) : ?>
	<div class="dragon-empty">
		<p><?php esc_html_e( 'No pages are in scope, so no headers are being baselined.', 'dragon-checkout-guard' ); ?></p>
	</div>
<?php endif; ?>

<?php foreach ( $dragoncheckoutguard_view['pages'] as $dragoncheckoutguard_page ) : ?>
	<h2 class="dragoncheckoutguard-page-heading">
		<?php echo esc_html( Admin::page_label( (string) $dragoncheckoutguard_page['key'] ) ); ?>
	</h2>

	<?php if ( empty( $dragoncheckoutguard_page['rows'] ) ) : ?>
		<p class="dragoncheckoutguard-muted">
			<?php esc_html_e( 'No headers observed yet - scan this page once and its headers are baselined automatically. A page a scan cannot reach (such as Order Pay) is baselined from the first logged-out shopper visit instead.', 'dragon-checkout-guard' ); ?>
		</p>
	<?php else : ?>
		<table class="wp-list-table widefat dragoncheckoutguard-table">
			<thead>
				<tr>
					<th scope="col"><?php esc_html_e( 'Header', 'dragon-checkout-guard' ); ?></th>
					<th scope="col"><?php esc_html_e( 'Baseline', 'dragon-checkout-guard' ); ?></th>
					<th scope="col"><?php esc_html_e( 'Current', 'dragon-checkout-guard' ); ?></th>
					<th scope="col"><?php esc_html_e( 'State', 'dragon-checkout-guard' ); ?></th>
					<th scope="col"><?php esc_html_e( 'Last seen', 'dragon-checkout-guard' ); ?></th>
				</tr>
			</thead>
			<tbody>
				<?php foreach ( $dragoncheckoutguard_page['rows'] as $dragoncheckoutguard_header ) : ?>
					<tr class="<?php echo empty( $dragoncheckoutguard_header['changed'] ) ? '' : 'dragon-sev--warning'; ?>">
						<td><code><?php echo esc_html( (string) $dragoncheckoutguard_header['header_name'] ); ?></code></td>
						<td class="dragoncheckoutguard-wrap-anywhere">
							<?php if ( null === $dragoncheckoutguard_header['baseline_value'] ) : ?>
								<span class="dragoncheckoutguard-muted"><?php esc_html_e( 'not set', 'dragon-checkout-guard' ); ?></span>
							<?php else : ?>
								<code><?php echo esc_html( (string) $dragoncheckoutguard_header['baseline_value'] ); ?></code>
							<?php endif; ?>
						</td>
						<td class="dragoncheckoutguard-wrap-anywhere">
							<?php if ( null === $dragoncheckoutguard_header['current_value'] ) : ?>
								<span class="dragoncheckoutguard-muted"><?php esc_html_e( 'removed', 'dragon-checkout-guard' ); ?></span>
							<?php else : ?>
								<code><?php echo esc_html( (string) $dragoncheckoutguard_header['current_value'] ); ?></code>
							<?php endif; ?>
						</td>
						<td>
							<?php if ( empty( $dragoncheckoutguard_header['changed'] ) ) : ?>
								<?php Admin::pill( 'ok', __( 'matches baseline', 'dragon-checkout-guard' ) ); ?>
							<?php else : ?>
								<?php Admin::pill( 'warning', __( 'changed', 'dragon-checkout-guard' ) ); ?>
							<?php endif; ?>
						</td>
						<td title="<?php echo esc_attr( Admin::absolute( (string) $dragoncheckoutguard_header['last_seen'] ) ); ?>">
							<?php echo esc_html( Admin::ago( (string) $dragoncheckoutguard_header['last_seen'] ) ); ?>
						</td>
					</tr>
				<?php endforeach; ?>
			</tbody>
		</table>

		<div class="dragoncheckoutguard-actions">
			<form method="post" action="<?php echo esc_url( $dragoncheckoutguard_post ); ?>" class="dragoncheckoutguard-inline-form">
				<?php wp_nonce_field( 'dragoncheckoutguard_accept_baseline' ); ?>
				<input type="hidden" name="action" value="dragoncheckoutguard_accept_baseline" />
				<input type="hidden" name="tab" value="headers" />
				<input type="hidden" name="page_key" value="<?php echo esc_attr( (string) $dragoncheckoutguard_page['key'] ); ?>" />
				<button type="submit" class="button"><?php esc_html_e( 'Accept current as baseline', 'dragon-checkout-guard' ); ?></button>
			</form>
		</div>
	<?php endif; ?>
<?php endforeach; ?>
