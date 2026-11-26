<?php
/**
 * Settings tab.
 *
 * @package DragonCheckoutGuard
 * @var array $dragoncheckoutguard_view
 */

namespace DragonCheckoutGuard;

defined( 'ABSPATH' ) || exit;

$dragoncheckoutguard_settings   = $dragoncheckoutguard_view['settings'];
$dragoncheckoutguard_last_alert = $dragoncheckoutguard_view['last_alert'];
?>

<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="dragoncheckoutguard-settings">
	<?php wp_nonce_field( 'dragoncheckoutguard_save_settings' ); ?>
	<input type="hidden" name="action" value="dragoncheckoutguard_save_settings" />

	<h2><?php esc_html_e( 'Pages in scope', 'dragon-checkout-guard' ); ?></h2>
	<table class="form-table" role="presentation">
		<tbody>
			<tr>
				<th scope="row"><?php esc_html_e( 'WooCommerce pages', 'dragon-checkout-guard' ); ?></th>
				<td>
					<fieldset>
						<label>
							<input type="checkbox" name="scope_checkout" value="1" <?php checked( ! empty( $dragoncheckoutguard_settings['scope_checkout'] ) ); ?> />
							<?php esc_html_e( 'Checkout', 'dragon-checkout-guard' ); ?>
						</label><br />
						<label>
							<input type="checkbox" name="scope_order_pay" value="1" <?php checked( ! empty( $dragoncheckoutguard_settings['scope_order_pay'] ) ); ?> />
							<?php esc_html_e( 'Order Pay', 'dragon-checkout-guard' ); ?>
						</label><br />
						<label>
							<input type="checkbox" name="scope_add_payment_method" value="1" <?php checked( ! empty( $dragoncheckoutguard_settings['scope_add_payment_method'] ) ); ?> />
							<?php esc_html_e( 'Add Payment Method', 'dragon-checkout-guard' ); ?>
						</label><br />
						<label>
							<input type="checkbox" name="scope_cart" value="1" <?php checked( ! empty( $dragoncheckoutguard_settings['scope_cart'] ) ); ?> />
							<?php esc_html_e( 'Cart', 'dragon-checkout-guard' ); ?>
						</label>
					</fieldset>
					<p class="description">
						<?php esc_html_e( 'Scans run logged out. To read Checkout, the scan\'s own request gets a cart with one of your products in memory only: nothing is saved and no order is created. WooCommerce answers Add Payment Method with its login form, so a scan records that page as not read (it needs a signed-in customer), which is not an error; use Open & capture while logged in to record its scripts.', 'dragon-checkout-guard' ); ?>
					</p>
				</td>
			</tr>
			<tr>
				<th scope="row">
					<label for="dragoncheckoutguard-custom-paths"><?php esc_html_e( 'Custom payment-page paths', 'dragon-checkout-guard' ); ?></label>
				</th>
				<td>
					<textarea id="dragoncheckoutguard-custom-paths" name="custom_paths" rows="4" class="large-text code"><?php echo esc_textarea( implode( "\n", (array) $dragoncheckoutguard_settings['custom_paths'] ) ); ?></textarea>
					<p class="description">
						<?php esc_html_e( 'One path per line, e.g. /pay. A path also matches everything beneath it. Configuring a path is itself the opt-in - custom paths are always watched.', 'dragon-checkout-guard' ); ?>
					</p>
				</td>
			</tr>
		</tbody>
	</table>

	<h2 id="dragoncheckoutguard-alerts"><?php esc_html_e( 'Email alerts', 'dragon-checkout-guard' ); ?></h2>
	<table class="form-table" role="presentation">
		<tbody>
			<tr>
				<th scope="row"><?php esc_html_e( 'Change alerts', 'dragon-checkout-guard' ); ?></th>
				<td>
					<label>
						<input type="checkbox" name="alerts_enabled" value="1" <?php checked( ! empty( $dragoncheckoutguard_settings['alerts_enabled'] ) ); ?> />
						<?php esc_html_e( 'Email the recipients below after a check that finds a new, changed or removed script, or a response header change', 'dragon-checkout-guard' ); ?>
					</label>
					<p class="description">
						<?php esc_html_e( 'One email per check (the weekly scan, Scan now or WP-CLI), listing what changed since the previous check. No email is sent when nothing changed. Each check record notes whether its alert was sent.', 'dragon-checkout-guard' ); ?>
					</p>
				</td>
			</tr>
			<tr>
				<th scope="row">
					<label for="dragoncheckoutguard-alert-emails"><?php esc_html_e( 'Alert recipients', 'dragon-checkout-guard' ); ?></label>
				</th>
				<td>
					<textarea id="dragoncheckoutguard-alert-emails" name="alert_emails" rows="3" class="large-text code"><?php echo esc_textarea( implode( "\n", (array) $dragoncheckoutguard_settings['alert_emails'] ) ); ?></textarea>
					<p class="description">
						<?php
						if ( '' !== $dragoncheckoutguard_view['admin_email'] ) {
							printf(
								/* translators: %s: the site administration email address. */
								esc_html__( 'One address per line or separated by commas, up to 20. Leave empty to use the site administration email address (%s).', 'dragon-checkout-guard' ),
								esc_html( $dragoncheckoutguard_view['admin_email'] )
							);
						} else {
							esc_html_e( 'One address per line or separated by commas, up to 20. Leave empty to use the site administration email address.', 'dragon-checkout-guard' );
						}
						?>
					</p>
				</td>
			</tr>
			<tr>
				<th scope="row"><?php esc_html_e( 'Last alert', 'dragon-checkout-guard' ); ?></th>
				<td>
					<?php if ( null === $dragoncheckoutguard_last_alert ) : ?>
						<?php esc_html_e( 'No change alert has been sent yet.', 'dragon-checkout-guard' ); ?>
					<?php else : ?>
						<?php
						$dragoncheckoutguard_alert_ok = 'sent' === $dragoncheckoutguard_last_alert['outcome'];
						Admin::pill( $dragoncheckoutguard_alert_ok ? 'ok' : 'warning', Export::alert_label( $dragoncheckoutguard_last_alert['outcome'] ) );
						echo ' ';
						echo esc_html(
							sprintf(
								/* translators: 1: date and time, 2: recipients reached, 3: recipients tried. */
								_n( '%1$s, reached %2$s of %3$s recipient', '%1$s, reached %2$s of %3$s recipients', $dragoncheckoutguard_last_alert['recipients'], 'dragon-checkout-guard' ),
								Admin::absolute( $dragoncheckoutguard_last_alert['at'] ),
								number_format_i18n( $dragoncheckoutguard_last_alert['delivered'] ),
								number_format_i18n( $dragoncheckoutguard_last_alert['recipients'] )
							)
						);
						?>
						<?php if ( '' !== $dragoncheckoutguard_last_alert['error'] ) : ?>
							<p class="description">
								<?php
								printf(
									/* translators: %s: the error WordPress reported. */
									esc_html__( 'WordPress reported: %s', 'dragon-checkout-guard' ),
									esc_html( $dragoncheckoutguard_last_alert['error'] )
								);
								?>
							</p>
						<?php endif; ?>
						<?php if ( ! empty( $dragoncheckoutguard_last_alert['resolved'] ) ) : ?>
							<p class="description">
								<?php
								printf(
									/* translators: %s: date and time. */
									esc_html__( 'Cleared on %s, when a later check had nothing to report or a test alert reached every recipient. The 11.6.1 check record of the check above still shows this outcome.', 'dragon-checkout-guard' ),
									esc_html( Admin::absolute( (string) $dragoncheckoutguard_last_alert['resolved'] ) )
								);
								?>
							</p>
						<?php endif; ?>
					<?php endif; ?>
				</td>
			</tr>
		</tbody>
	</table>

	<h2><?php esc_html_e( 'Capture', 'dragon-checkout-guard' ); ?></h2>
	<table class="form-table" role="presentation">
		<tbody>
			<tr>
				<th scope="row"><?php esc_html_e( 'Browser collector', 'dragon-checkout-guard' ); ?></th>
				<td>
					<label>
						<input type="checkbox" name="collector_enabled" value="1" <?php checked( ! empty( $dragoncheckoutguard_settings['collector_enabled'] ) ); ?> />
						<?php esc_html_e( 'Report scripts that only appear once the page is running in a real browser', 'dragon-checkout-guard' ); ?>
					</label>
					<p class="description">
						<?php esc_html_e( 'Reports arrive as observations for you to confirm; they never enter the inventory on their own.', 'dragon-checkout-guard' ); ?>
					</p>
				</td>
			</tr>
			<tr>
				<th scope="row"><?php esc_html_e( 'Collector token', 'dragon-checkout-guard' ); ?></th>
				<td>
					<?php if ( $dragoncheckoutguard_view['has_token'] ) : ?>
						<?php Admin::pill( 'ok', __( 'issued', 'dragon-checkout-guard' ) ); ?>
					<?php else : ?>
						<?php Admin::pill( 'warning', __( 'not issued', 'dragon-checkout-guard' ) ); ?>
					<?php endif; ?>
					<label class="dragoncheckoutguard-rotate">
						<input type="checkbox" name="rotate_token" value="1" />
						<?php esc_html_e( 'Issue a new token when saving', 'dragon-checkout-guard' ); ?>
					</label>
					<p class="description">
						<?php esc_html_e( 'Rotating invalidates the token immediately. If a full-page cache is serving your payment pages, visitors keep the old token until the cache is cleared and their reports are rejected in the meantime - clear the cache straight after rotating.', 'dragon-checkout-guard' ); ?>
					</p>
				</td>
			</tr>
			<tr>
				<th scope="row">
					<label for="dragoncheckoutguard-passive-interval"><?php esc_html_e( 'Passive capture interval (minutes)', 'dragon-checkout-guard' ); ?></label>
				</th>
				<td>
					<input type="number" id="dragoncheckoutguard-passive-interval" name="passive_interval" min="1" max="1440" value="<?php echo esc_attr( (string) $dragoncheckoutguard_settings['passive_interval'] ); ?>" class="small-text" />
					<p class="description">
						<?php esc_html_e( 'How often a real visitor pageview is sampled for its registered scripts. Passive capture never buffers the page.', 'dragon-checkout-guard' ); ?>
					</p>
				</td>
			</tr>
		</tbody>
	</table>

	<h2><?php esc_html_e( 'Data', 'dragon-checkout-guard' ); ?></h2>
	<table class="form-table" role="presentation">
		<tbody>
			<tr>
				<th scope="row">
					<label for="dragoncheckoutguard-retention"><?php esc_html_e( 'Event retention (days)', 'dragon-checkout-guard' ); ?></label>
				</th>
				<td>
					<input type="number" id="dragoncheckoutguard-retention" name="event_retention_days" min="30" max="3650" value="<?php echo esc_attr( (string) $dragoncheckoutguard_settings['event_retention_days'] ); ?>" class="small-text" />
					<p class="description">
						<?php esc_html_e( 'Applies to discovery, scan and collector events only. Authorisations, revocations and change events are kept - they are the compliance trail.', 'dragon-checkout-guard' ); ?>
					</p>
				</td>
			</tr>
			<tr>
				<th scope="row">
					<label for="dragoncheckoutguard-redacted"><?php esc_html_e( 'Redacted query parameters', 'dragon-checkout-guard' ); ?></label>
				</th>
				<td>
					<textarea id="dragoncheckoutguard-redacted" name="redacted_params" rows="3" class="large-text code"><?php echo esc_textarea( implode( "\n", (array) $dragoncheckoutguard_settings['redacted_params'] ) ); ?></textarea>
					<p class="description">
						<?php esc_html_e( 'One name per line. Values of these query parameters are masked in the src shown throughout the admin. Leave empty to restore the defaults.', 'dragon-checkout-guard' ); ?>
					</p>
				</td>
			</tr>
			<tr>
				<th scope="row"><?php esc_html_e( 'On uninstall', 'dragon-checkout-guard' ); ?></th>
				<td>
					<label>
						<input type="checkbox" name="delete_data_on_uninstall" value="1" <?php checked( ! empty( $dragoncheckoutguard_settings['delete_data_on_uninstall'] ) ); ?> />
						<?php esc_html_e( 'Delete this plugin\'s tables, options and evidence when it is uninstalled', 'dragon-checkout-guard' ); ?>
					</label>
					<p class="description">
						<?php esc_html_e( 'Off by default: your script inventory and authorisation history survive an accidental uninstall.', 'dragon-checkout-guard' ); ?>
					</p>
				</td>
			</tr>
		</tbody>
	</table>

	<?php if ( ! empty( $dragoncheckoutguard_view['addon_fields'] ) ) : ?>
		<h2><?php esc_html_e( 'Additional settings', 'dragon-checkout-guard' ); ?></h2>
		<table class="form-table" role="presentation">
			<tbody>
				<?php foreach ( $dragoncheckoutguard_view['addon_fields'] as $dragoncheckoutguard_field ) : ?>
					<?php
					$dragoncheckoutguard_key = isset( $dragoncheckoutguard_field['key'] ) ? sanitize_key( (string) $dragoncheckoutguard_field['key'] ) : '';

					if ( '' === $dragoncheckoutguard_key ) {
						continue;
					}

					$dragoncheckoutguard_type  = isset( $dragoncheckoutguard_field['type'] ) ? (string) $dragoncheckoutguard_field['type'] : 'text';
					$dragoncheckoutguard_value = (string) ( $dragoncheckoutguard_field['value'] ?? '' );
					?>
					<tr>
						<th scope="row">
							<label for="dragoncheckoutguard-<?php echo esc_attr( $dragoncheckoutguard_key ); ?>">
								<?php echo esc_html( (string) ( $dragoncheckoutguard_field['label'] ?? $dragoncheckoutguard_key ) ); ?>
							</label>
						</th>
						<td>
							<?php if ( 'checkbox' === $dragoncheckoutguard_type ) : ?>
								<input type="checkbox" id="dragoncheckoutguard-<?php echo esc_attr( $dragoncheckoutguard_key ); ?>" name="<?php echo esc_attr( $dragoncheckoutguard_key ); ?>" value="1" <?php checked( '' !== $dragoncheckoutguard_value && '0' !== $dragoncheckoutguard_value ); ?> />
							<?php elseif ( 'select' === $dragoncheckoutguard_type ) : ?>
								<select id="dragoncheckoutguard-<?php echo esc_attr( $dragoncheckoutguard_key ); ?>" name="<?php echo esc_attr( $dragoncheckoutguard_key ); ?>">
									<?php foreach ( (array) ( $dragoncheckoutguard_field['options'] ?? array() ) as $dragoncheckoutguard_option => $dragoncheckoutguard_option_label ) : ?>
										<option value="<?php echo esc_attr( (string) $dragoncheckoutguard_option ); ?>" <?php selected( $dragoncheckoutguard_value, (string) $dragoncheckoutguard_option ); ?>>
											<?php echo esc_html( (string) $dragoncheckoutguard_option_label ); ?>
										</option>
									<?php endforeach; ?>
								</select>
							<?php else : ?>
								<input
									type="<?php echo 'number' === $dragoncheckoutguard_type ? 'number' : 'text'; ?>"
									id="dragoncheckoutguard-<?php echo esc_attr( $dragoncheckoutguard_key ); ?>"
									name="<?php echo esc_attr( $dragoncheckoutguard_key ); ?>"
									value="<?php echo esc_attr( $dragoncheckoutguard_value ); ?>"
									class="regular-text"
								/>
							<?php endif; ?>
							<?php if ( ! empty( $dragoncheckoutguard_field['description'] ) ) : ?>
								<p class="description"><?php echo esc_html( (string) $dragoncheckoutguard_field['description'] ); ?></p>
							<?php endif; ?>
						</td>
					</tr>
				<?php endforeach; ?>
			</tbody>
		</table>
	<?php endif; ?>

	<p class="submit">
		<button type="submit" class="button button-primary"><?php esc_html_e( 'Save settings', 'dragon-checkout-guard' ); ?></button>
	</p>
</form>

<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="dragoncheckoutguard-test-alert">
	<?php wp_nonce_field( 'dragoncheckoutguard_send_test_alert' ); ?>
	<input type="hidden" name="action" value="dragoncheckoutguard_send_test_alert" />
	<input type="hidden" name="tab" value="settings" />
	<h2><?php esc_html_e( 'Test the email alert', 'dragon-checkout-guard' ); ?></h2>
	<p><?php esc_html_e( 'Sends a short test email to the saved recipients now. Save any change to the recipients first.', 'dragon-checkout-guard' ); ?></p>
	<p>
		<button type="submit" class="button"><?php esc_html_e( 'Send test alert', 'dragon-checkout-guard' ); ?></button>
	</p>
</form>
