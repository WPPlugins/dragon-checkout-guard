<?php
/**
 * One inventory table row, with its always-visible actions and panels.
 *
 * @package DragonCheckoutGuard
 * @var array  $dragoncheckoutguard_view
 * @var array  $dragoncheckoutguard_row
 * @var string $dragoncheckoutguard_post
 * @var string $dragoncheckoutguard_status
 * @var int    $dragoncheckoutguard_paged
 */

namespace DragonCheckoutGuard;

defined( 'ABSPATH' ) || exit;

$dragoncheckoutguard_row_id      = (int) $dragoncheckoutguard_row['id'];
$dragoncheckoutguard_row_status  = (string) $dragoncheckoutguard_row['status'];
$dragoncheckoutguard_row_changed = ! empty( $dragoncheckoutguard_row['content_hash_changed'] );
$dragoncheckoutguard_row_kind    = (string) $dragoncheckoutguard_row['kind'];
// Null-coalesced: the column arrives with schema 5, and a site whose upgrade
// has not landed yet must still render its inventory.
$dragoncheckoutguard_row_error = (string) ( $dragoncheckoutguard_row['integrity_error'] ?? '' );
$dragoncheckoutguard_row_pages = $dragoncheckoutguard_view['pages_for'][ $dragoncheckoutguard_row_id ] ?? array();
// Past the integrity pass's own cut-off this row keeps its hash but is no
// longer refetched, which the row says rather than leaving the hash looking
// as current as everyone else's.
$dragoncheckoutguard_row_stale = Admin::is_stale( (string) $dragoncheckoutguard_row['last_seen'] );

// The known-provider library's read on this row, or null when nothing in
// it recognises the script. A suggestion is a first draft for the admin to
// edit, never an authorisation.
$dragoncheckoutguard_suggestion = $dragoncheckoutguard_row['suggestion'] ?? null;
$dragoncheckoutguard_suggestion = is_array( $dragoncheckoutguard_suggestion ) ? $dragoncheckoutguard_suggestion : null;

// Encoded once, here: `wp_json_encode()` returns false on data it cannot
// represent, and an empty data attribute would hand the prefill handler an
// unparseable string, so the button is only offered when there is real JSON
// to carry.
$dragoncheckoutguard_suggestion_json = '';

if ( null !== $dragoncheckoutguard_suggestion ) {
	$dragoncheckoutguard_encoded = wp_json_encode( $dragoncheckoutguard_suggestion );

	if ( is_string( $dragoncheckoutguard_encoded ) && '' !== $dragoncheckoutguard_encoded ) {
		$dragoncheckoutguard_suggestion_json = $dragoncheckoutguard_encoded;
	}
}

$dragoncheckoutguard_sev = '';
if ( $dragoncheckoutguard_row_changed ) {
	$dragoncheckoutguard_sev = ' dragon-sev--broken';
} elseif ( 'new' === $dragoncheckoutguard_row_status ) {
	$dragoncheckoutguard_sev = ' dragon-sev--warning';
} elseif ( 'authorised' === $dragoncheckoutguard_row_status ) {
	$dragoncheckoutguard_sev = ' dragon-sev--ok';
}

$dragoncheckoutguard_seen_server  = false;
$dragoncheckoutguard_seen_browser = false;

foreach ( $dragoncheckoutguard_row_pages as $dragoncheckoutguard_source_types ) {
	foreach ( $dragoncheckoutguard_source_types as $dragoncheckoutguard_source_type ) {
		if ( 'runtime_confirmed' === $dragoncheckoutguard_source_type ) {
			$dragoncheckoutguard_seen_browser = true;
		} else {
			$dragoncheckoutguard_seen_server = true;
		}
	}
}
?>
<tr class="dragoncheckoutguard-row<?php echo esc_attr( $dragoncheckoutguard_sev ); ?>">
	<th scope="row" class="check-column">
		<label class="screen-reader-text" for="dragoncheckoutguard-cb-<?php echo esc_attr( (string) $dragoncheckoutguard_row_id ); ?>">
			<?php esc_html_e( 'Select script', 'dragon-checkout-guard' ); ?>
		</label>
		<input
			type="checkbox"
			id="dragoncheckoutguard-cb-<?php echo esc_attr( (string) $dragoncheckoutguard_row_id ); ?>"
			name="ids[]"
			value="<?php echo esc_attr( (string) $dragoncheckoutguard_row_id ); ?>"
			form="dragoncheckoutguard-bulk"
			data-dragoncheckoutguard-row-checkbox="1"
		/>
		<input
			type="hidden"
			name="shown[<?php echo esc_attr( (string) $dragoncheckoutguard_row_id ); ?>]"
			value="<?php echo esc_attr( Script_Store::shown_value( $dragoncheckoutguard_row ) ); ?>"
			form="dragoncheckoutguard-bulk"
		/>
	</th>

	<td class="column-source">
		<?php if ( ! empty( $dragoncheckoutguard_row['src_display'] ) ) : ?>
			<code class="dragon-mono"><?php echo esc_html( (string) $dragoncheckoutguard_row['src_display'] ); ?></code>
		<?php else : ?>
			<?php Admin::pill( 'code', __( 'inline', 'dragon-checkout-guard' ) ); ?>
			<code class="dragon-mono"><?php echo esc_html( (string) $dragoncheckoutguard_row['inline_preview'] ); ?></code>
		<?php endif; ?>

		<?php if ( '' !== $dragoncheckoutguard_row_kind && 'script' !== $dragoncheckoutguard_row_kind ) : ?>
			<?php Admin::pill( 'info', Admin::kind_label( $dragoncheckoutguard_row_kind ) ); ?>
		<?php endif; ?>

		<?php if ( ! empty( $dragoncheckoutguard_row['handle'] ) ) : ?>
			<div class="dragoncheckoutguard-muted"><?php echo esc_html( (string) $dragoncheckoutguard_row['handle'] ); ?></div>
		<?php endif; ?>
	</td>

	<td>
		<?php
		$dragoncheckoutguard_attribution = (string) $dragoncheckoutguard_row['attribution'];
		Admin::pill(
			0 === strpos( $dragoncheckoutguard_attribution, 'external:' ) ? 'info' : 'muted',
			Attribution::label( $dragoncheckoutguard_attribution )
		);
		?>
		<?php if ( null !== $dragoncheckoutguard_suggestion ) : ?>
			<?php
			Admin::pill(
				Known_Providers::category_variant( $dragoncheckoutguard_suggestion['category'] ),
				Known_Providers::category_label( $dragoncheckoutguard_suggestion['category'] ),
				$dragoncheckoutguard_suggestion['note']
			);
			?>
			<div class="dragoncheckoutguard-muted"><?php echo esc_html( $dragoncheckoutguard_suggestion['provider'] ); ?></div>
		<?php endif; ?>
	</td>

	<td>
		<?php if ( empty( $dragoncheckoutguard_row_pages ) ) : ?>
			<span class="dragoncheckoutguard-muted"><?php esc_html_e( 'none recorded', 'dragon-checkout-guard' ); ?></span>
		<?php else : ?>
			<?php foreach ( array_keys( $dragoncheckoutguard_row_pages ) as $dragoncheckoutguard_page_key ) : ?>
				<div><?php echo esc_html( Admin::page_label( (string) $dragoncheckoutguard_page_key ) ); ?></div>
			<?php endforeach; ?>
		<?php endif; ?>
	</td>

	<td>
		<?php if ( $dragoncheckoutguard_seen_server ) : ?>
			<?php Admin::pill( 'ok', __( 'server', 'dragon-checkout-guard' ) ); ?>
		<?php endif; ?>
		<?php if ( $dragoncheckoutguard_seen_browser ) : ?>
			<?php Admin::pill( 'info', __( 'browser', 'dragon-checkout-guard' ) ); ?>
		<?php endif; ?>
	</td>

	<td>
		<?php if ( ! empty( $dragoncheckoutguard_row['content_hash'] ) ) : ?>
			<code class="dragon-mono" title="<?php echo esc_attr( (string) $dragoncheckoutguard_row['content_hash'] ); ?>">
				<?php echo esc_html( substr( (string) $dragoncheckoutguard_row['content_hash'], 0, 12 ) ); ?>
			</code>
		<?php else : ?>
			<span class="dragoncheckoutguard-muted"><?php esc_html_e( 'not hashed', 'dragon-checkout-guard' ); ?></span>
		<?php endif; ?>
		<div>
			<?php Admin::pill( 'muted', Admin::integrity_label( (string) $dragoncheckoutguard_row['integrity_method'] ) ); ?>
			<?php if ( $dragoncheckoutguard_row_changed ) : ?>
				<?php Admin::pill( 'broken', __( 'changed', 'dragon-checkout-guard' ) ); ?>
			<?php endif; ?>
		</div>
	</td>

	<td>
		<?php Admin::pill( Admin::status_variant( $dragoncheckoutguard_row_status ), Admin::status_label( $dragoncheckoutguard_row_status ) ); ?>
		<?php if ( $dragoncheckoutguard_row_stale ) : ?>
			<?php Admin::pill( 'muted', __( 'Not seen recently', 'dragon-checkout-guard' ) ); ?>
		<?php endif; ?>
	</td>

	<td title="<?php echo esc_attr( Admin::absolute( (string) $dragoncheckoutguard_row['last_seen'] ) ); ?>">
		<?php echo esc_html( Admin::ago( (string) $dragoncheckoutguard_row['last_seen'] ) ); ?>
		<div class="dragoncheckoutguard-muted">
			<?php
			printf(
				/* translators: %s: human-readable time difference, e.g. "3 days ago". */
				esc_html__( 'first %s', 'dragon-checkout-guard' ),
				esc_html( Admin::ago( (string) $dragoncheckoutguard_row['first_seen'] ) )
			);
			?>
		</div>
	</td>

	<td class="column-actions">
		<details class="dragoncheckoutguard-panel">
			<summary>
				<?php
				echo 'authorised' === $dragoncheckoutguard_row_status
					? esc_html__( 'Re-authorise', 'dragon-checkout-guard' )
					: esc_html__( 'Authorise', 'dragon-checkout-guard' );
				?>
			</summary>
			<div class="dragoncheckoutguard-panel-body">
				<?php if ( $dragoncheckoutguard_row_changed ) : ?>
					<p class="dragoncheckoutguard-notice-inline">
						<?php esc_html_e( 'This script changed since it was authorised. Re-authorising records a fresh justification and clears the change flag.', 'dragon-checkout-guard' ); ?>
					</p>
				<?php endif; ?>
				<form method="post" action="<?php echo esc_url( $dragoncheckoutguard_post ); ?>">
					<?php wp_nonce_field( 'dragoncheckoutguard_authorise' ); ?>
					<input type="hidden" name="action" value="dragoncheckoutguard_authorise" />
					<input type="hidden" name="id" value="<?php echo esc_attr( (string) $dragoncheckoutguard_row_id ); ?>" />
					<input type="hidden" name="shown[<?php echo esc_attr( (string) $dragoncheckoutguard_row_id ); ?>]" value="<?php echo esc_attr( Script_Store::shown_value( $dragoncheckoutguard_row ) ); ?>" />
					<input type="hidden" name="status" value="<?php echo esc_attr( $dragoncheckoutguard_status ); ?>" />
					<input type="hidden" name="s" value="<?php echo esc_attr( (string) $dragoncheckoutguard_view['search'] ); ?>" />
					<input type="hidden" name="paged" value="<?php echo esc_attr( (string) $dragoncheckoutguard_paged ); ?>" />
					<?php
					if ( '' !== $dragoncheckoutguard_suggestion_json ) {
						?>
						<p class="dragoncheckoutguard-suggestion">
							<button
								type="button"
								class="button-link"
								data-dragoncheckoutguard-prefill="<?php echo esc_attr( $dragoncheckoutguard_suggestion_json ); ?>"
							><?php esc_html_e( 'Use suggested justification', 'dragon-checkout-guard' ); ?></button>
							<span class="dragoncheckoutguard-muted">
								<?php
								printf(
									/* translators: %s: provider name, e.g. "Stripe". */
									esc_html__( 'Recognised as %s. Edit the text before you save it: it becomes your own record.', 'dragon-checkout-guard' ),
									esc_html( $dragoncheckoutguard_suggestion['provider'] )
								);
								?>
							</span>
						</p>
						<?php
					}

					$dragoncheckoutguard_field_prefix = 'row-' . $dragoncheckoutguard_row_id;
					$dragoncheckoutguard_prefill      = $dragoncheckoutguard_row;
					require DRAGONCHECKOUTGUARD_PLUGIN_DIR . 'admin/views/authorise-fields.php';
					?>
					<p><button type="submit" class="button button-primary"><?php esc_html_e( 'Save authorisation', 'dragon-checkout-guard' ); ?></button></p>
				</form>
			</div>
		</details>

		<?php if ( 'ignored' === $dragoncheckoutguard_row_status ) : ?>
			<form method="post" action="<?php echo esc_url( $dragoncheckoutguard_post ); ?>" class="dragoncheckoutguard-inline-form">
				<?php wp_nonce_field( 'dragoncheckoutguard_unignore' ); ?>
				<input type="hidden" name="action" value="dragoncheckoutguard_unignore" />
				<input type="hidden" name="id" value="<?php echo esc_attr( (string) $dragoncheckoutguard_row_id ); ?>" />
				<input type="hidden" name="status" value="<?php echo esc_attr( $dragoncheckoutguard_status ); ?>" />
				<button type="submit" class="button-link"><?php esc_html_e( 'Un-ignore', 'dragon-checkout-guard' ); ?></button>
			</form>
		<?php else : ?>
			<form method="post" action="<?php echo esc_url( $dragoncheckoutguard_post ); ?>" class="dragoncheckoutguard-inline-form">
				<?php wp_nonce_field( 'dragoncheckoutguard_ignore' ); ?>
				<input type="hidden" name="action" value="dragoncheckoutguard_ignore" />
				<input type="hidden" name="id" value="<?php echo esc_attr( (string) $dragoncheckoutguard_row_id ); ?>" />
				<input type="hidden" name="status" value="<?php echo esc_attr( $dragoncheckoutguard_status ); ?>" />
				<button type="submit" class="button-link"><?php esc_html_e( 'Ignore', 'dragon-checkout-guard' ); ?></button>
			</form>
		<?php endif; ?>

		<?php if ( 'authorised' === $dragoncheckoutguard_row_status ) : ?>
			<form method="post" action="<?php echo esc_url( $dragoncheckoutguard_post ); ?>" class="dragoncheckoutguard-inline-form">
				<?php wp_nonce_field( 'dragoncheckoutguard_revoke' ); ?>
				<input type="hidden" name="action" value="dragoncheckoutguard_revoke" />
				<input type="hidden" name="id" value="<?php echo esc_attr( (string) $dragoncheckoutguard_row_id ); ?>" />
				<input type="hidden" name="status" value="<?php echo esc_attr( $dragoncheckoutguard_status ); ?>" />
				<button type="submit" class="button-link" data-dragoncheckoutguard-confirm="revoke"><?php esc_html_e( 'Revoke', 'dragon-checkout-guard' ); ?></button>
			</form>
		<?php endif; ?>

		<details class="dragoncheckoutguard-panel">
			<summary><?php esc_html_e( 'Details', 'dragon-checkout-guard' ); ?></summary>
			<div class="dragoncheckoutguard-panel-body">
				<h4><?php esc_html_e( 'Identity', 'dragon-checkout-guard' ); ?></h4>
				<?php if ( ! empty( $dragoncheckoutguard_row['src'] ) ) : ?>
					<p>
						<span class="dragoncheckoutguard-muted"><?php esc_html_e( 'Full src (sensitive query values are redacted in the list view):', 'dragon-checkout-guard' ); ?></span><br />
						<code class="dragon-mono dragoncheckoutguard-wrap-anywhere"><?php echo esc_html( (string) $dragoncheckoutguard_row['src'] ); ?></code>
					</p>
				<?php endif; ?>
				<?php if ( ! empty( $dragoncheckoutguard_row['inline_preview'] ) ) : ?>
					<p>
						<span class="dragoncheckoutguard-muted"><?php esc_html_e( 'Inline preview:', 'dragon-checkout-guard' ); ?></span><br />
						<code class="dragon-mono dragoncheckoutguard-wrap-anywhere"><?php echo esc_html( (string) $dragoncheckoutguard_row['inline_preview'] ); ?></code>
					</p>
				<?php endif; ?>
				<ul class="dragoncheckoutguard-kv">
					<li><span><?php esc_html_e( 'Identity key', 'dragon-checkout-guard' ); ?></span> <code><?php echo esc_html( (string) $dragoncheckoutguard_row['script_key'] ); ?></code></li>
					<?php if ( ! empty( $dragoncheckoutguard_row['inline_fingerprint'] ) ) : ?>
						<li><span><?php esc_html_e( 'Inline fingerprint', 'dragon-checkout-guard' ); ?></span> <code><?php echo esc_html( (string) $dragoncheckoutguard_row['inline_fingerprint'] ); ?></code></li>
					<?php endif; ?>
					<?php if ( ! empty( $dragoncheckoutguard_row['content_hash'] ) ) : ?>
						<li><span><?php esc_html_e( 'Content hash', 'dragon-checkout-guard' ); ?></span> <code><?php echo esc_html( (string) $dragoncheckoutguard_row['content_hash'] ); ?></code></li>
					<?php elseif ( '' !== $dragoncheckoutguard_row_error ) : ?>
						<li>
							<span><?php esc_html_e( 'Not hashed', 'dragon-checkout-guard' ); ?></span>
							<?php echo esc_html( Admin::integrity_error_label( $dragoncheckoutguard_row_error ) ); ?>
						</li>
					<?php endif; ?>
					<li>
						<span><?php esc_html_e( 'Integrity checked', 'dragon-checkout-guard' ); ?></span>
						<?php echo esc_html( Admin::ago( (string) $dragoncheckoutguard_row['integrity_checked_at'] ) ); ?>
					</li>
					<li><span><?php esc_html_e( 'Times seen', 'dragon-checkout-guard' ); ?></span> <?php echo esc_html( number_format_i18n( (int) $dragoncheckoutguard_row['seen_count'] ) ); ?></li>
				</ul>

				<?php if ( 'authorised' === $dragoncheckoutguard_row_status ) : ?>
					<h4><?php esc_html_e( 'Authorisation', 'dragon-checkout-guard' ); ?></h4>
					<ul class="dragoncheckoutguard-kv">
						<li><span><?php esc_html_e( 'Justification', 'dragon-checkout-guard' ); ?></span> <?php echo esc_html( Export::justification_label( (string) $dragoncheckoutguard_row['justification'] ) ); ?></li>
						<li><span><?php esc_html_e( 'Owner', 'dragon-checkout-guard' ); ?></span> <?php echo esc_html( (string) $dragoncheckoutguard_row['owner'] ); ?></li>
						<li><span><?php esc_html_e( 'Business purpose', 'dragon-checkout-guard' ); ?></span> <?php echo esc_html( (string) $dragoncheckoutguard_row['business_purpose'] ); ?></li>
						<li><span><?php esc_html_e( 'Provider', 'dragon-checkout-guard' ); ?></span> <?php echo esc_html( (string) $dragoncheckoutguard_row['provider'] ); ?></li>
						<li><span><?php esc_html_e( 'Review due', 'dragon-checkout-guard' ); ?></span> <?php echo esc_html( Admin::date_only( (string) $dragoncheckoutguard_row['review_due_at'] ) ); ?></li>
					</ul>
				<?php endif; ?>

				<h4><?php esc_html_e( 'History', 'dragon-checkout-guard' ); ?></h4>
				<?php $dragoncheckoutguard_events = $dragoncheckoutguard_view['events'][ $dragoncheckoutguard_row_id ] ?? array(); ?>
				<?php if ( empty( $dragoncheckoutguard_events ) ) : ?>
					<p class="dragoncheckoutguard-muted"><?php esc_html_e( 'No events recorded yet.', 'dragon-checkout-guard' ); ?></p>
				<?php else : ?>
					<ul class="dragoncheckoutguard-events">
						<?php foreach ( $dragoncheckoutguard_events as $dragoncheckoutguard_event ) : ?>
							<li>
								<strong><?php echo esc_html( Admin::event_label( (string) $dragoncheckoutguard_event['event'], $dragoncheckoutguard_event['payload'] ?? array() ) ); ?></strong>
								<span class="dragoncheckoutguard-muted" title="<?php echo esc_attr( Admin::absolute( (string) $dragoncheckoutguard_event['created_at'] ) ); ?>">
									<?php echo esc_html( Admin::ago( (string) $dragoncheckoutguard_event['created_at'] ) ); ?>
								</span>
								<?php
								$dragoncheckoutguard_explanation = 'changed' === (string) $dragoncheckoutguard_event['event']
									? Admin::change_explanation( $dragoncheckoutguard_event['payload'] ?? array(), $dragoncheckoutguard_row, (string) $dragoncheckoutguard_event['created_at'] )
									: '';
								?>
								<?php if ( '' !== $dragoncheckoutguard_explanation ) : ?>
									<div><?php echo esc_html( $dragoncheckoutguard_explanation ); ?></div>
								<?php endif; ?>
								<?php if ( ! empty( $dragoncheckoutguard_event['payload'] ) ) : ?>
									<details>
										<summary><?php esc_html_e( 'Technical detail', 'dragon-checkout-guard' ); ?></summary>
										<code class="dragoncheckoutguard-wrap-anywhere">
											<?php echo esc_textarea( (string) wp_json_encode( $dragoncheckoutguard_event['payload'] ) ); ?>
										</code>
									</details>
								<?php endif; ?>
							</li>
						<?php endforeach; ?>
					</ul>
				<?php endif; ?>
			</div>
		</details>
	</td>
</tr>
