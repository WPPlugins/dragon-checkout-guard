<?php
/**
 * The authorisation fields, shared by the bulk panel and each row's panel.
 *
 * @package DragonCheckoutGuard
 * @var array  $dragoncheckoutguard_view
 * @var array  $dragoncheckoutguard_prefill      Existing values to prefill, or an empty array.
 * @var string $dragoncheckoutguard_field_prefix Unique id prefix for this copy of the fields.
 */

namespace DragonCheckoutGuard;

defined( 'ABSPATH' ) || exit;

$dragoncheckoutguard_id_prefix = 'dragoncheckoutguard-' . $dragoncheckoutguard_field_prefix . '-';

$dragoncheckoutguard_review = (string) ( $dragoncheckoutguard_prefill['review_due_at'] ?? '' );
$dragoncheckoutguard_review = '' !== $dragoncheckoutguard_review
	? substr( $dragoncheckoutguard_review, 0, 10 )
	: (string) $dragoncheckoutguard_view['default_review'];
?>
<div class="dragoncheckoutguard-fields">
	<p>
		<label for="<?php echo esc_attr( $dragoncheckoutguard_id_prefix . 'justification' ); ?>">
			<strong><?php esc_html_e( 'Justification', 'dragon-checkout-guard' ); ?></strong>
			<span class="description"><?php esc_html_e( '(required - this is the evidence a reviewer reads)', 'dragon-checkout-guard' ); ?></span>
		</label>
		<textarea
			id="<?php echo esc_attr( $dragoncheckoutguard_id_prefix . 'justification' ); ?>"
			name="justification"
			rows="2"
			required
			minlength="5"
			class="large-text"
		><?php echo esc_textarea( (string) ( $dragoncheckoutguard_prefill['justification'] ?? '' ) ); ?></textarea>
	</p>

	<div class="dragoncheckoutguard-field-grid">
		<p>
			<label for="<?php echo esc_attr( $dragoncheckoutguard_id_prefix . 'owner' ); ?>"><strong><?php esc_html_e( 'Owner', 'dragon-checkout-guard' ); ?></strong></label>
			<input
				type="text"
				id="<?php echo esc_attr( $dragoncheckoutguard_id_prefix . 'owner' ); ?>"
				name="owner"
				value="<?php echo esc_attr( (string) ( $dragoncheckoutguard_prefill['owner'] ?? '' ) ); ?>"
				class="regular-text"
			/>
		</p>
		<p>
			<label for="<?php echo esc_attr( $dragoncheckoutguard_id_prefix . 'provider' ); ?>"><strong><?php esc_html_e( 'Provider', 'dragon-checkout-guard' ); ?></strong></label>
			<input
				type="text"
				id="<?php echo esc_attr( $dragoncheckoutguard_id_prefix . 'provider' ); ?>"
				name="provider"
				value="<?php echo esc_attr( (string) ( $dragoncheckoutguard_prefill['provider'] ?? '' ) ); ?>"
				class="regular-text"
			/>
		</p>
		<p>
			<label for="<?php echo esc_attr( $dragoncheckoutguard_id_prefix . 'integrity_method' ); ?>">
				<strong><?php esc_html_e( 'Integrity method', 'dragon-checkout-guard' ); ?></strong>
			</label>
			<select id="<?php echo esc_attr( $dragoncheckoutguard_id_prefix . 'integrity_method' ); ?>" name="integrity_method" required>
				<?php foreach ( $dragoncheckoutguard_view['integrity_methods'] as $dragoncheckoutguard_method => $dragoncheckoutguard_method_label ) : ?>
					<option
						value="<?php echo esc_attr( $dragoncheckoutguard_method ); ?>"
						<?php selected( (string) ( $dragoncheckoutguard_prefill['integrity_method'] ?? 'none' ), $dragoncheckoutguard_method ); ?>
					><?php echo esc_html( $dragoncheckoutguard_method_label ); ?></option>
				<?php endforeach; ?>
			</select>
		</p>
		<p>
			<label for="<?php echo esc_attr( $dragoncheckoutguard_id_prefix . 'review_due_at' ); ?>"><strong><?php esc_html_e( 'Review due', 'dragon-checkout-guard' ); ?></strong></label>
			<input
				type="date"
				id="<?php echo esc_attr( $dragoncheckoutguard_id_prefix . 'review_due_at' ); ?>"
				name="review_due_at"
				value="<?php echo esc_attr( $dragoncheckoutguard_review ); ?>"
			/>
		</p>
	</div>

	<p>
		<label for="<?php echo esc_attr( $dragoncheckoutguard_id_prefix . 'business_purpose' ); ?>"><strong><?php esc_html_e( 'Business purpose', 'dragon-checkout-guard' ); ?></strong></label>
		<textarea
			id="<?php echo esc_attr( $dragoncheckoutguard_id_prefix . 'business_purpose' ); ?>"
			name="business_purpose"
			rows="2"
			class="large-text"
		><?php echo esc_textarea( (string) ( $dragoncheckoutguard_prefill['business_purpose'] ?? '' ) ); ?></textarea>
	</p>
</div>
