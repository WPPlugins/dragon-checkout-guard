<?php
/**
 * Assessment guide tab: the SAQ A eligibility self-check, the route those
 * answers point at, and what to keep for it.
 *
 * @package DragonCheckoutGuard
 * @var array $dragoncheckoutguard_view
 */

namespace DragonCheckoutGuard;

defined( 'ABSPATH' ) || exit;

$dragoncheckoutguard_questions = $dragoncheckoutguard_view['questions'];
$dragoncheckoutguard_answers   = $dragoncheckoutguard_view['answers'];
$dragoncheckoutguard_route     = $dragoncheckoutguard_view['route'];
?>

<div class="dragon-finding dragon-finding--ok">
	<strong><?php esc_html_e( 'Which route applies to you', 'dragon-checkout-guard' ); ?></strong>
	<p>
		<?php esc_html_e( 'PCI SSC FAQ 1588 says an e-commerce merchant that embeds a payment form served by a provider with its own PCI DSS attestation keeps its SAQ A eligibility by confirming its site is not susceptible to attacks from scripts. Two routes are accepted: apply techniques such as those in requirements 6.4.3 and 11.6.1 to your own page, or hold written confirmation from the provider that its embedded form includes those protections when implemented to its instructions. Answer the three questions below and this tab shows which route your answers point at, and what to keep for it.', 'dragon-checkout-guard' ); ?>
	</p>
	<p>
		<a href="<?php echo esc_url( $dragoncheckoutguard_view['faq_url'] ); ?>" target="_blank" rel="noopener noreferrer">
			<?php esc_html_e( 'Read FAQ 1588 at the PCI Security Standards Council', 'dragon-checkout-guard' ); ?>
		</a>
	</p>
</div>

<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="dragoncheckoutguard-saq">
	<?php wp_nonce_field( 'dragoncheckoutguard_save_saq' ); ?>
	<input type="hidden" name="action" value="dragoncheckoutguard_save_saq" />
	<input type="hidden" name="tab" value="saq" />

	<?php foreach ( $dragoncheckoutguard_questions as $dragoncheckoutguard_key => $dragoncheckoutguard_question ) : ?>
		<?php $dragoncheckoutguard_chosen = isset( $dragoncheckoutguard_answers[ $dragoncheckoutguard_key ] ) ? (string) $dragoncheckoutguard_answers[ $dragoncheckoutguard_key ] : ''; ?>
		<fieldset class="dragoncheckoutguard-saq-question">
			<legend><?php echo esc_html( (string) $dragoncheckoutguard_question['label'] ); ?></legend>
			<p class="description"><?php echo esc_html( (string) $dragoncheckoutguard_question['description'] ); ?></p>

			<?php foreach ( $dragoncheckoutguard_question['options'] as $dragoncheckoutguard_value => $dragoncheckoutguard_label ) : ?>
				<label class="dragoncheckoutguard-saq-option">
					<input
						type="radio"
						name="<?php echo esc_attr( (string) $dragoncheckoutguard_key ); ?>"
						value="<?php echo esc_attr( (string) $dragoncheckoutguard_value ); ?>"
						<?php checked( $dragoncheckoutguard_chosen, (string) $dragoncheckoutguard_value ); ?>
					/>
					<?php echo esc_html( (string) $dragoncheckoutguard_label ); ?>
				</label>
			<?php endforeach; ?>
		</fieldset>
	<?php endforeach; ?>

	<p class="submit">
		<button type="submit" class="button button-primary"><?php esc_html_e( 'Save answers', 'dragon-checkout-guard' ); ?></button>
	</p>
</form>

<?php if ( null === $dragoncheckoutguard_route ) : ?>
	<div class="dragon-empty">
		<p><?php esc_html_e( 'Answer the three questions and save them to see the route they point at. Your answers are also printed on the evidence report, so an assessor can see the position you are working from.', 'dragon-checkout-guard' ); ?></p>
	</div>
<?php else : ?>
	<div class="dragon-card dragoncheckoutguard-saq-route">
		<h2><?php echo esc_html( (string) $dragoncheckoutguard_route['title'] ); ?></h2>
		<p><?php echo esc_html( (string) $dragoncheckoutguard_route['summary'] ); ?></p>

		<h3><?php esc_html_e( 'What to keep', 'dragon-checkout-guard' ); ?></h3>
		<ul class="dragoncheckoutguard-saq-evidence">
			<?php foreach ( (array) $dragoncheckoutguard_route['evidence'] as $dragoncheckoutguard_line ) : ?>
				<li><?php echo esc_html( (string) $dragoncheckoutguard_line ); ?></li>
			<?php endforeach; ?>
		</ul>

		<?php if ( '' !== (string) $dragoncheckoutguard_view['saved_at'] ) : ?>
			<p class="dragoncheckoutguard-muted">
				<?php
				printf(
					/* translators: %s: UTC date and time the answers were saved. */
					esc_html__( 'Answers saved %s UTC', 'dragon-checkout-guard' ),
					esc_html( (string) $dragoncheckoutguard_view['saved_at'] )
				);
				?>
			</p>
		<?php endif; ?>
	</div>
<?php endif; ?>

<p class="description dragoncheckoutguard-saq-disclaimer">
	<?php esc_html_e( 'This guide explains which PCI SSC FAQ 1588 route your answers point to. It is guidance, not a determination; your acquirer or assessor decides your SAQ.', 'dragon-checkout-guard' ); ?>
</p>
