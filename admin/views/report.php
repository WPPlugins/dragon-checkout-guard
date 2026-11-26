<?php
/**
 * The printable evidence report: a standalone document an assessor can be
 * handed or a PDF can be printed from.
 *
 * No wp-admin chrome and no JavaScript; the only asset is the plugin's own
 * print stylesheet, enqueued by the handler. It is served straight out of an
 * `admin-post.php` handler, so every value on it is escaped here.
 *
 * @package DragonCheckoutGuard
 * @var array $dragoncheckoutguard_report
 */

namespace DragonCheckoutGuard;

defined( 'ABSPATH' ) || exit;

$dragoncheckoutguard_inventory        = $dragoncheckoutguard_report['inventory'];
$dragoncheckoutguard_evidence         = $dragoncheckoutguard_report['evidence'];
$dragoncheckoutguard_header_baselines = $dragoncheckoutguard_report['headers'];
$dragoncheckoutguard_inventory_labels = Export::inventory_labels();
$dragoncheckoutguard_evidence_labels  = Export::evidence_labels();

// Resolved by the handler: labels, route and user name, never keys and ids.
$dragoncheckoutguard_saq = $dragoncheckoutguard_report['saq'] ?? null;

$dragoncheckoutguard_outstanding         = $dragoncheckoutguard_report['outstanding'];
$dragoncheckoutguard_outstanding_summary = Export::outstanding_summary(
	(int) $dragoncheckoutguard_outstanding['scripts'],
	(int) $dragoncheckoutguard_outstanding['headers']
);
?>
<!DOCTYPE html>
<html <?php language_attributes(); ?>>
<head>
	<meta charset="<?php bloginfo( 'charset' ); ?>" />
	<meta name="viewport" content="width=device-width, initial-scale=1" />
	<meta name="robots" content="noindex, nofollow" />
	<title><?php esc_html_e( 'Payment page script integrity record', 'dragon-checkout-guard' ); ?></title>
	<?php wp_print_styles( 'dragoncheckoutguard-report' ); ?>
</head>
<body>

<h1><?php esc_html_e( 'Payment page script integrity record', 'dragon-checkout-guard' ); ?></h1>

<p class="dcg-meta">
	<strong><?php echo esc_html( $dragoncheckoutguard_report['site'] ); ?></strong>
	&middot;
	<?php
	printf(
		/* translators: %s: UTC date and time the report was generated. */
		esc_html__( 'Generated %s UTC', 'dragon-checkout-guard' ),
		esc_html( $dragoncheckoutguard_report['generated'] )
	);
	?>
	&middot;
	<?php esc_html_e( 'Every timestamp in this document is UTC', 'dragon-checkout-guard' ); ?>
</p>

<?php if ( null !== $dragoncheckoutguard_saq ) : ?>
	<h2><?php esc_html_e( 'Assessment context', 'dragon-checkout-guard' ); ?></h2>
	<p class="dcg-lede">
		<?php esc_html_e( 'How this site takes payment, as answered by the site owner, and the PCI SSC FAQ 1588 route those answers point at. It is the position the record below was kept against, not a determination of anything.', 'dragon-checkout-guard' ); ?>
	</p>

	<table>
		<tbody>
			<?php foreach ( $dragoncheckoutguard_saq['answers'] as $dragoncheckoutguard_answer ) : ?>
				<tr>
					<th scope="row"><?php echo esc_html( (string) $dragoncheckoutguard_answer['question'] ); ?></th>
					<td><?php echo esc_html( (string) $dragoncheckoutguard_answer['answer'] ); ?></td>
				</tr>
			<?php endforeach; ?>
			<tr>
				<th scope="row"><?php esc_html_e( 'Route indicated', 'dragon-checkout-guard' ); ?></th>
				<td>
					<strong><?php echo esc_html( (string) $dragoncheckoutguard_saq['route']['title'] ); ?></strong><br />
					<?php echo esc_html( (string) $dragoncheckoutguard_saq['route']['summary'] ); ?>
				</td>
			</tr>
			<tr>
				<th scope="row"><?php esc_html_e( 'Answered', 'dragon-checkout-guard' ); ?></th>
				<td>
					<?php
					printf(
						/* translators: 1: UTC date and time the answers were saved, 2: display name of the user who saved them. */
						esc_html__( '%1$s UTC by %2$s', 'dragon-checkout-guard' ),
						esc_html( (string) $dragoncheckoutguard_saq['saved_at'] ),
						esc_html( (string) $dragoncheckoutguard_saq['user'] )
					);
					?>
				</td>
			</tr>
		</tbody>
	</table>
<?php endif; ?>

<h2><?php esc_html_e( 'Script inventory (PCI DSS 6.4.3)', 'dragon-checkout-guard' ); ?></h2>
<p class="dcg-lede">
	<?php esc_html_e( 'Every script this plugin has seen on an in-scope payment page, with the business justification and integrity method recorded against it.', 'dragon-checkout-guard' ); ?>
</p>

<?php if ( ! empty( $dragoncheckoutguard_inventory['truncated'] ) ) : ?>
	<p class="dcg-note">
		<?php
		printf(
			/* translators: 1: number of scripts listed, 2: total number of scripts recorded. */
			esc_html__( 'This table lists the first %1$s of %2$s recorded scripts. Export the CSV for the full inventory.', 'dragon-checkout-guard' ),
			esc_html( number_format_i18n( count( $dragoncheckoutguard_inventory['rows'] ) ) ),
			esc_html( number_format_i18n( (int) $dragoncheckoutguard_inventory['total'] ) )
		);
		?>
	</p>
<?php endif; ?>

<?php
/**
 * A stored `Y-m-d H:i:s` as escaped HTML whose only legal break is the
 * space between the date and the time.
 *
 * The narrow columns on A4 are not wide enough to hold a whole
 * date-time, and without this the line breaks wherever it runs out:
 * "First: 2026-09-" on one line and "17 23:50:45" on the next, which an
 * assessor has to reassemble before they can read it. Returns '' for an
 * empty value, so a caller can test it the same way as a sub-line.
 *
 * @param string $value Stored timestamp, or ''.
 * @return string Escaped HTML.
 */
$dragoncheckoutguard_stamp = static function ( string $value ): string {
	if ( '' === $value ) {
		return '';
	}

	$parts = array_filter( explode( ' ', $value, 2 ), static fn( string $part ): bool => '' !== $part );
	$spans = array();

	foreach ( $parts as $part ) {
		$spans[] = '<span class="dcg-nowrap">' . esc_html( $part ) . '</span>';
	}

	return implode( ' ', $spans );
};
?>

<?php if ( empty( $dragoncheckoutguard_inventory['rows'] ) ) : ?>
	<p class="dcg-empty"><?php esc_html_e( 'No scripts have been recorded yet.', 'dragon-checkout-guard' ); ?></p>
<?php else : ?>
	<?php
	/**
	 * "<label>: <value>" for a sub-line inside a grouped inventory cell,
	 * or '' when there is nothing to show - a completely empty cell must
	 * stay empty rather than print a dangling label.
	 *
	 * @param string $label Already-translated field label.
	 * @param string $value Field value.
	 * @return string
	 */
	$dragoncheckoutguard_sub_line = static function ( string $label, string $value ): string {
		if ( '' === $value ) {
			return '';
		}

		return sprintf(
			/* translators: 1: field label, 2: field value. */
			__( '%1$s: %2$s', 'dragon-checkout-guard' ),
			$label,
			$value
		);
	};

	/**
	 * A labelled sub-line whose value is a timestamp: the label may fall to
	 * its own line, the timestamp may break only between date and time.
	 *
	 * @param string $label Already-translated field label.
	 * @param string $value Stored timestamp, or ''.
	 * @return string Escaped HTML.
	 */
	$dragoncheckoutguard_stamp_line = static function ( string $label, string $value ) use ( $dragoncheckoutguard_stamp ): string {
		$stamp = $dragoncheckoutguard_stamp( $value );

		if ( '' === $stamp ) {
			return '';
		}

		return sprintf(
			/* translators: 1: field label, 2: field value. */
			esc_html__( '%1$s: %2$s', 'dragon-checkout-guard' ),
			esc_html( $label ),
			$stamp
		);
	};
	?>
	<table class="dcg-inventory">
		<?php /* Widths chosen so a labelled timestamp ("Checked: 2026-09-21") keeps its label on the same line as its date; the time falls to the next line, which is the only break a stamp allows. */ ?>
		<colgroup>
			<col style="width: 19%" />
			<col style="width: 8%" />
			<col style="width: 9%" />
			<col style="width: 12%" />
			<col style="width: 11%" />
			<col style="width: 9%" />
			<col style="width: 12%" />
			<col style="width: 8%" />
			<col style="width: 12%" />
		</colgroup>
		<thead>
			<tr>
				<th scope="col"><?php echo esc_html( $dragoncheckoutguard_inventory_labels['script'] ); ?></th>
				<th scope="col"><?php echo esc_html( $dragoncheckoutguard_inventory_labels['pages'] ); ?></th>
				<th scope="col"><?php echo esc_html( $dragoncheckoutguard_inventory_labels['source'] ); ?></th>
				<th scope="col"><?php echo esc_html( $dragoncheckoutguard_inventory_labels['justification'] ); ?></th>
				<th scope="col"><?php echo esc_html( $dragoncheckoutguard_inventory_labels['status'] ); ?></th>
				<th scope="col"><?php esc_html_e( 'Authorised', 'dragon-checkout-guard' ); ?></th>
				<th scope="col"><?php esc_html_e( 'Integrity', 'dragon-checkout-guard' ); ?></th>
				<th scope="col"><?php echo esc_html( $dragoncheckoutguard_inventory_labels['review_due'] ); ?></th>
				<th scope="col"><?php esc_html_e( 'Seen', 'dragon-checkout-guard' ); ?></th>
			</tr>
		</thead>
		<tbody>
			<?php
			foreach ( $dragoncheckoutguard_inventory['rows'] as $dragoncheckoutguard_row ) :
				$dragoncheckoutguard_drifted = 'yes' === ( $dragoncheckoutguard_row['changed_since_authorised'] ?? '' );

				$dragoncheckoutguard_type_party = sprintf(
					/* translators: 1: script type ("Inline" or "External"), 2: script party ("First-party" or "Third-party"). Joined with a middle dot. */
					__( '%1$s · %2$s', 'dragon-checkout-guard' ),
					Export::type_label( (string) ( $dragoncheckoutguard_row['type'] ?? '' ) ),
					Export::party_label( (string) ( $dragoncheckoutguard_row['party'] ?? '' ) )
				);

				$dragoncheckoutguard_owner_line = $dragoncheckoutguard_sub_line(
					$dragoncheckoutguard_inventory_labels['owner'],
					(string) ( $dragoncheckoutguard_row['owner'] ?? '' )
				);

				$dragoncheckoutguard_purpose_line = $dragoncheckoutguard_sub_line(
					__( 'Purpose', 'dragon-checkout-guard' ),
					(string) ( $dragoncheckoutguard_row['business_purpose'] ?? '' )
				);

				$dragoncheckoutguard_checked_line = $dragoncheckoutguard_stamp_line(
					__( 'Checked', 'dragon-checkout-guard' ),
					(string) ( $dragoncheckoutguard_row['last_checked'] ?? '' )
				);

				$dragoncheckoutguard_first_line = $dragoncheckoutguard_stamp_line(
					__( 'First', 'dragon-checkout-guard' ),
					(string) ( $dragoncheckoutguard_row['first_seen'] ?? '' )
				);

				$dragoncheckoutguard_last_line = $dragoncheckoutguard_stamp_line(
					__( 'Last', 'dragon-checkout-guard' ),
					(string) ( $dragoncheckoutguard_row['last_seen'] ?? '' )
				);

				// An inline script's label is words and a registered handle,
				// not one long token: it breaks at a space or a hyphen, never
				// mid-word. Only a src earns the break-anywhere treatment.
				$dragoncheckoutguard_script_class = 'inline' === (string) ( $dragoncheckoutguard_row['type'] ?? '' )
					? 'dcg-mono dcg-label'
					: 'dcg-mono';

				?>
				<tr class="<?php echo $dragoncheckoutguard_drifted ? 'dcg-changed-row' : ''; ?>">
					<td>
						<div class="<?php echo esc_attr( $dragoncheckoutguard_script_class ); ?>"><?php echo esc_html( (string) ( $dragoncheckoutguard_row['script'] ?? '' ) ); ?></div>
						<div class="dcg-sub-muted"><?php echo esc_html( $dragoncheckoutguard_type_party ); ?></div>
					</td>
					<td><?php echo esc_html( (string) ( $dragoncheckoutguard_row['pages'] ?? '' ) ); ?></td>
					<td>
						<div><?php echo esc_html( (string) ( $dragoncheckoutguard_row['source'] ?? '' ) ); ?></div>
						<?php if ( '' !== (string) ( $dragoncheckoutguard_row['provider'] ?? '' ) ) : ?>
							<div><?php echo esc_html( (string) $dragoncheckoutguard_row['provider'] ); ?></div>
						<?php endif; ?>
					</td>
					<td>
						<div><?php echo esc_html( Export::justification_label( (string) ( $dragoncheckoutguard_row['justification'] ?? '' ) ) ); ?></div>
						<?php if ( '' !== $dragoncheckoutguard_owner_line ) : ?>
							<div class="dcg-sub-muted"><?php echo esc_html( $dragoncheckoutguard_owner_line ); ?></div>
						<?php endif; ?>
						<?php if ( '' !== $dragoncheckoutguard_purpose_line ) : ?>
							<div class="dcg-sub-muted"><?php echo esc_html( $dragoncheckoutguard_purpose_line ); ?></div>
						<?php endif; ?>
					</td>
					<td>
						<div><?php echo esc_html( (string) ( $dragoncheckoutguard_row['status'] ?? '' ) ); ?></div>
						<?php if ( '' !== (string) ( $dragoncheckoutguard_row['changed_since_authorised'] ?? '' ) ) : ?>
							<div class="dcg-sub-muted">
								<?php
								printf(
									/* translators: 1: field label, 2: field value. */
									esc_html__( '%1$s: %2$s', 'dragon-checkout-guard' ),
									esc_html( $dragoncheckoutguard_inventory_labels['changed_since_authorised'] ),
									$dragoncheckoutguard_drifted
										? '<strong class="dcg-changed">' . esc_html__( 'Yes', 'dragon-checkout-guard' ) . '</strong>'
										: esc_html__( 'No', 'dragon-checkout-guard' )
								);
								?>
							</div>
						<?php endif; ?>
					</td>
					<td>
						<?php if ( '' !== (string) ( $dragoncheckoutguard_row['authorised_by'] ?? '' ) ) : ?>
							<div><?php echo esc_html( (string) $dragoncheckoutguard_row['authorised_by'] ); ?></div>
						<?php endif; ?>
						<?php if ( '' !== (string) ( $dragoncheckoutguard_row['authorised_at'] ?? '' ) ) : ?>
							<div><?php echo $dragoncheckoutguard_stamp( (string) $dragoncheckoutguard_row['authorised_at'] ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- The stamp closure escapes the value it wraps. ?></div>
						<?php endif; ?>
					</td>
					<td>
						<div><?php echo esc_html( (string) ( $dragoncheckoutguard_row['integrity_method'] ?? '' ) ); ?></div>
						<?php if ( '' !== (string) ( $dragoncheckoutguard_row['current_hash'] ?? '' ) ) : ?>
							<div class="dcg-mono"><?php echo esc_html( (string) $dragoncheckoutguard_row['current_hash'] ); ?></div>
						<?php endif; ?>
						<?php if ( '' !== $dragoncheckoutguard_checked_line ) : ?>
							<div><?php echo $dragoncheckoutguard_checked_line; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Built by the stamp-line closure above, which escapes every value it puts in. ?></div>
						<?php endif; ?>
						<?php if ( '' !== (string) ( $dragoncheckoutguard_row['integrity_error'] ?? '' ) ) : ?>
							<div><?php echo esc_html( (string) $dragoncheckoutguard_row['integrity_error'] ); ?></div>
						<?php endif; ?>
					</td>
					<td><?php echo $dragoncheckoutguard_stamp( (string) ( $dragoncheckoutguard_row['review_due'] ?? '' ) ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- The stamp closure escapes the value it wraps. ?></td>
					<td>
						<?php if ( '' !== $dragoncheckoutguard_first_line ) : ?>
							<div><?php echo $dragoncheckoutguard_first_line; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Built by the stamp-line closure above, which escapes every value it puts in. ?></div>
						<?php endif; ?>
						<?php if ( '' !== $dragoncheckoutguard_last_line ) : ?>
							<div><?php echo $dragoncheckoutguard_last_line; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Built by the stamp-line closure above, which escapes every value it puts in. ?></div>
						<?php endif; ?>
					</td>
				</tr>
			<?php endforeach; ?>
		</tbody>
	</table>
<?php endif; ?>

<h2><?php esc_html_e( 'Check record (PCI DSS 11.6.1)', 'dragon-checkout-guard' ); ?></h2>
<p class="dcg-lede">
	<?php
	printf(
		/* translators: %s: number of days the check record covers. */
		esc_html( _n( 'Every check of the payment pages in the last %s day, what each one found, and any page it could not read. A check that read no page is marked incomplete, never "No change".', 'Every check of the payment pages in the last %s days, what each one found, and any page it could not read. A check that read no page is marked incomplete, never "No change".', (int) $dragoncheckoutguard_report['days'], 'dragon-checkout-guard' ) ),
		esc_html( number_format_i18n( (int) $dragoncheckoutguard_report['days'] ) )
	);
	?>
</p>

<?php if ( ! empty( $dragoncheckoutguard_evidence['truncated'] ) ) : ?>
	<p class="dcg-note">
		<?php esc_html_e( 'More checks were recorded in this window than this table can list. Export the CSV for the full record.', 'dragon-checkout-guard' ); ?>
	</p>
<?php endif; ?>

<?php if ( '' !== $dragoncheckoutguard_outstanding_summary ) : ?>
	<p class="dcg-note"><?php echo esc_html( $dragoncheckoutguard_outstanding_summary ); ?></p>
<?php endif; ?>

<?php if ( empty( $dragoncheckoutguard_evidence['rows'] ) ) : ?>
	<p class="dcg-empty"><?php esc_html_e( 'No checks have been recorded in this window.', 'dragon-checkout-guard' ); ?></p>
<?php else : ?>
	<table>
		<thead>
			<tr>
				<?php foreach ( $dragoncheckoutguard_evidence_labels as $dragoncheckoutguard_label ) : ?>
					<th scope="col"><?php echo esc_html( $dragoncheckoutguard_label ); ?></th>
				<?php endforeach; ?>
			</tr>
		</thead>
		<tbody>
			<?php foreach ( $dragoncheckoutguard_evidence['rows'] as $dragoncheckoutguard_row ) : ?>
				<tr>
					<?php
					foreach ( array_keys( $dragoncheckoutguard_evidence_labels ) as $dragoncheckoutguard_column ) :
						$dragoncheckoutguard_cell = (string) ( $dragoncheckoutguard_row[ $dragoncheckoutguard_column ] ?? '' );

						// The stored trigger is a machine value the CSV keeps
						// as it is; the printed record is read by a person.
						if ( 'trigger' === $dragoncheckoutguard_column ) {
							$dragoncheckoutguard_cell = Export::trigger_label( $dragoncheckoutguard_cell );
						} elseif ( 'outcome' === $dragoncheckoutguard_column ) {
							$dragoncheckoutguard_cell = Export::outcome_label( $dragoncheckoutguard_cell );
						} elseif ( 'alert' === $dragoncheckoutguard_column ) {
							$dragoncheckoutguard_cell = Export::alert_label( $dragoncheckoutguard_cell );
						} elseif ( 'pages_not_read' === $dragoncheckoutguard_column ) {
							$dragoncheckoutguard_cell = Export::pages_not_read_label( $dragoncheckoutguard_cell, Scope::page_keys() );
						} elseif ( 'checked_at' !== $dragoncheckoutguard_column && is_numeric( $dragoncheckoutguard_cell ) ) {
							$dragoncheckoutguard_cell = number_format_i18n( (int) $dragoncheckoutguard_cell );
						}

						if ( 'checked_at' === $dragoncheckoutguard_column ) {
							?>
							<td><?php echo $dragoncheckoutguard_stamp( $dragoncheckoutguard_cell ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- The stamp closure escapes the value it wraps. ?></td>
							<?php
							continue;
						}
						?>
						<td><?php echo esc_html( $dragoncheckoutguard_cell ); ?></td>
					<?php endforeach; ?>
				</tr>
			<?php endforeach; ?>
		</tbody>
	</table>
<?php endif; ?>

<h2><?php esc_html_e( 'Response header baseline', 'dragon-checkout-guard' ); ?></h2>
<p class="dcg-lede">
	<?php esc_html_e( 'The security headers each payment page was serving when its baseline was accepted, and what it serves now.', 'dragon-checkout-guard' ); ?>
</p>

<?php if ( empty( $dragoncheckoutguard_header_baselines ) ) : ?>
	<p class="dcg-empty"><?php esc_html_e( 'No header baseline has been recorded yet.', 'dragon-checkout-guard' ); ?></p>
<?php else : ?>
	<?php foreach ( $dragoncheckoutguard_header_baselines as $dragoncheckoutguard_page_key => $dragoncheckoutguard_header_rows ) : ?>
		<h3><?php echo esc_html( Admin::page_label( (string) $dragoncheckoutguard_page_key ) ); ?></h3>
		<table>
			<thead>
				<tr>
					<th scope="col"><?php esc_html_e( 'Header', 'dragon-checkout-guard' ); ?></th>
					<th scope="col"><?php esc_html_e( 'Baseline value', 'dragon-checkout-guard' ); ?></th>
					<th scope="col"><?php esc_html_e( 'Current value', 'dragon-checkout-guard' ); ?></th>
					<th scope="col"><?php esc_html_e( 'State', 'dragon-checkout-guard' ); ?></th>
					<th scope="col"><?php esc_html_e( 'Baseline set', 'dragon-checkout-guard' ); ?></th>
					<th scope="col"><?php esc_html_e( 'Last seen', 'dragon-checkout-guard' ); ?></th>
				</tr>
			</thead>
			<tbody>
				<?php foreach ( $dragoncheckoutguard_header_rows as $dragoncheckoutguard_header ) : ?>
					<tr>
						<td class="dcg-mono"><?php echo esc_html( (string) $dragoncheckoutguard_header['header_name'] ); ?></td>
						<td class="dcg-mono"><?php echo esc_html( (string) ( $dragoncheckoutguard_header['baseline_value'] ?? '' ) ); ?></td>
						<td class="dcg-mono"><?php echo esc_html( (string) ( $dragoncheckoutguard_header['current_value'] ?? '' ) ); ?></td>
						<td>
							<?php
							echo esc_html(
								empty( $dragoncheckoutguard_header['changed'] )
									? __( 'Matches baseline', 'dragon-checkout-guard' )
									: __( 'Changed since baseline', 'dragon-checkout-guard' )
							);
							?>
						</td>
						<td><?php echo $dragoncheckoutguard_stamp( (string) ( $dragoncheckoutguard_header['baseline_at'] ?? '' ) ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- The stamp closure escapes the value it wraps. ?></td>
						<td><?php echo $dragoncheckoutguard_stamp( (string) ( $dragoncheckoutguard_header['last_seen'] ?? '' ) ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- The stamp closure escapes the value it wraps. ?></td>
					</tr>
				<?php endforeach; ?>
			</tbody>
		</table>
	<?php endforeach; ?>
<?php endif; ?>

<footer>
	<?php esc_html_e( "Generated by Dragon Checkout Guard as evidence supporting the site's own PCI DSS assessment; it is not a certification.", 'dragon-checkout-guard' ); ?>
</footer>

</body>
</html>
