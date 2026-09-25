<?php
/**
 * Inventory tab: stat cards, toolbar, and the script (or browser-observation)
 * table.
 *
 * Every value rendered here came off a payment page this plugin does not
 * control, so all of it is escaped - including hashes, header values, page
 * keys and event payloads.
 *
 * @package DragonCheckoutGuard
 * @var array $dragoncheckoutguard_view
 */

namespace DragonCheckoutGuard;

defined( 'ABSPATH' ) || exit;

$dragoncheckoutguard_status  = (string) $dragoncheckoutguard_view['status'];
$dragoncheckoutguard_browser = 'browser' === $dragoncheckoutguard_status;
$dragoncheckoutguard_counts  = $dragoncheckoutguard_view['counts'];
$dragoncheckoutguard_total   = (int) $dragoncheckoutguard_view['total'];
$dragoncheckoutguard_pages   = (int) ceil( $dragoncheckoutguard_total / max( 1, (int) $dragoncheckoutguard_view['per_page'] ) );
$dragoncheckoutguard_paged   = (int) $dragoncheckoutguard_view['paged'];
$dragoncheckoutguard_post    = admin_url( 'admin-post.php' );

$dragoncheckoutguard_filters = array(
	''           => __( 'All', 'dragon-checkout-guard' ),
	'new'        => __( 'New', 'dragon-checkout-guard' ),
	'authorised' => __( 'Authorised', 'dragon-checkout-guard' ),
	'changed'    => __( 'Changed', 'dragon-checkout-guard' ),
	'ignored'    => __( 'Ignored', 'dragon-checkout-guard' ),
	'browser'    => __( 'Browser-only', 'dragon-checkout-guard' ),
);

// Browser-reported srcs are raw: the collector stores what the page loaded,
// query string and all. Resolved once here, not per row - the filter behind
// it runs on every call.
$dragoncheckoutguard_redacted = Settings::redacted_params();

// GET exports, so the nonce travels as `_wpnonce` for the
// `check_admin_referer()` in `Admin_Actions::guard()`. The report opens in a
// new tab: it is a standalone document meant for the browser's print dialog,
// not another admin screen.
$dragoncheckoutguard_export_inventory = wp_nonce_url(
	admin_url( 'admin-post.php?action=dragoncheckoutguard_export_inventory' ),
	'dragoncheckoutguard_export_inventory'
);
$dragoncheckoutguard_export_evidence  = wp_nonce_url(
	admin_url( 'admin-post.php?action=dragoncheckoutguard_export_evidence' ),
	'dragoncheckoutguard_export_evidence'
);
$dragoncheckoutguard_export_report    = wp_nonce_url(
	admin_url( 'admin-post.php?action=dragoncheckoutguard_export_evidence&format=html' ),
	'dragoncheckoutguard_export_evidence'
);

$dragoncheckoutguard_filter_counts = array(
	''           => (int) $dragoncheckoutguard_counts['total'],
	'new'        => (int) $dragoncheckoutguard_counts['new'],
	'authorised' => (int) $dragoncheckoutguard_counts['authorised'],
	'changed'    => (int) $dragoncheckoutguard_counts['changed'],
	'ignored'    => (int) $dragoncheckoutguard_counts['ignored'],
	'browser'    => (int) $dragoncheckoutguard_view['browser_only'],
);
?>

<div class="dragoncheckoutguard-stats">
	<div class="dragon-card dragoncheckoutguard-stat">
		<span class="dragoncheckoutguard-stat-label"><?php esc_html_e( 'Scripts', 'dragon-checkout-guard' ); ?></span>
		<span class="dragoncheckoutguard-stat-value"><?php echo esc_html( number_format_i18n( (int) $dragoncheckoutguard_counts['total'] ) ); ?></span>
	</div>
	<div class="dragon-card dragoncheckoutguard-stat">
		<span class="dragoncheckoutguard-stat-label"><?php esc_html_e( 'Unauthorised', 'dragon-checkout-guard' ); ?></span>
		<span class="dragoncheckoutguard-stat-value"><?php echo esc_html( number_format_i18n( (int) $dragoncheckoutguard_counts['new'] ) ); ?></span>
	</div>
	<div class="dragon-card dragoncheckoutguard-stat">
		<span class="dragoncheckoutguard-stat-label"><?php esc_html_e( 'Changed since authorised', 'dragon-checkout-guard' ); ?></span>
		<?php // Authorised rows only: a new or ignored row with the changed flag was never authorised. ?>
		<span class="dragoncheckoutguard-stat-value"><?php echo esc_html( number_format_i18n( (int) ( $dragoncheckoutguard_counts['changed_authorised'] ?? 0 ) ) ); ?></span>
	</div>
	<div class="dragon-card dragoncheckoutguard-stat">
		<span class="dragoncheckoutguard-stat-label"><?php esc_html_e( 'Runtime-only, unconfirmed', 'dragon-checkout-guard' ); ?></span>
		<span class="dragoncheckoutguard-stat-value"><?php echo esc_html( number_format_i18n( (int) $dragoncheckoutguard_view['browser_only'] ) ); ?></span>
	</div>
	<div class="dragon-card dragoncheckoutguard-stat">
		<span class="dragoncheckoutguard-stat-label"><?php esc_html_e( 'Last capture', 'dragon-checkout-guard' ); ?></span>
		<span class="dragoncheckoutguard-stat-value dragoncheckoutguard-stat-value--small">
			<?php
			if ( null === $dragoncheckoutguard_view['last_capture'] ) {
				esc_html_e( 'Never', 'dragon-checkout-guard' );
			} else {
				echo esc_html(
					sprintf(
						/* translators: 1: how long ago the last capture ran, 2: the payment page it captured. */
						_x( '%1$s · %2$s', 'last capture: time ago and page', 'dragon-checkout-guard' ),
						Admin::ago( $dragoncheckoutguard_view['last_capture']['time'] ),
						Admin::page_label( $dragoncheckoutguard_view['last_capture']['page_key'] )
					)
				);
			}
			?>
		</span>
	</div>
</div>

<div class="dragon-toolbar">
	<form method="post" action="<?php echo esc_url( $dragoncheckoutguard_post ); ?>" class="dragoncheckoutguard-inline-form">
		<?php wp_nonce_field( 'dragoncheckoutguard_scan_now' ); ?>
		<input type="hidden" name="action" value="dragoncheckoutguard_scan_now" />
		<input type="hidden" name="status" value="<?php echo esc_attr( $dragoncheckoutguard_status ); ?>" />
		<button type="submit" class="button button-primary"><?php esc_html_e( 'Scan now', 'dragon-checkout-guard' ); ?></button>
	</form>

	<span
		class="dragoncheckoutguard-progress"
		data-dragoncheckoutguard-progress="<?php echo ( $dragoncheckoutguard_view['progress']['running'] || $dragoncheckoutguard_view['just_queued'] ) ? '1' : '0'; ?>"
		data-dragoncheckoutguard-since="<?php echo esc_attr( (string) (int) ( $dragoncheckoutguard_view['queued_at'] ?? 0 ) ); ?>"
		aria-live="polite"
	>
		<?php
		if ( $dragoncheckoutguard_view['progress']['running'] || $dragoncheckoutguard_view['just_queued'] ) {
			esc_html_e( 'Scanning…', 'dragon-checkout-guard' );
		} elseif ( '' !== $dragoncheckoutguard_view['last_scan']['finished'] ) {
			printf(
				/* translators: %s: human-readable time difference, e.g. "2 hours ago". */
				esc_html__( 'Last scan %s', 'dragon-checkout-guard' ),
				esc_html( Admin::ago( $dragoncheckoutguard_view['last_scan']['finished'] ) )
			);
		}
		?>
	</span>

	<ul class="subsubsub">
		<?php foreach ( $dragoncheckoutguard_filters as $dragoncheckoutguard_key => $dragoncheckoutguard_label ) : ?>
			<li>
				<a
					href="
					<?php
					echo esc_url(
						Admin::url(
							'' === $dragoncheckoutguard_key ? array( 'tab' => 'inventory' ) : array(
								'tab'    => 'inventory',
								'status' => $dragoncheckoutguard_key,
							)
						)
					);
					?>
							"
					class="<?php echo $dragoncheckoutguard_status === $dragoncheckoutguard_key ? 'current' : ''; ?>"
				>
					<?php echo esc_html( $dragoncheckoutguard_label ); ?>
					<span class="count">(<?php echo esc_html( number_format_i18n( $dragoncheckoutguard_filter_counts[ $dragoncheckoutguard_key ] ) ); ?>)</span>
				</a>
			</li>
		<?php endforeach; ?>
	</ul>

	<span class="dragoncheckoutguard-exports">
		<a class="button" href="<?php echo esc_url( $dragoncheckoutguard_export_inventory ); ?>">
			<?php esc_html_e( 'Export inventory (CSV)', 'dragon-checkout-guard' ); ?>
		</a>
		<a class="button" href="<?php echo esc_url( $dragoncheckoutguard_export_evidence ); ?>">
			<?php esc_html_e( 'Evidence record (CSV)', 'dragon-checkout-guard' ); ?>
		</a>
		<a class="button" href="<?php echo esc_url( $dragoncheckoutguard_export_report ); ?>" target="_blank" rel="noopener noreferrer">
			<?php esc_html_e( 'Print evidence report', 'dragon-checkout-guard' ); ?>
		</a>
	</span>

	<form method="get" action="<?php echo esc_url( admin_url( 'tools.php' ) ); ?>" class="search-box">
		<input type="hidden" name="page" value="<?php echo esc_attr( Admin::PAGE_SLUG ); ?>" />
		<input type="hidden" name="tab" value="inventory" />
		<input type="hidden" name="status" value="<?php echo esc_attr( $dragoncheckoutguard_status ); ?>" />
		<label class="screen-reader-text" for="dragoncheckoutguard-search"><?php esc_html_e( 'Search scripts', 'dragon-checkout-guard' ); ?></label>
		<input type="search" id="dragoncheckoutguard-search" name="s" value="<?php echo esc_attr( (string) $dragoncheckoutguard_view['search'] ); ?>" placeholder="<?php esc_attr_e( 'Search src, handle, source', 'dragon-checkout-guard' ); ?>" />
		<button type="submit" class="button"><?php esc_html_e( 'Search', 'dragon-checkout-guard' ); ?></button>
	</form>
</div>

<?php
$dragoncheckoutguard_issues = Admin::scan_issues( $dragoncheckoutguard_view['last_scan']['keys'] );
?>

<?php if ( ! empty( $dragoncheckoutguard_issues ) ) : ?>
	<div class="dragon-finding dragon-finding--warning">
		<strong><?php esc_html_e( 'The last scan did not cover every page', 'dragon-checkout-guard' ); ?></strong>
		<ul class="dragoncheckoutguard-scan-issues">
			<?php foreach ( $dragoncheckoutguard_issues as $dragoncheckoutguard_issue ) : ?>
				<li>
					<strong><?php echo esc_html( Admin::page_label( $dragoncheckoutguard_issue['key'] ) ); ?></strong>
					<?php Admin::pill( $dragoncheckoutguard_issue['variant'], $dragoncheckoutguard_issue['label'] ); ?>
					<?php if ( '' !== $dragoncheckoutguard_issue['message'] ) : ?>
						<span class="dragoncheckoutguard-muted"><?php echo esc_html( $dragoncheckoutguard_issue['message'] ); ?></span>
					<?php endif; ?>
				</li>
			<?php endforeach; ?>
		</ul>
	</div>
<?php endif; ?>

<?php if ( $dragoncheckoutguard_browser ) : ?>

	<div class="dragon-finding dragon-finding--warning">
		<strong><?php esc_html_e( 'Runtime observations, not inventory', 'dragon-checkout-guard' ); ?></strong>
		<p>
			<?php esc_html_e( 'These scripts were reported by the browser collector and have not been seen by server-side capture. Unconfirmed runtime observations are not part of the inventory and are never integrity-checked. Confirm one to promote it, or dismiss it.', 'dragon-checkout-guard' ); ?>
		</p>
	</div>

	<?php if ( empty( $dragoncheckoutguard_view['observations'] ) ) : ?>
		<div class="dragon-empty">
			<p><?php esc_html_e( 'No unconfirmed runtime observations.', 'dragon-checkout-guard' ); ?></p>
		</div>
	<?php else : ?>
		<form method="post" action="<?php echo esc_url( $dragoncheckoutguard_post ); ?>" class="dragoncheckoutguard-inline-form dragoncheckoutguard-bulk">
			<?php wp_nonce_field( 'dragoncheckoutguard_dismiss_all_obs' ); ?>
			<input type="hidden" name="action" value="dragoncheckoutguard_dismiss_all_obs" />
			<input type="hidden" name="status" value="browser" />
			<button type="submit" class="button" data-dragoncheckoutguard-confirm="dismiss_all">
				<?php esc_html_e( 'Dismiss all unconfirmed', 'dragon-checkout-guard' ); ?>
			</button>
		</form>

		<table class="wp-list-table widefat dragoncheckoutguard-table">
			<thead>
				<tr>
					<th scope="col"><?php esc_html_e( 'Script', 'dragon-checkout-guard' ); ?></th>
					<th scope="col"><?php esc_html_e( 'Page', 'dragon-checkout-guard' ); ?></th>
					<th scope="col"><?php esc_html_e( 'Loaded', 'dragon-checkout-guard' ); ?></th>
					<th scope="col"><?php esc_html_e( 'Reports', 'dragon-checkout-guard' ); ?></th>
					<th scope="col"><?php esc_html_e( 'Last seen', 'dragon-checkout-guard' ); ?></th>
					<th scope="col"><?php esc_html_e( 'Actions', 'dragon-checkout-guard' ); ?></th>
				</tr>
			</thead>
			<tbody>
				<?php foreach ( $dragoncheckoutguard_view['observations'] as $dragoncheckoutguard_obs ) : ?>
					<tr>
						<td class="column-source">
							<?php if ( ! empty( $dragoncheckoutguard_obs['src'] ) ) : ?>
								<code class="dragon-mono"><?php echo esc_html( Url_Normaliser::display( (string) $dragoncheckoutguard_obs['src'], $dragoncheckoutguard_redacted ) ); ?></code>
							<?php else : ?>
								<?php Admin::pill( 'code', __( 'inline', 'dragon-checkout-guard' ) ); ?>
								<code class="dragon-mono"><?php echo esc_html( substr( (string) $dragoncheckoutguard_obs['inline_hash'], 0, 16 ) ); ?></code>
							<?php endif; ?>
							<?php if ( 'script' !== (string) $dragoncheckoutguard_obs['kind'] && '' !== (string) $dragoncheckoutguard_obs['kind'] ) : ?>
								<?php Admin::pill( 'info', Admin::kind_label( (string) $dragoncheckoutguard_obs['kind'] ) ); ?>
							<?php endif; ?>
						</td>
						<td><?php echo esc_html( Admin::page_label( (string) $dragoncheckoutguard_obs['page_key'] ) ); ?></td>
						<td>
							<?php if ( ! empty( $dragoncheckoutguard_obs['dyn'] ) ) : ?>
								<?php Admin::pill( 'info', __( 'appeared at runtime', 'dragon-checkout-guard' ) ); ?>
							<?php else : ?>
								<?php Admin::pill( 'muted', __( 'in page markup', 'dragon-checkout-guard' ) ); ?>
							<?php endif; ?>
						</td>
						<td><?php echo esc_html( number_format_i18n( (int) $dragoncheckoutguard_obs['count'] ) ); ?></td>
						<td title="<?php echo esc_attr( Admin::absolute( (string) $dragoncheckoutguard_obs['last_seen'] ) ); ?>">
							<?php echo esc_html( Admin::ago( (string) $dragoncheckoutguard_obs['last_seen'] ) ); ?>
						</td>
						<td class="column-actions">
							<form method="post" action="<?php echo esc_url( $dragoncheckoutguard_post ); ?>" class="dragoncheckoutguard-inline-form">
								<?php wp_nonce_field( 'dragoncheckoutguard_confirm_obs' ); ?>
								<input type="hidden" name="action" value="dragoncheckoutguard_confirm_obs" />
								<input type="hidden" name="id" value="<?php echo esc_attr( (string) $dragoncheckoutguard_obs['id'] ); ?>" />
								<button type="submit" class="button button-small"><?php esc_html_e( 'Confirm', 'dragon-checkout-guard' ); ?></button>
							</form>
							<form method="post" action="<?php echo esc_url( $dragoncheckoutguard_post ); ?>" class="dragoncheckoutguard-inline-form">
								<?php wp_nonce_field( 'dragoncheckoutguard_dismiss_obs' ); ?>
								<input type="hidden" name="action" value="dragoncheckoutguard_dismiss_obs" />
								<input type="hidden" name="id" value="<?php echo esc_attr( (string) $dragoncheckoutguard_obs['id'] ); ?>" />
								<button type="submit" class="button button-small button-link"><?php esc_html_e( 'Dismiss', 'dragon-checkout-guard' ); ?></button>
							</form>
						</td>
					</tr>
				<?php endforeach; ?>
			</tbody>
		</table>
	<?php endif; ?>

<?php else : ?>

	<form
		id="dragoncheckoutguard-bulk"
		method="post"
		action="<?php echo esc_url( $dragoncheckoutguard_post ); ?>"
		class="dragoncheckoutguard-bulk"
	>
		<?php wp_nonce_field( 'dragoncheckoutguard_authorise' ); ?>
		<input type="hidden" name="action" value="dragoncheckoutguard_authorise" />
		<input type="hidden" name="status" value="<?php echo esc_attr( $dragoncheckoutguard_status ); ?>" />
		<input type="hidden" name="s" value="<?php echo esc_attr( (string) $dragoncheckoutguard_view['search'] ); ?>" />
		<input type="hidden" name="paged" value="<?php echo esc_attr( (string) $dragoncheckoutguard_paged ); ?>" />

		<details class="dragoncheckoutguard-panel">
			<summary><?php esc_html_e( 'Authorise checked scripts', 'dragon-checkout-guard' ); ?></summary>
			<div class="dragoncheckoutguard-panel-body">
				<?php
				$dragoncheckoutguard_field_prefix = 'bulk';
				$dragoncheckoutguard_prefill      = array();
				require DRAGONCHECKOUTGUARD_PLUGIN_DIR . 'admin/views/authorise-fields.php';
				?>
				<p>
					<button type="submit" class="button button-primary"><?php esc_html_e( 'Authorise checked', 'dragon-checkout-guard' ); ?></button>
				</p>
			</div>
		</details>
	</form>

	<?php if ( empty( $dragoncheckoutguard_view['rows'] ) ) : ?>
		<div class="dragon-empty">
			<p><?php esc_html_e( 'No scripts match this filter.', 'dragon-checkout-guard' ); ?></p>
		</div>
	<?php else : ?>
		<table class="wp-list-table widefat dragoncheckoutguard-table">
			<thead>
				<tr>
					<td class="manage-column check-column">
						<label class="screen-reader-text" for="dragoncheckoutguard-select-all"><?php esc_html_e( 'Select all', 'dragon-checkout-guard' ); ?></label>
						<input type="checkbox" id="dragoncheckoutguard-select-all" data-dragoncheckoutguard-select-all="1" />
					</td>
					<th scope="col"><?php esc_html_e( 'Script', 'dragon-checkout-guard' ); ?></th>
					<th scope="col"><?php esc_html_e( 'Source', 'dragon-checkout-guard' ); ?></th>
					<th scope="col"><?php esc_html_e( 'Pages', 'dragon-checkout-guard' ); ?></th>
					<th scope="col"><?php esc_html_e( 'Seen by', 'dragon-checkout-guard' ); ?></th>
					<th scope="col"><?php esc_html_e( 'Integrity', 'dragon-checkout-guard' ); ?></th>
					<th scope="col"><?php esc_html_e( 'Status', 'dragon-checkout-guard' ); ?></th>
					<th scope="col"><?php esc_html_e( 'Seen', 'dragon-checkout-guard' ); ?></th>
					<th scope="col"><?php esc_html_e( 'Actions', 'dragon-checkout-guard' ); ?></th>
				</tr>
			</thead>
			<tbody>
				<?php
				foreach ( $dragoncheckoutguard_view['rows'] as $dragoncheckoutguard_row ) {
					require DRAGONCHECKOUTGUARD_PLUGIN_DIR . 'admin/views/inventory-row.php';
				}
				?>
			</tbody>
		</table>
	<?php endif; ?>

<?php endif; ?>

<?php if ( $dragoncheckoutguard_pages > 1 ) : ?>
	<div class="tablenav bottom">
		<div class="tablenav-pages">
			<span class="displaying-num">
				<?php
				printf(
					/* translators: %s: number of items. */
					esc_html( _n( '%s item', '%s items', $dragoncheckoutguard_total, 'dragon-checkout-guard' ) ),
					esc_html( number_format_i18n( $dragoncheckoutguard_total ) )
				);
				?>
			</span>
			<?php if ( $dragoncheckoutguard_paged > 1 ) : ?>
				<a class="button" href="
				<?php
				echo esc_url(
					Admin::url(
						array(
							'tab'    => 'inventory',
							'status' => $dragoncheckoutguard_status,
							's'      => (string) $dragoncheckoutguard_view['search'],
							'paged'  => $dragoncheckoutguard_paged - 1,
						)
					)
				);
				?>
										"><?php esc_html_e( 'Previous', 'dragon-checkout-guard' ); ?></a>
			<?php endif; ?>
			<span class="dragoncheckoutguard-page-of">
				<?php
				printf(
					/* translators: 1: current page number, 2: total pages. */
					esc_html__( 'Page %1$s of %2$s', 'dragon-checkout-guard' ),
					esc_html( number_format_i18n( $dragoncheckoutguard_paged ) ),
					esc_html( number_format_i18n( $dragoncheckoutguard_pages ) )
				);
				?>
			</span>
			<?php if ( $dragoncheckoutguard_paged < $dragoncheckoutguard_pages ) : ?>
				<a class="button" href="
				<?php
				echo esc_url(
					Admin::url(
						array(
							'tab'    => 'inventory',
							'status' => $dragoncheckoutguard_status,
							's'      => (string) $dragoncheckoutguard_view['search'],
							'paged'  => $dragoncheckoutguard_paged + 1,
						)
					)
				);
				?>
										"><?php esc_html_e( 'Next', 'dragon-checkout-guard' ); ?></a>
			<?php endif; ?>
		</div>
	</div>
<?php endif; ?>
