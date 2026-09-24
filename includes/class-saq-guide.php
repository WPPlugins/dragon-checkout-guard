<?php
/**
 * The SAQ A eligibility self-check: three questions about how the site takes
 * payment, mapped to the route through PCI SSC FAQ 1588 those answers point
 * at, and to the evidence that route asks for.
 *
 * FAQ 1588 (February 2025) says an e-commerce merchant that embeds a payment
 * form served by a third-party service provider with its own PCI DSS
 * attestation keeps its SAQ A eligibility by confirming its site is not susceptible to attacks from
 * scripts. Two routes are accepted: applying techniques such as those in
 * requirements 6.4.3 and 11.6.1 to the merchant's own page, or holding written
 * confirmation from the provider that its embedded form includes those
 * protections when it is implemented to the provider's instructions.
 *
 * Nothing here decides anything. The acquirer or the assessor settles which
 * SAQ a merchant completes; this maps answers to a route and lists the
 * records that support it.
 *
 * @package DragonCheckoutGuard
 */

namespace DragonCheckoutGuard;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Pure routing logic plus the stored answers it runs against.
 */
class Saq_Guide {

	/**
	 * Option holding the saved self-check.
	 *
	 * Shape: `array( 'answers' => array<string,string>, 'saved_at' => string, 'user_id' => int )`.
	 */
	public const OPTION = 'dragoncheckoutguard_saq';

	/**
	 * The self-check questions, in the order the form asks them.
	 *
	 * The option keys under each question are also the allowlist the save
	 * handler sanitises a submission against, so there is one definition of
	 * what a valid answer is.
	 *
	 * @return array<string,array{label:string,description:string,options:array<string,string>}>
	 */
	public static function questions(): array {
		return array(
			'form'              => array(
				'label'       => __( 'How does your payment page take card details?', 'dragon-checkout-guard' ),
				'description' => __( 'Answer for the page the customer pays on, as your gateway documentation describes the integration.', 'dragon-checkout-guard' ),
				'options'     => array(
					'iframe'     => __( 'The provider\'s payment form is embedded in my page, in an iframe or as hosted fields', 'dragon-checkout-guard' ),
					'redirect'   => __( 'The customer is sent to the provider\'s own page to pay, then comes back', 'dragon-checkout-guard' ),
					'own_fields' => __( 'Card fields are part of my own page and my site handles what is typed into them', 'dragon-checkout-guard' ),
					'unsure'     => __( 'I am not sure', 'dragon-checkout-guard' ),
				),
			),
			'tpsp_confirmation' => array(
				'label'       => __( 'Has your payment provider given you written confirmation that its embedded form includes protections against script attacks?', 'dragon-checkout-guard' ),
				'description' => __( 'FAQ 1588 means a written statement from the provider covering its form when it is implemented to the provider\'s instructions, not a general assurance page.', 'dragon-checkout-guard' ),
				'options'     => array(
					'yes'    => __( 'Yes, I have that in writing', 'dragon-checkout-guard' ),
					'no'     => __( 'No', 'dragon-checkout-guard' ),
					'unsure' => __( 'I am not sure', 'dragon-checkout-guard' ),
				),
			),
			'card_data_touch'   => array(
				'label'       => __( 'Does your own page ever receive, handle or store card data?', 'dragon-checkout-guard' ),
				'description' => __( 'Including any script of yours that can read the card fields, and any custom field that collects a card number.', 'dragon-checkout-guard' ),
				'options'     => array(
					'never'  => __( 'No, card data goes straight to the provider', 'dragon-checkout-guard' ),
					'yes'    => __( 'Yes, at some point it does', 'dragon-checkout-guard' ),
					'unsure' => __( 'I am not sure', 'dragon-checkout-guard' ),
				),
			),
		);
	}

	/**
	 * Map a set of answers to a route.
	 *
	 * Pure: no option read, no database, no side effect. Missing keys are
	 * treated as unanswered, so an empty set is a valid input.
	 *
	 * @param array<string,string> $answers Answer key => option key.
	 * @return array{route:string,title:string,summary:string,evidence:array<int,string>}
	 */
	public static function route( array $answers ): array {
		$form         = isset( $answers['form'] ) ? (string) $answers['form'] : '';
		$confirmation = isset( $answers['tpsp_confirmation'] ) ? (string) $answers['tpsp_confirmation'] : '';
		$card         = isset( $answers['card_data_touch'] ) ? (string) $answers['card_data_touch'] : '';

		// Card data is decisive and is checked first: a page that handles it
		// is outside SAQ A whatever the merchant can or cannot say about how
		// the form is delivered.
		if ( 'own_fields' === $form || 'yes' === $card ) {
			return self::card( 'saq_a_ep_or_d' );
		}

		if ( 'unsure' === $form ) {
			return self::card( 'unsure' );
		}

		if ( 'never' !== $card ) {
			return self::card( 'unsure' );
		}

		if ( 'redirect' === $form ) {
			return self::card( 'saq_a_redirect' );
		}

		if ( 'iframe' === $form ) {
			return self::card( 'yes' === $confirmation ? 'saq_a_route_2' : 'saq_a_route_1' );
		}

		return self::card( 'unsure' );
	}

	/**
	 * The saved self-check, or null when there is nothing usable stored.
	 *
	 * @return array{answers:array<string,string>,saved_at:string,user_id:int}|null
	 */
	public static function saved(): ?array {
		$stored = get_option( self::OPTION, null );

		if ( ! is_array( $stored ) || ! isset( $stored['answers'] ) || ! is_array( $stored['answers'] ) ) {
			return null;
		}

		$answers = array();

		foreach ( self::questions() as $key => $question ) {
			$value = isset( $stored['answers'][ $key ] ) ? (string) $stored['answers'][ $key ] : '';

			// Re-validated on the way out as well as in: an option can be
			// written by anything with database access, and these values are
			// rendered on the report.
			$answers[ $key ] = isset( $question['options'][ $value ] ) ? $value : '';
		}

		return array(
			'answers'  => $answers,
			'saved_at' => isset( $stored['saved_at'] ) ? (string) $stored['saved_at'] : '',
			'user_id'  => isset( $stored['user_id'] ) ? (int) $stored['user_id'] : 0,
		);
	}

	/**
	 * Answers resolved to the text the screen and the report show.
	 *
	 * Every question is listed, so an unanswered one is visible as such
	 * rather than missing from the record.
	 *
	 * @param array<string,string> $answers Answer key => option key.
	 * @return array<int,array{key:string,question:string,answer:string}>
	 */
	public static function answer_labels( array $answers ): array {
		$labels = array();

		foreach ( self::questions() as $key => $question ) {
			$value = isset( $answers[ $key ] ) ? (string) $answers[ $key ] : '';

			$labels[] = array(
				'key'      => $key,
				'question' => $question['label'],
				'answer'   => isset( $question['options'][ $value ] )
					? $question['options'][ $value ]
					: __( 'Not answered', 'dragon-checkout-guard' ),
			);
		}

		return $labels;
	}

	/**
	 * The card for one route id.
	 *
	 * Every string is a literal inside its own `__()` call, so the whole set
	 * is translatable and nothing is assembled from fragments.
	 *
	 * @param string $route Route id.
	 * @return array{route:string,title:string,summary:string,evidence:array<int,string>}
	 */
	private static function card( string $route ): array {
		switch ( $route ) {
			case 'saq_a_redirect':
				return array(
					'route'    => 'saq_a_redirect',
					'title'    => __( 'Fully outsourced: the customer pays on the provider\'s page', 'dragon-checkout-guard' ),
					'summary'  => __( 'Fully outsourced (redirect): the eligibility script criterion does not apply to you, and assessors still expect the parent page monitored; this plugin\'s weekly record covers that.', 'dragon-checkout-guard' ),
					'evidence' => array(
						__( 'Keep the weekly check record for the page that sends the customer to your provider.', 'dragon-checkout-guard' ),
						__( 'Keep the script inventory for that page, so a new script arriving on it is something you noticed rather than something you were told about.', 'dragon-checkout-guard' ),
						__( 'Keep the response header baselines alongside it.', 'dragon-checkout-guard' ),
						__( 'Ask your acquirer which SAQ your setup calls for.', 'dragon-checkout-guard' ),
					),
				);

			case 'saq_a_route_2':
				return array(
					'route'    => 'saq_a_route_2',
					'title'    => __( 'Route 2: written confirmation from your payment provider', 'dragon-checkout-guard' ),
					'summary'  => __( 'Route 2 (written TPSP confirmation) plus this plugin\'s inventory as belt and braces.', 'dragon-checkout-guard' ),
					'evidence' => array(
						__( 'Keep the provider\'s written confirmation that its embedded payment form includes protections against script attacks when implemented to its instructions.', 'dragon-checkout-guard' ),
						__( 'Keep a record that your integration follows those instructions, including any option the provider requires.', 'dragon-checkout-guard' ),
						__( 'Export the script inventory and the weekly check record from this plugin as supporting evidence for the page the form sits in.', 'dragon-checkout-guard' ),
						__( 'Ask for the confirmation again whenever you change provider, plan or integration method.', 'dragon-checkout-guard' ),
					),
				);

			case 'saq_a_route_1':
				return array(
					'route'    => 'saq_a_route_1',
					'title'    => __( 'Route 1: your own evidence for the page the form sits in', 'dragon-checkout-guard' ),
					'summary'  => __( 'Route 1: you confirm the site is not susceptible to script attacks using 6.4.3/11.6.1 techniques on the parent page. This plugin\'s inventory, authorisations and weekly check record are that evidence.', 'dragon-checkout-guard' ),
					'evidence' => array(
						__( 'Authorise every script on the payment page with a written business justification (requirement 6.4.3).', 'dragon-checkout-guard' ),
						__( 'Record the integrity method you rely on for each authorised script (requirement 6.4.3).', 'dragon-checkout-guard' ),
						__( 'Keep the weekly check record showing the page was reviewed at least every seven days (requirement 11.6.1).', 'dragon-checkout-guard' ),
						__( 'Clear anything sitting in New or Changed before the next review, so the record shows a page that was looked at rather than one that was scanned.', 'dragon-checkout-guard' ),
						__( 'Hand your assessor the evidence report, which carries the inventory, the check record and the header baselines together.', 'dragon-checkout-guard' ),
					),
				);

			case 'saq_a_ep_or_d':
				return array(
					'route'    => 'saq_a_ep_or_d',
					'title'    => __( 'Your page is in scope for the full requirements', 'dragon-checkout-guard' ),
					'summary'  => __( 'Your page handles card data: 6.4.3 and 11.6.1 apply in full (SAQ A-EP or SAQ D). This plugin\'s records support both; confirm the SAQ with your acquirer.', 'dragon-checkout-guard' ),
					'evidence' => array(
						__( 'Authorise every script on the payment page with a justification and an integrity method (requirement 6.4.3).', 'dragon-checkout-guard' ),
						__( 'Keep the weekly check record and act on every change it reports (requirement 11.6.1).', 'dragon-checkout-guard' ),
						__( 'Expect requirements well beyond scripts: SAQ A-EP and SAQ D cover much more of the site than this plugin records.', 'dragon-checkout-guard' ),
						__( 'Ask your acquirer which SAQ your setup calls for before you start filling one in.', 'dragon-checkout-guard' ),
					),
				);

			default:
				return array(
					'route'    => 'unsure',
					'title'    => __( 'Not enough detail to point at a route yet', 'dragon-checkout-guard' ),
					'summary'  => __( 'Your answers do not point at one route. Your gateway\'s integration documentation is where to look: it says whether the payment form is embedded in your page, whether the customer is sent to the provider to pay, and whether anything on your page can read the card fields.', 'dragon-checkout-guard' ),
					'evidence' => array(
						__( 'Check the gateway\'s integration documentation for how its payment form reaches the customer.', 'dragon-checkout-guard' ),
						__( 'Ask the provider whether it issues written confirmation that its embedded form includes protections against script attacks.', 'dragon-checkout-guard' ),
						__( 'Keep capturing the payment page meanwhile: the inventory, the authorisations and the weekly check record are worth having on every route.', 'dragon-checkout-guard' ),
					),
				);
		}
	}
}
