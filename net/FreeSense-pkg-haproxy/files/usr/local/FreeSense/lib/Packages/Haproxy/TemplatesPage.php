<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Haproxy;

use DOMDocument;
use DomainException;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Packages\PackagePage;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/** The Templates tab: example configurations that are added to the saved forms. They change the configuration only; apply them on any other tab. */
final class TemplatesPage implements PackagePage {
	public function __construct(private readonly ?ConfigurationStore $store = null) {}

	private function store(): ConfigurationStore {
		return $this->store ?? new ConfigurationStore(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
	}

	public function values(): array {
		$doc = $this->store()->document();
		$context = Context::fromDocument($doc);
		$interfaces = array_filter($context->suggestions('interface'), static fn(string $key): bool => $key !== 'custom', ARRAY_FILTER_USE_KEY);
		return ['revision' => HaproxyPage::revision($doc), 'templates' => Templates::all(), 'interfaces' => $interfaces, 'certificates' => $context->certs,
			'defaults' => ['domains' => $context->interfaces['wan_ipv4'] ?? null ? 'wan_ipv4' : (string)array_key_first($interfaces),
				'stats' => $context->interfaces['lan_ipv4'] ?? null ? 'lan_ipv4' : (string)array_key_first($interfaces)]];
	}

	private static function add(DOMDocument $doc, array $records): void {
		foreach ($records['backends'] as $record) {
			Editor::saveEntry($doc, 'backends', $record);
		}
		foreach ($records['frontends'] as $record) {
			Editor::saveEntry($doc, 'frontends', $record);
		}
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		if (($fields['revision'] ?? null) !== HaproxyPage::revision($doc)) {
			throw new DomainException('The load balancer configuration changed. Reload the page.');
		}
		$message = 'The example was added. Apply the saved settings on the Settings tab to run it.';
		switch ($operation) {
			case 'createDomains':
				self::add($doc, Templates::domains((string)($fields['interface'] ?? 'wan_ipv4')));
				break;
			case 'createStats':
				if (!is_string($fields['certificate'] ?? null) || $fields['certificate'] === '') {
					throw new InvalidField('certificate', 'Select a certificate.');
				}
				self::add($doc, Templates::statsSsl((string)($fields['interface'] ?? 'lan_ipv4'), (string)($fields['port'] ?? '444'), $fields['certificate']));
				break;
			case 'createErrorfile':
				if (in_array('ExampleErrorfile', array_column(Store::read($doc, 'files'), 'name'), true)) {
					return ['revision' => HaproxyPage::revision($doc), 'message' => "File 'ExampleErrorfile' is already configured on the Files tab."];
				}
				Editor::saveEntry($doc, 'files', ['name' => 'ExampleErrorfile', 'content' => Templates::ERRORFILE]);
				break;
			default:
				throw new InvalidArgumentException('Unknown HAProxy template.');
		}
		return ['revision' => HaproxyPage::revision($doc), 'saved' => true, 'message' => $message];
	}
}
