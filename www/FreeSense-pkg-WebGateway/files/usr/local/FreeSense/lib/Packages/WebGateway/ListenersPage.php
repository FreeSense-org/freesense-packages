<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\WebGateway;

use DOMDocument;
use FreeSense\Http\FileAttachment;
use FreeSense\Http\Packages\{PackageFileReader, PackageRefused, PackageServiceStatus};

/** Services > Web Gateway: the proxy listeners, who may use them, the transparent redirects and the service controls. */
final readonly class ListenersPage extends FormPage implements PackageServiceStatus, PackageFileReader {
	public const string PAC = 'proxy.pac';

	protected function page(): string {
		return 'listeners';
	}

	public function serviceState(): string {
		[$settings] = $this->gateway->load($this->gateway->store->document());
		$state = $this->gateway->service->status($settings)['state'];
		return $state === 'disabled' ? 'stopped' : $state;
	}

	public function values(): array {
		$doc = $this->gateway->store->document();
		[$settings, $context] = $this->gateway->load($doc);
		return $this->gateway->values('listeners', $doc) + ['ports' => ['explicit' => (int)$settings['port'], 'http' => Spec::HTTP_INTERCEPT, 'https' => Spec::HTTPS_INTERCEPT],
			'listeners' => array_map(Renderer::describe(...), (new Renderer($settings, $context))->listeners(Service::CONF_DIR . '/freesense.d')),
			'hook' => Hook::last(), 'addresses' => array_map(static fn(array $role): array => $role['addresses'], $context->roles)];
	}

	protected function command(string $operation, array $fields, DOMDocument $doc): array {
		[$settings, $context] = $this->gateway->load($doc);
		switch ($operation) {
			case 'restart':
				if ($settings['enable'] !== 'on') {
					throw new PackageRefused('Turn the Web Gateway on and save before restarting it.');
				}
				$status = $this->gateway->service->apply($settings, $context);
				Hook::schedule();
				return ['restarted' => $status['running']];
			case 'stop':
				$this->gateway->service->stop($settings);
				Hook::schedule();
				return ['stopped' => true];
		}
		throw new \InvalidArgumentException('Unknown Web Gateway operation.');
	}

	public function download(string $filename): ?FileAttachment {
		if ($filename !== self::PAC) {
			return null;
		}
		[$settings, $context] = $this->gateway->load($this->gateway->store->document());
		$text = Renderer::pac($settings, $context, '');
		$stream = fopen('php://temp', 'w+b');
		fwrite($stream, $text);
		rewind($stream);
		return new FileAttachment($filename, strlen($text), $stream);
	}
}
