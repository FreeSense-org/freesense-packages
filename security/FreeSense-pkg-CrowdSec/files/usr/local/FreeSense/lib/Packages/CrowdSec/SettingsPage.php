<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\CrowdSec;

use DOMDocument;
use DomainException;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Packages\PackageRefused;
use FreeSense\Http\Packages\PackageServiceStatus;
use FreeSense\Validation\InvalidField;

/** Services > CrowdSec: enable, firewall enforcement state, metrics and console enrollment. */
final readonly class SettingsPage implements PackageServiceStatus {
	private ConfigurationStore $store;
	private CrowdSecService $service;

	public function __construct(?ConfigurationStore $store = null, ?CrowdSecService $service = null) {
		$this->store = $store ?? new ConfigurationStore(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
		$this->service = $service ?? new CrowdSecService();
	}

	public function serviceState(): string {
		return $this->service->status(CrowdSecSettings::fromDocument($this->store->document()))['state'];
	}

	public function values(): array {
		$settings = CrowdSecSettings::fromDocument($this->store->document());
		$status = $this->service->status($settings);
		$cli = $this->service->cli();
		$decisions = $status['running'] ? $cli->decisions($settings->community) : null;
		$job = $this->service->state()->read();
		return ['revision' => $settings->revision(), 'enable' => $settings->enable, 'community' => $settings->community, 'status' => $status,
			'engine' => $this->service->native() ? $cli->version() : '', 'decisions' => $decisions === null ? null : count($decisions),
			'metrics' => $status['running'] ? $cli->metrics() : [], 'table' => CrowdSecFirewall::TABLE,
			'firewall' => $job['firewall'], 'sync' => $job['sync']];
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		switch ($operation) {
			case 'save':
				$current = CrowdSecSettings::fromDocument($doc);
				if (!hash_equals($current->revision(), $fields['revision'])) {
					throw new DomainException('The CrowdSec settings changed. Refresh before saving.');
				}
				$next = new CrowdSecSettings($fields['enable'], $fields['community']);
				CrowdSecFirewall::choose($doc, $next->enable);
				$this->service->apply($next);
				$next->write($doc);
				$this->service->scheduleFirewall();
				return ['saved' => true, 'revision' => $next->revision()];
			case 'enroll':
				$token = trim($fields['token']);
				if (preg_match(CrowdSecCli::TOKEN, $token) !== 1) throw new InvalidField('token', 'Enter the enrollment token from the CrowdSec console.');
				if (!$this->service->native()) throw new PackageRefused('Enrollment needs a running appliance.');
				if (!$this->service->cli()->enroll($token)) throw new PackageRefused('The enrollment was refused. Check the token and the internet connection.');
				return ['enrolled' => true];
		}
		throw new \LogicException('Unknown CrowdSec operation.');
	}
}
