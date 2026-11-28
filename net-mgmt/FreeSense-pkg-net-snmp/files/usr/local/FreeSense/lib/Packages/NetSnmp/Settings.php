<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\NetSnmp;

use DOMDocument;
use DomainException;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Packages\PackageServiceStatus;
use FreeSense\Network\IpLiteral;
use FreeSense\System\LocalAdministrator;
use FreeSense\Validation\InvalidField;

final readonly class Settings implements PackageServiceStatus {
	private ConfigurationStore $store;
	private AgentSecrets $secrets;

	public function __construct(?ConfigurationStore $store = null) {
		$this->store = $store ?? new ConfigurationStore(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
		$this->secrets = new AgentSecrets($this->store);
	}

	public static function snapshot(DOMDocument $doc): array {
		return AgentPolicy::fromDocument($doc)->snapshot(AgentBindings::choices($doc));
	}

	private function runtime(): array {
		$status = ['state'=>'unavailable','running'=>false,'revision'=>null,'listeners'=>[]];
		if (PHP_OS === 'FreeBSD') {
			try { $status = (new AgentService($this->store))->status(); }
			catch (\RuntimeException|\InvalidArgumentException|\JsonException) {}
		}
		return $status;
	}

	public function serviceState(): string {
		return $this->runtime()['state'];
	}

	public function values(): array {
		return self::snapshot($this->store->document()) + ['status' => $this->runtime()];
	}

	public function execute(string $operation, #[\SensitiveParameter] array $fields, DOMDocument $doc): array {
		$policy = AgentPolicy::fromDocument($doc);
		$choices = AgentBindings::choices($doc);
		$revision = $fields['revision'] ?? null;
		if ($revision !== $policy->snapshot($choices)['revision']) throw new DomainException('NET-SNMP settings or interface assignments changed. Reload before saving.');
		unset($fields['revision']);
		$input = AgentPolicy::validate($operation,$fields);
		if ($operation === 'apply') {
			LocalAdministrator::requireFreeBsd();
			return (new AgentService($this->store))->apply($doc,$revision);
		}
		$record = $policy->record();
		$install = null;
		switch ($operation) {
			case 'saveGeneral':
				$input['bindings'] = AgentBindings::normalize($input['bindings']);
				if ($input['enabled'] || $input['bindings'] !== $policy->general['bindings']) {
					$record['devices'] = AgentBindings::resolve($input['bindings'],$choices);
				}
				$record['general'] = $input;
				break;
			case 'saveHost':
				$record['host'] = $input;
				break;
			case 'saveUser':
			case 'saveCommunity':
			case 'removeUser':
			case 'removeCommunity':
				$key = str_ends_with($operation,'User') ? 'users' : 'communities';
				[$record[$key],$install] = $this->editCatalog($operation,$input,$record[$key]);
				break;
			default:
				throw new \InvalidArgumentException('Unknown NET-SNMP operation.');
		}
		$updated = AgentPolicy::fromRecord($record);
		if ($install !== null) $install();
		$updated->write($doc);
		return $updated->snapshot($choices);
	}

	/** Validate catalog and grant shape before committing any credential to disk. */
	private function editCatalog(string $operation, #[\SensitiveParameter] array $input, array $rows): array {
		$id = $input['id'] ?? null;
		$slot = $id === null ? count($rows) : array_search($id,array_column($rows,'id'),true);
		if ($slot === false) throw new InvalidField('id','The selected polling entry is unavailable.');
		if (str_starts_with($operation,'remove')) {
			array_splice($rows,$slot,1);
			return [$rows,null];
		}
		$input['id'] = $id ?? bin2hex(random_bytes(16));
		$ref = $rows[$slot]['credential'] ?? null;
		$install = null;
		if ($operation === 'saveUser') {
			if (isset($input['authSecret'],$input['privSecret'])) {
				$ref = bin2hex(random_bytes(16));
				$auth = $input['authSecret'];
				$priv = $input['privSecret'];
				$install = fn() => $this->secrets->storeUser($ref,$auth,$priv);
			}
			if ($ref === null) throw new InvalidField('authSecret','Supply both authPriv credentials for a new user.');
			unset($input['authSecret'],$input['privSecret']);
		} else {
			$community = $input['community'] ?? null;
			if ($community !== null) {
				$ref = bin2hex(random_bytes(16));
				$install = fn() => $this->secrets->storeCommunity($ref,$community);
			}
			if ($ref === null) throw new InvalidField('community','Supply a community name for a new polling entry.');
			$community ??= $this->secrets->community($ref);
			$seen = [];
			AgentSecrets::claimSource($seen,$community,IpLiteral::parse($input['source']));
			foreach ($rows as $other) {
				if ($other['id'] !== $id) {
					AgentSecrets::claimSource($seen,$this->secrets->community($other['credential']),IpLiteral::parse($other['source']));
				}
			}
			unset($input['community']);
		}
		$rows[$slot] = $input + ['credential'=>$ref];
		return [$rows,$install];
	}
}
