<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Fleet;

use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Fleet\OverlayPlan;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Http\Packages\ConfirmedPackagePage;
use FreeSense\Http\Packages\PackageQueryPage;

final readonly class ControllerPage implements ConfirmedPackagePage, PackageQueryPage {
	private ConfigurationStore $store;
	private ControllerCatalog $catalog;

	public function __construct(?ConfigurationStore $store=null) {
		$this->store=$store ?? new ConfigurationStore(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
		$this->catalog=new ControllerCatalog(new ControllerVault($this->store->directory));
	}

	public function values(): array {
		$doc=$this->store->document();
		$ep=null;$changed=false;
		try { $ep=ControllerEndpoint::read($doc); } catch (\DomainException|\InvalidArgumentException) { $changed=true; }
		return $this->catalog->view(true)+['endpointRevision'=>ControllerEndpoint::revision($doc),'enabled'=>$ep!==null || $changed,
			'address'=>$ep?->address,'peer'=>$ep?->peer ?? '','port'=>$ep?->port ?? 8443,'bindingChanged'=>$changed,
			'overlay'=>$ep?->overlay ?? false,'tunnelPort'=>$ep?->tunnelPort ?? OverlayPlan::DEFAULT_PORT,
			'listener'=>ControllerTransport::observation($this->store,$ep)];
	}

	public function queryValues(array $query): array {
		return $this->values();
	}

	public function execute(string $operation,array $fields,DOMDocument $doc):array {
		if ($operation === 'notifications') {
			(new ControllerAlerts(new ControllerVault($this->store->directory)))->configure($fields['revision'], $fields['notify'],
				['email'=>$fields['emailEvents'],'telegram'=>$fields['telegramEvents'],'webhook'=>$fields['webhookEvents']], $fields['minSeverity'], $fields['report']);
			return ['saved'=>true];
		}
		if ($operation==='remove') {
			$this->catalog->retire($fields['node'], $fields['revision'], function(array $node, string $prefix): void {
				$authority = ControllerKeys::callbackAuthority($prefix, $node['host']);
				\FreeSense\Fleet\OverlayDevice::revokeControllerPeer($node['public'], ControllerKeys::host($prefix,$node['host']));
				\FreeSense\Fleet\PinnedConnection::forget($this->store->directory,$authority,$node['fingerprint']);
			});
			return ['removed'=>true];
		}
		if ($operation==='settings') {
			ControllerEndpoint::save($doc,$fields['revision'],$fields['enabled'],$fields['peer'] ?? '',$fields['port'] ?? 8443,
				$fields['overlay'] ?? false, $fields['tunnelPort'] ?? OverlayPlan::DEFAULT_PORT);
			$revision = ControllerEndpoint::revision($doc);
			if ((!$fields['enabled'] || $revision !== $fields['revision']) && ControllerTransport::needsWatch($this->store)) {
				ControllerTransport::forStore($this->store)->stop();
			}
			return ['endpointRevision'=>$revision];
		}
		if ($operation==='stop') {
			if (!hash_equals(ControllerEndpoint::revision($doc),$fields['revision'])) throw new \DomainException('The listener changed. Refresh first.');
			ControllerTransport::forStore($this->store)->stop();return ['stopped'=>true];
		}
		$this->catalog->decision($operation,$fields['reference'],$fields['revision'],$fields['code'] ?? null);
		return ['saved'=>true];
	}

	public function executeConfirmed(string $operation,array $fields,DOMDocument $doc,SavedCandidate $active):array {
		if ($operation!=='start' || !hash_equals(ControllerEndpoint::revision($doc),$fields['revision'])) throw new \DomainException('The listener changed. Refresh first.');
		$endpoint=ControllerEndpoint::read($doc) ?? throw new \DomainException('Configure and enable the enrollment listener first.');
		ControllerTransport::forStore($this->store)->start($endpoint,$active);
		return ['listening'=>$endpoint->authority()];
	}
}
