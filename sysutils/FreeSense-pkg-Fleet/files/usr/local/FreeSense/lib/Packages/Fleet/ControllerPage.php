<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Fleet;

use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Http\Packages\ConfirmedPackagePage;

final readonly class ControllerPage implements ConfirmedPackagePage {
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
			'address'=>$ep?->address,'peer'=>$ep?->peer ?? '','port'=>$ep?->port ?? 9443,'bindingChanged'=>$changed,
			'listener'=>ControllerTransport::observation($this->store,$ep)];
	}

	public function execute(string $operation,array $fields,DOMDocument $doc):array {
		if ($operation==='settings') {
			ControllerEndpoint::save($doc,$fields['revision'],$fields['enabled'],$fields['peer'] ?? '',$fields['port'] ?? 9443);
			return ['endpointRevision'=>ControllerEndpoint::revision($doc)];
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
