<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Fleet;

use DOMDocument;
use DomainException;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\PrivateFile;
use FreeSense\Http\FileAttachment;
use FreeSense\Http\Packages\PackageFileReader;
use FreeSense\Http\Packages\PackageQueryPage;
use FreeSense\Management\ServerCertificate;
use FreeSense\System\PrivateServiceState;

final readonly class FactoryPage implements PackageFileReader, PackageQueryPage {
	private ControllerVault $vault;
	private ConfigurationStore $store;

	public function __construct(?ConfigurationStore $store=null) {
		$this->store=$store ?? new ConfigurationStore(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
		$this->vault=new ControllerVault($this->store->directory);
	}

	private static function available(array $inv,int $now): bool {
		return $inv['state']==='open' && $inv['expires'] >= $now
			&& preg_match('/\Aweb-factory-[a-f0-9]{32}\z/', $inv['export'] ?? '') === 1;
	}

	private static function files(array $inv): array {
		$files=['fleet-join.conf','user-data','fleet.img'];
		if (in_array($inv['mode'],['attended','pin'],true)) $files[]='operator-code';
		return $files;
	}

	private static function openBatches(array $db,int $now): array {
		$batches = [];
		foreach ($db['invitations'] as $invitation) {
			$id = $invitation['batchId'] ?? null;
			if ($id === null || !self::available($invitation,$now)) continue;
			$batches[$id] ??= ['id'=>$id,'name'=>$invitation['batch'],'references'=>[],'labels'=>[]];
			$batches[$id]['references'][] = $invitation['ref'];
			$batches[$id]['labels'][] = $invitation['label'];
		}
		foreach ($batches as &$batch) {
			sort($batch['references'],SORT_STRING);
			$batch['count'] = count($batch['references']);
			$batch['revision'] = hash('sha256',implode(',',$batch['references']));
			unset($batch['references']);
		}
		return $batches;
	}

	private function withdrawBatch(array $fields): array {
		$count = $this->vault->transaction(static function (array &$db) use ($fields): int {
			$now = time();
			$batch = self::openBatches($db,$now)[$fields['id']] ?? null;
			if ($batch === null || !hash_equals($batch['revision'],$fields['revision'])) {
				throw new DomainException('The waiting invitations changed. Review the batch again.');
			}
			foreach ($db['invitations'] as &$invitation) {
				if (($invitation['batchId'] ?? null) !== $batch['id'] || !self::available($invitation,$now)) continue;
				ControllerCatalog::withdrawOpenInvitation($db,$invitation);
			}
			return $batch['count'];
		});
		$this->vault->inspect(fn(array $db) => FactoryExport::prune($this->vault,$db,time()));
		return ['withdrawn'=>$count];
	}

	public function values(): array {
		$doc=$this->store->document();
		$ep=ControllerEndpoint::read($doc);
		return $this->vault->inspect(static function(array $db) use ($ep): array {
			$rows=[];
			$now=time();
			foreach ($db['invitations'] as $inv) {
				if (self::available($inv,$now)) $rows[]=['reference'=>$inv['ref'],'label'=>$inv['label'],'mode'=>$inv['mode'],
					'role'=>$inv['role'],'batch'=>$inv['batch'] ?? null,'peer'=>$inv['peer'],'expires'=>$inv['expires'],'files'=>self::files($inv)];
			}
			return ['batches'=>array_values(self::openBatches($db,$now)),'peers'=>$ep?->peers() ?? [],'revision'=>ControllerCatalog::factoryRevision($ep,$db),'exports'=>$rows];
		});
	}

	public function queryValues(array $query): array {
		return $this->values();
	}

	public function execute(string $operation,array $fields,DOMDocument $doc): array {
		if ($operation === 'withdrawBatch') return $this->withdrawBatch($fields);
		$ep=ControllerEndpoint::read($doc);
		if (!in_array($operation,['create','previewBatch','createBatch'],true) || $ep===null) {
			throw new DomainException('Review the current enrollment listener before creating an invitation.');
		}
		if ($operation !== 'create') {
			try { $rows = ControllerCatalog::batchRows($ep,$fields); }
			catch (\InvalidArgumentException $error) { throw new \FreeSense\Validation\InvalidField('devices',$error->getMessage()); }
			$review = hash('sha256',json_encode([$fields['revision'],$fields['batch'],$rows],JSON_THROW_ON_ERROR));
			if ($operation === 'previewBatch') {
				$current = $this->vault->inspect(static fn(array $db): string => ControllerCatalog::factoryRevision($ep,$db));
				if (!hash_equals($current,$fields['revision'])) throw new DomainException('The listener or Factory invitations changed. Refresh first.');
				return ['review'=>$review,'settings'=>array_intersect_key($fields,array_flip(['revision','batch','role','mode','hours','devices'])),'rows'=>array_map(static fn(array $r): array => ['label'=>$r['label'],'peer'=>$r['client'],'serial'=>$r['serial'],'instance'=>$r['instance']],$rows)];
			}
			if (!hash_equals($review,$fields['review'])) throw new DomainException('The reviewed batch changed. Preview the device rows again.');
		}
		new PrivateServiceState($this->vault->directory);
		$tls=ServerCertificate::forAddress($this->vault->directory.'/tls',$ep->address,true);
		if ($operation === 'createBatch') {
			$count = (new ControllerCatalog($this->vault))->batch($ep,$tls->fingerprint,$fields);
			return ['created'=>$count];
		}
		$automatic=$fields['mode']==='automatic';
		(new ControllerCatalog($this->vault))->invite($ep,$tls->fingerprint,$fields['label'],$fields['hours'],
			$fields['serial'] ?? '',$fields['instance'] ?? '',$automatic?'unattended':$fields['mode'],$automatic,$fields['peer'],$fields['role'],true,$fields['revision']);
		return ['created'=>true];
	}

	public function download(string $filename): ?FileAttachment {
		if (!preg_match('/\A([a-f0-9]{32})-(fleet-join\.conf|user-data|fleet\.img|operator-code)\z/', $filename,$match)) return null;
		return $this->vault->inspect(function(array $db) use ($filename,$match): ?FileAttachment {
			foreach ($db['invitations'] as $inv) {
				if (!self::available($inv,time()) || $inv['ref']!==$match[1] || !in_array($match[2],self::files($inv),true)) continue;
				$directory=$this->vault->directory.'/'.$inv['export'];
				PrivateServiceState::requireDirectory($directory);
				$path=$directory.'/'.$match[2];
				if ($match[2]==='fleet.img' && !is_file($path)) FactoryExport::image($this->vault,$inv['export'],true);
				$bytes=PrivateFile::read($path,$match[2]==='fleet.img'?1474560:65536);
				if ($bytes===null) return null;
				$stream=fopen('php://memory','w+b');
				if ($stream===false || fwrite($stream,$bytes)!==strlen($bytes) || !rewind($stream)) {
					throw new \RuntimeException('Could not prepare Factory download.');
				}
				return new FileAttachment($filename,strlen($bytes),$stream);
			}
			return null;
		});
	}
}
