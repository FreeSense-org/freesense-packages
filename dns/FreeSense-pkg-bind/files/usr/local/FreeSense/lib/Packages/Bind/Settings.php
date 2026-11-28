<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Bind;

use DOMDocument;
use DomainException;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Packages\PackagePage;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\System\LocalAdministrator;
use FreeSense\Validation\InvalidField;

final readonly class Settings implements PackagePage {
	private ConfigurationStore $store;

	public function __construct(?ConfigurationStore $store=null) {
		$this->store=$store ?? new ConfigurationStore(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
	}

	public static function snapshot(DOMDocument $doc): array {
		return BindPolicy::fromDocument($doc)->snapshot(InterfaceBinding::internalListenerAddresses($doc));
	}

	public function values(): array {
		$status=['running'=>false,'state'=>'unavailable','revision'=>null,'listeners'=>[],'zones'=>[]];
		if (PHP_OS==='FreeBSD') {
			try { $status=(new BindService($this->store))->status(); }
			catch (\RuntimeException|\InvalidArgumentException|\JsonException) {}
		}
		return self::snapshot($this->store->document())+['status'=>$status];
	}

	public function execute(string $operation,array $fields,DOMDocument $doc): array {
		$policy=BindPolicy::fromDocument($doc);
		$choices=InterfaceBinding::internalListenerAddresses($doc);
		$revision=$fields['revision'] ?? null;
		if ($revision!==$policy->snapshot($choices)['revision']) throw new DomainException('The BIND draft or interface assignments changed. Reload before saving.');
		unset($fields['revision']);
		$input=BindPolicy::validate($operation,$fields);
		if ($operation==='apply') {
			LocalAdministrator::requireFreeBsd();
			return (new BindService($this->store))->apply($doc,$revision);
		}
		$record=$policy->record();
		switch ($operation) {
			case 'saveGeneral':
				if ($input['enabled'] || $input['roles']!==$policy->general['roles'] || $input['ipVersion']!==$policy->general['ipVersion']) {
					$record['listeners']=BindPolicy::resolve($input,$choices);
				}
				$record['general']=$input;
				break;
			case 'orderAcls': case 'orderViews': case 'orderZones':
				$field=match ($operation) { 'orderAcls'=>'acls','orderViews'=>'views','orderZones'=>'zones' };
				$items=array_column($record[$field],null,'id');
				if (count($input['ids'])!==count($items) || array_diff($input['ids'],array_keys($items))) {
					throw new InvalidField('ids','Include every saved entry in this list exactly once.');
				}
				$record[$field]=array_map(static fn(string $id): array=>$items[$id],$input['ids']);
				break;
			case 'saveAcl': case 'removeAcl':
			case 'saveView': case 'removeView':
			case 'saveZone': case 'removeZone':
				$field=match ($operation) {
					'saveAcl','removeAcl'=>'acls',
					'saveView','removeView'=>'views',
					'saveZone','removeZone'=>'zones',
				};
				$record[$field]=self::edit($record[$field],$operation,$input);
				break;
			default:
				throw new \InvalidArgumentException('Unknown BIND operation.');
		}
		$updated=BindPolicy::fromRecord($record);
		$updated->write($doc);
		return $updated->snapshot($choices);
	}

	private static function edit(array $rows,string $operation,array $input): array {
		$id=$input['id'] ?? null;
		$slot=$id===null ? count($rows) : array_search($id,array_column($rows,'id'),true);
		if ($slot===false) throw new InvalidField('id','The selected BIND entry is unavailable.');
		if (str_starts_with($operation,'remove')) {
			array_splice($rows,$slot,1);
		} else {
			$input['id']=$id ?? bin2hex(random_bytes(16));
			if ($id!==null && $operation==='saveZone') {
				$input=BindZone::normalize($input);
				$input['serial']=BindZone::nextSerial($rows[$slot],$input);
			}
			$rows[$slot]=$input;
		}
		return $rows;
	}
}
