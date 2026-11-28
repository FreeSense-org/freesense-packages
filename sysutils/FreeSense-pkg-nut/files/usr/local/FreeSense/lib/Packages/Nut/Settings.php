<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Nut;

use DOMDocument;
use DOMElement;
use DOMXPath;
use DomainException;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\JsonInput;
use FreeSense\Config\XmlFields;
use FreeSense\Http\Packages\PackagePage;
use FreeSense\System\LocalAdministrator;
use FreeSense\Validation\TextFormat;
use InvalidArgumentException;

final readonly class Settings implements PackagePage {
	private ConfigurationStore $store;

	public function __construct(?ConfigurationStore $store=null) {
		$this->store=$store??new ConfigurationStore(getenv('FREESENSE_CONFIG_DIR')?:'/cf/conf/freesense');
	}

	private static function section(DOMDocument $doc, bool $create=false): ?DOMElement {
		$node=$doc->documentElement;
		$xpath=new DOMXPath($doc);
		foreach (['installedpackages','nut'] as $name) {
			$nodes=$xpath->query("./*[local-name()='$name']",$node);
			$child=$nodes->item(0);
			if ($nodes->length>1 || $child?->namespaceURI!==null || $child?->hasAttributes()) { throw new InvalidArgumentException('Ambiguous UPS configuration.'); }
			if ($child===null && !$create) { return null; }
			$node=$child??$node->appendChild($doc->createElement($name));
		}
		return $node;
	}

	public static function review(DOMDocument $doc): array {
		$node=self::section($doc);
		if ($node===null) { return [UpsConfig::defaults(),hash('sha256','FreeSense initial UPS settings')]; }
		$generation=XmlFields::optionalText($node,'generation');
		$json=JsonInput::decode(XmlFields::optionalText($node,'settings')??'',8192);
		if (!is_string($generation) || !TextFormat::Identifier128->accepts($generation) || !$json instanceof \stdClass) {
			throw new InvalidArgumentException('Invalid saved UPS settings.');
		}
		$config=UpsConfig::from(get_object_vars($json));
		return [$config,hash('sha256',json_encode([$generation,$config->publicFields()],JSON_THROW_ON_ERROR))];
	}

	private static function previous(DOMDocument $doc): ?UpsConfig {
		$node=self::section($doc);
		if ($node===null || ($data=XmlFields::optionalText($node,'previous'))===null) { return null; }
		$value=JsonInput::decode($data,8192);
		if (!$value instanceof \stdClass) { throw new InvalidArgumentException('Invalid retained UPS connection.'); }
		return UpsConfig::from(get_object_vars($value));
	}

	public function values(): array {
		$doc=$this->store->document();
		[$config,$revision]=self::review($doc);
		$result=$config->publicFields()+['revision'=>$revision];
		if ($config->mode()==='disabled' && ($previous=self::previous($doc))!==null) {
			$result['previous']=$previous->publicFields();
		}
		return $result;
	}

	public function execute(string $operation, #[\SensitiveParameter] array $fields, DOMDocument $doc): array {
		[$prior,$revision]=self::review($doc);
		if (!hash_equals($revision,$fields['revision']??'')) { throw new DomainException('UPS settings changed. Refresh and review.'); }
		unset($fields['revision']);
		if ($operation==='apply' && !$fields) {
			LocalAdministrator::requireFreeBsd();
			(new UpsService())->apply($prior,$revision);
			return ['revision'=>$revision];
		}
		if ($operation!=='save') { throw new InvalidArgumentException('Unknown UPS operation.'); }
		$previous=$prior->mode()==='disabled' ? self::previous($doc) : $prior;
		$config=UpsConfig::from($fields,$previous);
		$node=self::section($doc,true);
		$node->replaceChildren($doc->createElement('generation',bin2hex(random_bytes(16))));
		$node->appendChild($doc->createElement('settings'))->textContent=$config->encode();
		if ($config->mode()==='disabled' && $previous!==null) {
			$node->appendChild($doc->createElement('previous'))->textContent=$previous->encode();
		}
		[, $revision]=self::review($doc);
		return $config->publicFields()+['revision'=>$revision];
	}

	public function reconcile(UpsService $service): void {
		$this->store->withLockedDocument(static function (DOMDocument $doc) use ($service): void {
			[$config,$revision]=self::review($doc);
			$service->apply($config,$revision);
		});
	}

	public function status(): array {
		[$config,$revision]=self::review($this->store->document());
		if ($config->mode()==='disabled') { return ['state'=>'disabled','summary'=>'UPS monitoring is not enabled','variables'=>[]]; }
		if (PHP_OS_FAMILY!=='BSD') { return ['state'=>'unavailable','summary'=>'UPS monitoring is unavailable','variables'=>[]]; }
		return (new UpsService())->status($config,$revision);
	}

	public function critical(UpsService $service): void {
		$this->store->withLockedDocument(static function (DOMDocument $doc) use ($service): void {
			[$config,$revision]=self::review($doc);
			$service->critical($config,$revision);
		});
	}
}
