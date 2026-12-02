<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Fleet;

use DOMElement;
use FreeSense\Config\Backup\BackupArea;
use FreeSense\Config\ConfigurationDocument;

/** Compare private XML locally. Output contains only predefined configuration area labels and change kinds. */
final class BackupComparison {
	private const array SYSTEM = ['hostname'=>'Hostname','domain'=>'Domain','dnsserver'=>'DNS servers','dnsallowoverride'=>'DNS servers',
		'user'=>'User accounts','group'=>'User groups','timezone'=>'Time zone','webui'=>'Web interface','webgui'=>'Web interface'];

	private static function digest(array &$contexts,string $label,DOMElement $element): void {
		$bytes = $element->ownerDocument->saveXML($element);
		if ($bytes === false) throw new \RuntimeException('Could not compare the selected configuration.');
		$contexts[$label] ??= hash_init('sha256');
		hash_update($contexts[$label],pack('N',strlen($bytes)).$bytes);
	}

	private static function areas(#[\SensitiveParameter] string $xml): array {
		$doc = ConfigurationDocument::parse($xml);
		$known = [];
		foreach (BackupArea::cases() as $area) foreach ($area->sections() as $name) $known[$name] = $area->label();
		$contexts = [];
		foreach ($doc->documentElement->childNodes as $section) {
			if (!$section instanceof DOMElement) continue;
			if ($section->namespaceURI !== null || $section->tagName !== 'system') {
				self::digest($contexts,$section->namespaceURI === null ? ($known[$section->tagName] ?? 'Other configuration') : 'Other configuration',$section);
				continue;
			}
			foreach ($section->childNodes as $field) if ($field instanceof DOMElement) {
				self::digest($contexts,$field->namespaceURI === null ? (self::SYSTEM[$field->tagName] ?? 'Other system settings') : 'Other system settings',$field);
			}
		}
		return array_map(hash_final(...),$contexts);
	}

	public static function changes(#[\SensitiveParameter] string $before, #[\SensitiveParameter] string $after): array {
		if ($before === $after) return [];
		$old = self::areas($before);
		$new = self::areas($after);
		$rows = [];
		$labels = array_unique([...array_keys($old),...array_keys($new)]);
		sort($labels,SORT_STRING);
		foreach ($labels as $label) {
			if (($old[$label] ?? null) === ($new[$label] ?? null)) continue;
			$rows[] = ['area'=>$label,'change'=>!isset($old[$label]) ? 'Added' : (!isset($new[$label]) ? 'Removed' : 'Changed')];
		}
		return $rows ?: [['area'=>'Document structure','change'=>'Changed']];
	}
}
