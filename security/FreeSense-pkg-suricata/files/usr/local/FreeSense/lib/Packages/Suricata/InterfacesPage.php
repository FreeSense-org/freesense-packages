<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Suricata;

use DOMDocument;
use FreeSense\Auth\ApiIdentity;
use FreeSense\Http\Packages\IdentityAwarePackagePage;
use FreeSense\Http\Packages\PackageRefused;
use FreeSense\Http\Packages\RawGate;
use FreeSense\Validation\InvalidField;

/** Services > Suricata > Interfaces: the Suricata instance of each interface and all its settings, in the tabs of the 1.2 editor. */
final class InterfacesPage implements IdentityAwarePackagePage {
	/** The save operations and the editor sections each one writes (an operation takes at most 128 fields). */
	public const array GROUPS = [
		'saveSettings' => ['general', 'networks', 'blocking', 'logging', 'applogs', 'capture', 'stats', 'performance', 'advanced'],
		'saveEve' => ['eve'],
		'saveFlow' => ['flow', 'stream'],
		'saveParsers' => ['apps', 'parsers'],
	];
	/** Engine rule files a new interface starts with. */
	public const array STARTER_RULES = ['decoder-events.rules', 'stream-events.rules', 'http-events.rules', 'smtp-events.rules', 'dns-events.rules', 'tls-events.rules'];

	private Store $suricata;
	/** The caller, once the registration handed it over; without it the caller holds no strong grant. */
	private ?ApiIdentity $identity = null;

	public function __construct(?Store $suricata = null, private readonly ?RawGate $gate = null) {
		$this->suricata = $suricata ?? new Store();
	}

	public function forIdentity(ApiIdentity $identity): static {
		$page = clone $this;
		$page->identity = $identity;
		return $page;
	}

	private function gate(): RawGate {
		return $this->gate ?? $this->suricata->service->gate();
	}

	/** The setting names one save operation writes. @return list<string> */
	public static function fieldsOf(string $operation): array {
		$sections = Spec::sections();
		$names = [];
		foreach (self::GROUPS[$operation] as $id) array_push($names, ...$sections[$id][1]);
		return $names;
	}

	public function values(): array {
		$doc = $this->suricata->store->document();
		$c = $this->suricata->config($doc);
		$labels = Service::labels($doc);
		$used = array_column($c->interfaces(), 'interface');
		$sections = [];
		foreach (Spec::sections() as $id => [$title, $fields]) $sections[] = ['id' => $id, 'title' => $title, 'fields' => $fields];
		return ['revision' => $c->revision(), 'interfaces' => array_map(static fn(array $r): array => array_diff_key($r, array_flip(['rulesets', 'rule_sid_off', 'rule_sid_on', 'sid_action'])) + ['rulesets' => count($r['rulesets'])], $c->interfaces()),
			'roleLabels' => $labels, 'available' => array_values(array_diff(array_keys($labels), $used)), 'sections' => $sections, 'groups' => array_map(static fn(array $g): array => $g, self::GROUPS),
			'passlists' => array_column($c->records('passlist'), 'name'), 'suppresslists' => array_column($c->records('suppress'), 'name'), 'hook' => OverviewPage::hookEnabled($doc),
			'advanced' => $this->gate()->status(Raw::items($c->interfaces()), $this->identity, Raw::FIELDS),
			'issues' => $this->suricata->service->passthruConfirmed($c) ? [] : ['The advanced pass-through text waits for confirmation by a holder of the Suricata advanced privilege and is not used.']];
	}

	private static function uuid(Config $c): string {
		$used = array_column($c->interfaces(), 'uuid');
		do {
			$uuid = (string)random_int(1000000, 4294967);
		} while (in_array($uuid, $used, true));
		return $uuid;
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		$revision = $fields['revision'];
		unset($fields['revision']);
		$service = $this->suricata->service;
		if ($operation === 'confirmAdvanced') {
			$by = $this->gate()->requireHolder($this->identity, 'Confirming the pass-through text needs the Suricata advanced privilege.');
			$c = $this->suricata->config($doc);
			if (!hash_equals($c->revision(), $revision)) throw new \DomainException('The Suricata configuration changed. Refresh before saving.');
			$this->gate()->confirm(Raw::items($c->interfaces()), $by);
			$service->apply($c, $doc, false, array_column(array_filter($c->interfaces(), static fn(array $r): bool => $r['configpassthru'] !== ''), 'uuid'));
			return ['saved' => true, 'confirmed' => true];
		}
		if ($operation === 'create') {
			$uuid = '';
			$this->suricata->commit($doc, $revision, function (Config $c) use ($fields, $service, $doc, &$uuid): array {
				$role = $fields['interface'];
				$uuid = self::uuid($c);
				$row = Config::newInterface($uuid, $role);
				$row['descr'] = Service::labels($doc)[$role] ?? $role;
				$available = $service->categories($c);
				$row['rulesets'] = array_values(array_intersect(self::STARTER_RULES, $available));
				return ['rule' => [...$c->data['rule'], $row]];
			});
			return ['saved' => true, 'uuid' => $uuid];
		}
		$uuid = $fields['uuid'] ?? '';
		unset($fields['uuid']);
		$held = $this->gate()->held($this->identity);
		$change = function (Config $c) use ($operation, $fields, $uuid, $held): array {
			$rows = $c->interfaces();
			$index = array_search($uuid, array_column($rows, 'uuid'), true);
			if ($index === false) throw new PackageRefused('This Suricata interface no longer exists.');
			if ($operation === 'delete') {
				unset($rows[$index]);
				return ['rule' => array_values($rows)];
			}
			if ($operation === 'toggle') {
				$rows[$index]['enable'] = !$rows[$index]['enable'];
				return ['rule' => $rows];
			}
			if (!isset(self::GROUPS[$operation])) throw new \InvalidArgumentException('Unknown Suricata operation.');
			$allowed = [...self::fieldsOf($operation), ...($operation === 'saveSettings' ? ['interface'] : [])];
			$stored = $rows[$index];
			foreach ($fields as $key => $value) {
				if (!in_array($key, $allowed, true)) throw new InvalidField($key, 'This setting is not part of this form.');
				$rows[$index][$key] = $value;
			}
			// Without the grant the stored raw text stays whatever the form sent.
			// (assigned in place: the record keeps its key order, which the configuration check compares)
			if (!$held) foreach (Raw::FIELDS as $key) $rows[$index][$key] = $stored[$key];
			return ['rule' => $rows];
		};
		// The confirmation is kept (or made, for a holder) after the change was validated and before the instances are applied, so that the
		// applied file already carries confirmed text; a change that only adds unconfirmed text never keeps it.
		$wasTrusted = $service->passthruConfirmed($this->suricata->config($doc));
		$keep = function (Config $before, Config $after, array $uuids) use ($wasTrusted): array {
			$this->gate()->keep(Raw::items($before->interfaces()), Raw::items($after->interfaces()), $wasTrusted, $this->identity);
			return $uuids;
		};
		if ($operation === 'delete') {
			$this->suricata->commit($doc, $revision, $change, fn(Config $before, Config $after): array => $keep($before, $after, []));
			$service->forget($uuid);
			return ['saved' => true];
		}
		$this->suricata->commit($doc, $revision, $change, fn(Config $before, Config $after): array => $keep($before, $after, [$uuid]));
		return ['saved' => true];
	}
}
