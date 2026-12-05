<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Suricata;

use DOMDocument;
use FreeSense\Http\Packages\PackageQueryPage;
use FreeSense\Http\Packages\PackageRefused;
use FreeSense\Validation\InvalidField;

/** Status > Suricata: the alerts of an interface with Block, Suppress and Disable actions. */
final readonly class AlertsPage implements PackageQueryPage {
	public const int PAGE_SIZE = 50;

	private Store $suricata;

	public function __construct(?Store $suricata = null) {
		$this->suricata = $suricata ?? new Store();
	}

	public function values(): array {
		return $this->queryValues([]);
	}

	private function eveFile(Config $c, DOMDocument $doc, array $row): ?string {
		$device = Service::devices($doc)[$row['interface']] ?? null;
		return $device === null ? null : $this->suricata->service->paths()->instanceLog($device, $row['uuid']) . '/eve.json';
	}

	public function queryValues(array $query): array {
		$doc = $this->suricata->store->document();
		$c = $this->suricata->config($doc);
		$rows = $c->interfaces();
		$row = null;
		foreach ($rows as $candidate) if ($candidate['uuid'] === ($query['uuid'] ?? '')) $row = $candidate;
		$row ??= $rows[0] ?? null;
		$page = max(1, (int)($query['page'] ?? 1));
		$labels = Service::labels($doc);
		$result = ['revision' => $c->revision(), 'interfaces' => array_map(static fn(array $r): array => ['uuid' => $r['uuid'], 'descr' => $r['descr'] !== '' ? $r['descr'] : ($labels[$r['interface']] ?? $r['interface']),
			'eve' => $r['enable_eve_log'] && $r['eve_log_alerts'] && $r['eve_output_type'] === 'regular'], $rows),
			'uuid' => $row['uuid'] ?? '', 'page' => $page, 'alerts' => [], 'more' => false, 'hook' => OverviewPage::hookEnabled($doc), 'blocking' => $row['blockoffenders'] ?? false,
			'suppressList' => $row['suppresslistname'] ?? 'default'];
		if ($row === null) return $result;
		$file = $this->eveFile($c, $doc, $row);
		if ($file === null) return $result;
		$alerts = AlertLog::tail($file, self::PAGE_SIZE + 1, (string)($query['q'] ?? ''), ($page - 1) * self::PAGE_SIZE);
		$result['more'] = count($alerts) > self::PAGE_SIZE;
		$journal = (new Blocker($this->suricata->service->paths(), new PfTable()))->journal();
		$off = array_flip($row['rule_sid_off']);
		foreach (array_slice($alerts, 0, self::PAGE_SIZE) as $alert) {
			$result['alerts'][] = $alert + ['srcBlocked' => isset($journal[$alert['src']]), 'dstBlocked' => isset($journal[$alert['dst']]), 'key' => "{$alert['gid']}:{$alert['sid']}",
				'disabled' => isset($off["{$alert['gid']}:{$alert['sid']}"])];
		}
		return $result;
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		$service = $this->suricata->service;
		$c = $this->suricata->config($doc);
		$row = $c->interface($fields['uuid']) ?? throw new PackageRefused('This Suricata interface no longer exists.');
		if ($operation === 'block') {
			if (!OverviewPage::hookEnabled($doc)) throw new PackageRefused('Turn on firewall blocking on the Blocked hosts page first.');
			$passed = Blocker::passed($c, $doc, $row);
			if (Lists::covered($fields['ip'], $passed)) throw new PackageRefused('This address is on the pass list and is never blocked.');
			try {
				(new Blocker($service->paths(), new PfTable()))->add($fields['ip'], $fields['sid'], (string)($fields['msg'] ?? ''), $row['uuid'], (bool)$row['blockoffenderskill']);
			} catch (\InvalidArgumentException $refused) {
				throw new PackageRefused($refused->getMessage());
			}
			return ['blocked' => true];
		}
		if ($operation === 'clear') {
			$file = $this->eveFile($c, $doc, $row);
			if ($file !== null && is_file($file) && !is_link($file)) file_put_contents($file, '');
			return ['cleared' => true];
		}
		$revision = $fields['revision'];
		$this->suricata->commit($doc, $revision, static function (Config $c) use ($operation, $fields): array {
			$rows = $c->interfaces();
			$index = array_search($fields['uuid'], array_column($rows, 'uuid'), true);
			if ($operation === 'disable') {
				if (!Text::sidKey($fields['key'])) throw new InvalidField('key', 'Invalid rule.');
				if (!in_array($fields['key'], $rows[$index]['rule_sid_off'], true)) $rows[$index]['rule_sid_off'][] = $fields['key'];
				$rows[$index]['rule_sid_on'] = array_values(array_diff($rows[$index]['rule_sid_on'], [$fields['key']]));
				return ['rule' => $rows];
			}
			if ($operation !== 'suppress') throw new \InvalidArgumentException('Unknown Suricata operation.');
			$ip = $fields['ip'] ?? '';
			if ($ip !== '' && Text::address($ip) === null) throw new InvalidField('ip', 'Enter an IP address or network.');
			$line = SuppressPage::line($fields['gid'], $fields['sid'], $fields['track'] === 'none' ? '' : $fields['track'], $ip);
			$lists = $c->records('suppress');
			$name = $rows[$index]['suppresslistname'];
			if ($name === 'default') {
				$name = 'suppress_' . $rows[$index]['uuid'];
				$lists[] = ['name' => $name, 'descr' => 'Created from the alerts page', 'rules' => $line];
				$rows[$index]['suppresslistname'] = $name;
			} else {
				foreach ($lists as $i => $list) {
					if ($list['name'] !== $name) continue;
					$existing = Text::lines($list['rules']);
					if (!in_array($line, $existing, true)) $existing[] = $line;
					$lists[$i]['rules'] = implode("\n", $existing);
				}
			}
			return ['suppress' => $lists, 'rule' => $rows];
		}, [$row['uuid']], true);
		return ['saved' => true];
	}
}
