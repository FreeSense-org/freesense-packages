<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Suricata;

use Closure;
use DOMDocument;
use FreeSense\Firewall\Automatic\PackageHook;
use FreeSense\Firewall\Packages\PackageHookSettings;
use FreeSense\Http\Packages\PackageQueryPage;
use FreeSense\Http\Packages\PackageRefused;
use FreeSense\Http\Packages\PackageRegistration;
use FreeSense\Network\Interfaces\InterfaceBinding;

/** Status > Suricata > Blocked hosts: the hosts in the block table, the switch that lets the firewall use it, remove and clear. */
final readonly class BlockedPage implements PackageQueryPage {
	public const int PAGE_SIZE = 100;

	private Store $suricata;

	/** @param ?Closure():void $launch load the firewall policy in the background (a test supplies its own) */
	public function __construct(?Store $suricata = null, private ?PfTable $table = null, private ?Closure $launch = null) {
		$this->suricata = $suricata ?? new Store();
	}

	public function values(): array {
		return $this->queryValues([]);
	}

	private function blocker(): Blocker {
		return new Blocker($this->suricata->service->paths(), $this->table ?? new PfTable());
	}

	public function queryValues(array $query): array {
		$doc = $this->suricata->store->document();
		$c = $this->suricata->config($doc);
		$journal = $this->blocker()->journal();
		$needle = strtolower((string)($query['q'] ?? ''));
		$labels = Service::labels($doc);
		$names = [];
		foreach ($c->interfaces() as $r) $names[$r['uuid']] = $r['descr'] !== '' ? $r['descr'] : ($labels[$r['interface']] ?? $r['interface']);
		uasort($journal, static fn(array $a, array $b): int => $b['time'] <=> $a['time']);
		$rows = [];
		foreach ($journal as $ip => $why) {
			if ($needle !== '' && !str_contains(strtolower("$ip {$why['msg']} {$why['sid']} {$why['src']}"), $needle)) continue;
			$rows[] = ['ip' => (string)$ip, 'time' => $why['time'], 'sid' => $why['sid'], 'msg' => $why['msg'], 'interface' => $names[$why['uuid']] ?? '', 'src' => $why['src']];
		}
		$page = max(1, (int)($query['page'] ?? 1));
		return ['revision' => $c->revision(), 'rows' => array_slice($rows, ($page - 1) * self::PAGE_SIZE, self::PAGE_SIZE), 'total' => count($rows), 'all' => count($journal), 'page' => $page,
			'more' => count($rows) > $page * self::PAGE_SIZE, 'hook' => OverviewPage::hookEnabled($doc), 'rm_blocked' => $c->global('rm_blocked'), 'blocking' => count($c->blocking()),
			'registered' => (PackageRegistration::installed(OverviewPage::hookPrefix())['suricata'] ?? null)?->pfHook !== null];
	}

	/** Start `freesense-suricata firewall` detached from the web request. */
	public static function activate(): void {
		$argv = ['/usr/sbin/daemon', '-f', '/usr/local/sbin/freesense-suricata', 'firewall'];
		if (!is_executable($argv[0])) return;
		$process = proc_open($argv, [0 => ['file', '/dev/null', 'r'], 1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes, '/', ['PATH' => '/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin']);
		if ($process !== false) proc_close($process);
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		if ($operation === 'hook') {
			$prefix = OverviewPage::hookPrefix();
			$declaration = (PackageRegistration::installed($prefix)['suricata'] ?? null)?->pfHook ?? throw new PackageRefused('The packet filter hook of this package is not registered.');
			$roles = array_keys(InterfaceBinding::selectableInternalBindings($doc));
			try {
				// The settings and the conflict check of PackageHookChange::save(); the load needs the configuration lock this request holds,
				// so a background `freesense-suricata firewall` activates the policy right after the save.
				PackageHookSettings::fromDocument($doc)->with('suricata', $declaration, $fields['enable'], [], $roles)->write($doc);
				PackageHook::fromDocument($doc, $prefix);
			} catch (\InvalidArgumentException $refused) {
				throw new PackageRefused($refused->getMessage());
			}
			($this->launch ?? self::activate(...))();
			return ['saved' => true];
		}
		try {
			if ($operation === 'remove') return ['removed' => $this->blocker()->remove($fields['addresses'])];
			if ($operation === 'clear') {
				$this->blocker()->clear();
				return ['cleared' => true];
			}
		} catch (\InvalidArgumentException|\RuntimeException $failure) {
			throw new PackageRefused($failure->getMessage());
		}
		throw new \InvalidArgumentException('Unknown Suricata operation.');
	}
}
