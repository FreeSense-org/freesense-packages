<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\CrowdSec;

use Closure;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\ServiceActivation;
use FreeSense\Firewall\Activation\ServiceRules;
use FreeSense\Firewall\Automatic\PackageHook;
use FreeSense\Firewall\Packages\PackageHookChange;
use FreeSense\Firewall\Packages\PackageHookSettings;
use FreeSense\Firewall\Packages\PackageTables;
use FreeSense\Http\Packages\PackageRegistration;
use InvalidArgumentException;
use RuntimeException;

/**
 * The package's side of the firewall hook (planning/package-pf-hook.md): the operator's choice, the load of the confirmed policy and the
 * members of the package's one table. The registration declares the table `decisions` and an inbound block of it; nothing here writes
 * pf syntax, and the members reach pf only through the root helper `freesense-pf-table`.
 */
final readonly class CrowdSecFirewall {
	public const string PACKAGE = 'crowdsec';
	public const string TABLE = 'decisions';
	public const string HELPER = '/usr/local/sbin/freesense-pf-table';

	/** @param ?Closure(list<string>):void $fill a test supplies the table writer */
	public function __construct(private ?Closure $fill = null) {}

	private static function prefix(): string {
		return getenv('FREESENSE_PACKAGE_PREFIX') ?: PackageHook::PREFIX;
	}

	/**
	 * Save the operator's choice in the open configuration transaction, checked against the registration and the whole compiler input.
	 * The firewall loads it afterwards (activate()), because the load needs the configuration lock the caller holds.
	 */
	public static function choose(DOMDocument $doc, bool $enable): void {
		$declaration = (PackageRegistration::installed(self::prefix())[self::PACKAGE] ?? null)?->pfHook
			?? throw new RuntimeException('The CrowdSec firewall declaration is not installed.');
		PackageHookSettings::fromDocument($doc)->with(self::PACKAGE, $declaration, $enable, [], [])->write($doc);
		PackageHook::fromDocument($doc, self::prefix());
	}

	/** Load the confirmed firewall policy again with the saved hook. Call without the configuration lock. @return ?string why not, or null */
	public static function activate(ConfigurationStore $store): ?string {
		return ServiceActivation::apply($store, static function (DOMDocument $doc): void {}, [ServiceRules::PACKAGE_HOOK]);
	}

	/** The uninstall step: drop the choice and the hook. @return ?string as activate() */
	public static function forget(ConfigurationStore $store): ?string {
		return PackageHookChange::forget($store, static function (DOMDocument $doc): void {}, self::PACKAGE);
	}

	/**
	 * The addresses pf may block, from the decisions: literal hosts and networks of the scopes Ip and Range. Everything the helper would
	 * refuse (reserved space, short prefixes, other scopes, names) is left out, because one refused address refuses the whole call.
	 * @param list<array{value:string,scope:string}> $decisions
	 * @return array{addresses:list<string>,skipped:int}
	 */
	public static function addresses(array $decisions): array {
		$accepted = [];
		$skipped = 0;
		foreach ($decisions as $decision) {
			if (!in_array(strtolower($decision['scope']), ['', 'ip', 'range'], true)) {
				$skipped++;
				continue;
			}
			try {
				$accepted[PackageTables::accept($decision['value'])] = true;
			} catch (InvalidArgumentException) {
				$skipped++;
			}
		}
		$list = array_keys($accepted);
		sort($list, SORT_STRING);
		if (count($list) > PackageTables::MAX_CALL) {
			$skipped += count($list) - PackageTables::MAX_CALL;
			$list = array_slice($list, 0, PackageTables::MAX_CALL);
		}
		return ['addresses' => $list, 'skipped' => $skipped];
	}

	/** Replace the members of the table. @param list<string> $addresses */
	public function replace(array $addresses): void {
		if ($this->fill !== null) {
			($this->fill)($addresses);
			return;
		}
		$process = proc_open([self::HELPER, self::PACKAGE, self::TABLE, 'replace'], [0 => ['pipe', 'r'], 1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']],
			$pipes, null, ['PATH' => '/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/bin']);
		if ($process === false) throw new RuntimeException('The CrowdSec table helper could not be started.');
		$text = implode("\n", $addresses) . ($addresses === [] ? '' : "\n");
		$written = @fwrite($pipes[0], $text);
		fclose($pipes[0]);
		if (proc_close($process) !== 0 || $written !== strlen($text)) throw new RuntimeException('The CrowdSec table could not be filled.');
	}

	/** Empty the table (the uninstall step, run before the registration is removed). */
	public function flush(): void {
		if ($this->fill !== null) {
			($this->fill)([]);
			return;
		}
		$process = proc_open([self::HELPER, self::PACKAGE, self::TABLE, 'flush'], [0 => ['file', '/dev/null', 'r'], 1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']],
			$pipes, null, ['PATH' => '/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/bin']);
		if ($process === false || proc_close($process) !== 0) throw new RuntimeException('The CrowdSec table could not be emptied.');
	}
}
