<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Frr;

use Closure;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Packages\PackageQueryPage;
use FreeSense\System\CommandOutput;
use InvalidArgumentException;
use Throwable;

/** Status > FRR: fixed read-only `vtysh` commands per protocol. No shell is involved and the filter is a plain text match. */
final class StatusPage implements PackageQueryPage {
	private const string VTYSH = '/usr/local/bin/vtysh';
	private const int MAX_BYTES = 400000;

	/** protocol => [label, daemon form, [title => vtysh command, header lines]] */
	public const array VIEWS = [
		'zebra' => ['Zebra', 'frr', ['Zebra routes' => ['show ip route', 5], 'Zebra IPv6 routes' => ['show ipv6 route', 5], 'Zebra interfaces' => ['show interface', 0],
			'Zebra CPU' => ['show thread cpu', 0], 'Zebra memory' => ['show memory', 0]]],
		'bgp' => ['BGP', 'bgp', ['BGP routes' => ['show ip bgp', 6], 'BGP IPv6 routes' => ['show bgp ipv6', 6], 'BGP summary' => ['show bgp summary', 0],
			'BGP neighbors' => ['show bgp neighbors', 0]]],
		'ospf' => ['OSPF', 'ospf', ['OSPF general' => ['show ip ospf', 0], 'OSPF neighbors' => ['show ip ospf neighbor', 0], 'OSPF routes' => ['show ip ospf route', 1],
			'OSPF interfaces' => ['show ip ospf interface', 0], 'OSPF database' => ['show ip ospf database', 0]]],
		'ospf6' => ['OSPF6', 'ospf6', ['OSPF6 general' => ['show ipv6 ospf6', 0], 'OSPF6 neighbors' => ['show ipv6 ospf6 neighbor', 0], 'OSPF6 routes' => ['show ipv6 ospf6 route', 1],
			'OSPF6 interfaces' => ['show ipv6 ospf6 interface', 0]]],
		'rip' => ['RIP', 'rip', ['RIP general' => ['show ip rip status', 0], 'RIP routes' => ['show ip rip', 0]]],
		'bfd' => ['BFD', 'bfd', ['BFD peers brief' => ['show bfd peers brief', 0], 'BFD peers' => ['show bfd peers', 0]]],
		'config' => ['Configuration', 'frr', ['Running configuration' => ['show running-config', 0], 'Saved configuration' => ['', 0]]],
	];

	private readonly Closure $run;

	/** @param ?Closure(list<string>): string $run runs a command and returns its output */
	public function __construct(private readonly ?ConfigurationStore $store = null, ?Closure $run = null) {
		$this->run = $run ?? static function (array $argv): string {
			if (!is_executable($argv[0])) {
				return "FRR is not installed.\n";
			}
			return CommandOutput::read($argv, self::MAX_BYTES)->stdout;
		};
	}

	public function values(): array {
		return $this->queryValues([]);
	}

	/** Lines after the header only are filtered and limited, as on the pinned page. */
	public static function filter(string $output, string $filter, int $limit, int $header): string {
		if ($filter === '' && $limit <= 0) {
			return $output;
		}
		$lines = explode("\n", rtrim($output, "\n"));
		$head = array_slice($lines, 0, $header);
		$body = array_slice($lines, $header);
		if ($filter !== '') {
			$body = array_values(array_filter($body, static fn(string $line): bool => str_contains($line, $filter)));
		}
		if ($limit > 0) {
			$body = array_slice($body, 0, $limit);
		}
		return implode("\n", [...$head, ...$body]) . "\n";
	}

	/** A raw routing configuration may contain arbitrary credential directives. Expose only structured routing statements. */
	public static function configurationSummary(string $text): string {
		$lines = [];
		foreach (explode("\n", $text) as $line) {
			$statement = trim($line);
			if (preg_match('/\A(?:router (?:bgp [0-9.]+|ospf6?|rip)|address-family (?:ipv4|ipv6) (?:unicast|multicast)|'
				. '(?:bgp |ospf6? )?router-id [0-9.]+|neighbor [0-9a-fA-F:.]+ remote-as (?:[0-9.]+|internal|external)|'
				. 'network [0-9a-fA-F:.]+\/[0-9]+(?: area [0-9.]+)?|(?:ip|ipv6) route [0-9a-fA-F:.]+\/[0-9]+ [0-9a-fA-F:.]+)\z/', $statement) === 1) {
				$lines[] = $line;
			}
		}
		return implode("\n", $lines);
	}

	public function queryValues(array $query): array {
		$store = $this->store ?? new ConfigurationStore(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
		$doc = $store->document();
		$master = (Store::read($doc, 'global')['enable'] ?? '') !== '';
		$views = [];
		foreach (self::VIEWS as $id => [$label, $form]) {
			$views[$id] = ['label' => $label, 'enabled' => $master && ($form === 'frr' || (Store::read($doc, $form)['enable'] ?? '') !== '')];
		}
		$protocol = $query['protocol'] ?? '';
		if ($protocol !== '' && !isset(self::VIEWS[$protocol])) {
			throw new InvalidArgumentException('Unknown protocol.');
		}
		$selected = $protocol === '' ? array_keys(array_filter($views, static fn(array $view, string $id): bool => $view['enabled'] && $id !== 'config', ARRAY_FILTER_USE_BOTH)) : [$protocol];
		$filter = (string)($query['filter'] ?? '');
		$limit = (int)($query['limit'] ?? 0);
		$sections = [];
		$message = $master ? '' : 'FRR is not enabled.';
		foreach ($selected as $id) {
			if (!$views[$id]['enabled']) {
				$message = $views[$id]['label'] . ' is not enabled.';
				continue;
			}
			foreach (self::VIEWS[$id][2] as $title => [$command, $header]) {
				try {
					$output = $command === '' ? $this->saved() : ($this->run)([self::VTYSH, '-c', $command]);
				} catch (Throwable) {
					$output = "The command could not be run.\n";
				}
				if ($id === 'config') $output = self::configurationSummary($output);
				$sections[] = ['id' => $id, 'title' => $title, 'output' => self::filter($output, $filter, $limit, $header), 'open' => $protocol !== '' || $id !== 'bgp'];
			}
		}
		return ['views' => $views, 'protocol' => $protocol, 'sections' => $sections, 'message' => $message, 'revision' => hash('sha256', json_encode($sections, JSON_THROW_ON_ERROR))];
	}

	private function saved(): string {
		$text = @file_get_contents(Service::ETC . '/frr.conf', length: self::MAX_BYTES);
		return $text === false ? "No saved configuration.\n" : $text;
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		throw new InvalidArgumentException('The FRR status page has no commands.');
	}
}
