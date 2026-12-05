<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Haproxy;

use DOMDocument;
use DOMXPath;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\System\Certificates\PkiSection;

/**
 * What a form can refer to: frontends, backends and files of this package, the certificates, authorities and revocation lists of the
 * certificate manager, the listen addresses of the interfaces and virtual IPs, and the aliases of the firewall.
 */
final readonly class Context {
	/**
	 * @param array<string,string> $certs refid => label, likewise $cas and $crls
	 * @param array<string,array{ip:?string,label:string,family:string}> $interfaces listen address id => address and label
	 * @param array<string,array{type:string,addresses:list<string>}> $aliases
	 */
	public function __construct(public array $certs = [], public array $cas = [], public array $crls = [], public array $interfaces = [], public array $aliases = [],
		public array $frontends = [], public array $backends = [], public array $files = [], public array $primaries = []) {}

	/** @return array<string,string> */
	private static function pki(DOMDocument $doc, string $tag, bool $usable): array {
		$authorities = [];
		foreach ((new PkiSection($doc, 'ca'))->all() as $record) {
			$authorities[(string)$record['refid']] = (string)($record['descr'] ?? $record['refid']);
		}
		$labels = [];
		foreach ((new PkiSection($doc, $tag))->all() as $record) {
			$refid = (string)$record['refid'];
			if ($refid === '' || ($usable && PkiSection::pem($record, 'crt') === '' && $tag !== 'crl')) {
				continue;
			}
			$ca = isset($record['caref'], $authorities[$record['caref']]) && $tag !== 'ca' ? ' (CA: ' . $authorities[$record['caref']] . ')' : '';
			$labels[$refid] = (string)($record['descr'] ?? $refid) . $ca;
		}
		asort($labels, SORT_NATURAL | SORT_FLAG_CASE);
		return $labels;
	}

	public static function fromDocument(DOMDocument $doc): self {
		$path = new DOMXPath($doc);
		$text = static fn(string $query): string => trim((string)$path->evaluate('string(' . $query . ')'));
		$interfaces = [
			'any_ipv4' => ['ip' => '0.0.0.0', 'label' => 'any (IPv4)', 'family' => 'ipv4'], 'localhost_ipv4' => ['ip' => '127.0.0.1', 'label' => 'localhost (IPv4)', 'family' => 'ipv4'],
			'any_ipv6' => ['ip' => '::', 'label' => 'any (IPv6)', 'family' => 'ipv6'], 'localhost_ipv6' => ['ip' => '::1', 'label' => 'localhost (IPv6)', 'family' => 'ipv6'],
		];
		foreach (array_keys(InterfaceBinding::diagnosticAssignments($doc)) as $role) {
			if (!preg_match('/\A[a-z][a-z0-9_]*\z/', $role)) {
				continue;
			}
			$label = $text('/*/interfaces/' . $role . '/descr') ?: strtoupper($role);
			foreach (['ipv4' => 'ipaddr', 'ipv6' => 'ipaddrv6'] as $family => $element) {
				if ($path->query('/*/interfaces/' . $role . '/' . $element)->length === 0) {
					continue;
				}
				$address = $text('/*/interfaces/' . $role . '/' . $element);
				$interfaces[$role . '_' . $family] = ['ip' => Rules::ip($address) ? $address : null, 'label' => $label . ' address (' . ($family === 'ipv4' ? 'IPv4' : 'IPv6') . ')', 'family' => $family];
			}
		}
		foreach ($path->query('/*/virtualip/vip') ?: [] as $vip) {
			$mode = trim((string)$path->evaluate('string(mode)', $vip));
			$address = trim((string)$path->evaluate('string(subnet)', $vip));
			if (!in_array($mode, ['carp', 'ipalias'], true) || !Rules::ip($address)) {
				continue;
			}
			$family = Rules::ipv6($address) ? 'ipv6' : 'ipv4';
			$key = $mode === 'carp' || $family === 'ipv6' ? $address : $address . '_ipv4';
			$interfaces[$key] = ['ip' => $address, 'label' => $address . ' (' . trim((string)$path->evaluate('string(descr)', $vip)) . ')', 'family' => $family];
		}
		$aliases = [];
		foreach ($path->query('/*/aliases/alias') ?: [] as $alias) {
			$name = trim((string)$path->evaluate('string(name)', $alias));
			$aliases[$name] = ['type' => trim((string)$path->evaluate('string(type)', $alias)),
				'addresses' => array_values(array_filter(preg_split('/\s+/', trim((string)$path->evaluate('string(address)', $alias))) ?: []))];
		}
		$names = static function (string $form) use ($doc): array {
			$found = [];
			foreach (Store::items($doc, $form) as $item) {
				$name = trim((string)Store::child($item, 'name')?->textContent);
				if ($name !== '') {
					$found[] = $name;
				}
			}
			return $found;
		};
		$primaries = [];
		foreach (Store::items($doc, 'frontends') as $item) {
			if (Store::child($item, 'secondary') === null || trim((string)Store::child($item, 'secondary')->textContent) === '') {
				$primaries[] = trim((string)Store::child($item, 'name')?->textContent);
			}
		}
		return new self(self::pki($doc, 'cert', true), self::pki($doc, 'ca', true), self::pki($doc, 'crl', false), $interfaces, $aliases,
			$names('frontends'), $names('backends'), $names('files'), array_values(array_filter($primaries)));
	}

	/** @return list<string> the values a reference field of this kind accepts besides the empty value */
	public function choices(string $kind): array {
		return match ($kind) {
			'backend' => $this->backends, 'frontend' => $this->primaries, 'file' => $this->files, 'cert' => array_keys($this->certs), 'ca' => array_keys($this->cas),
			'crl' => array_keys($this->crls), 'interface' => [...array_keys($this->interfaces), 'custom'], default => [],
		};
	}

	/** Suggestions for the browser: value => label. */
	public function suggestions(string $kind): array {
		return match ($kind) {
			'cert' => $this->certs, 'ca' => $this->cas, 'crl' => $this->crls,
			'interface' => array_map(static fn(array $entry): string => $entry['label'], $this->interfaces) + ['custom' => 'Use custom address:'],
			default => array_combine($this->choices($kind), $this->choices($kind)),
		};
	}

	/** Host and network aliases expand to their members (nested aliases too); other words stay as written. @return list<string> */
	public function expandAddresses(string $text): array {
		$result = [];
		$queue = array_values(array_filter(preg_split('/\s+/', trim($text)) ?: []));
		for ($seen = 0; $queue !== [] && $seen < 4096; ++$seen) {
			$item = array_shift($queue);
			$alias = $this->aliases[$item] ?? null;
			if ($alias !== null && in_array($alias['type'], ['host', 'network'], true)) {
				array_push($queue, ...$alias['addresses']);
			} elseif ($alias === null) {
				$result[] = $item;
			}
		}
		return $result;
	}

	/** Port aliases expand to their members. @return list<string> */
	public function expandPorts(string $text): array {
		$result = [];
		foreach (array_filter(explode(',', $text), static fn(string $item): bool => trim($item) !== '') as $item) {
			$item = trim($item);
			$alias = $this->aliases[$item] ?? null;
			if ($alias !== null && $alias['type'] === 'port') {
				foreach ($alias['addresses'] as $member) {
					array_push($result, ...$this->expandPorts(str_replace(' ', ',', $member)));
				}
			} elseif ($alias === null) {
				$result[] = $item;
			}
		}
		return $result;
	}
}
