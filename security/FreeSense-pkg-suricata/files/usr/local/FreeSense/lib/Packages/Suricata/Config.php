<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Suricata;

use DOMDocument;
use DOMElement;
use FreeSense\Config\XmlFields;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/**
 * The saved Suricata configuration: one JSON document in `installedpackages/suricata`. The five sections keep the element names of
 * the Development 1.2 package: `config` (global), `rule` (one record per interface), `passlist`, `suppress` and `sidlist`; keys keep
 * their 1.2 names, values are native types.
 */
final readonly class Config {
	public const int MAX_BYTES = 2097152;
	public const int MAX_INTERFACES = 16;
	public const int MAX_LISTS = 64;
	public const int MAX_EXTRA_RULES = 16;
	public const int MAX_RULESETS = 256;
	public const int MAX_SIDS = 20000;
	public const array SID_FILES = ['enable_sid_file', 'disable_sid_file', 'modify_sid_file', 'drop_sid_file', 'reject_sid_file'];
	public const array PASS_FLAGS = ['localnets', 'wanips', 'wangateips', 'wandnsips', 'vips', 'vpnips'];
	public const array ACTIONS = ['alert', 'drop', 'reject'];

	private function __construct(public array $data, public bool $configured) {}

	public static function defaults(): array {
		return ['config' => Spec::globalDefaults() + ['extra_rules' => []], 'rule' => [], 'passlist' => [], 'suppress' => [], 'sidlist' => []];
	}

	/** The record of a new interface instance. */
	public static function newInterface(string $uuid, string $role): array {
		return ['uuid' => $uuid, 'interface' => $role] + Spec::interfaceDefaults() + [
			'rulesets' => [], 'rule_sid_off' => [], 'rule_sid_on' => [], 'sid_action' => [], 'enable_sid_file' => '', 'disable_sid_file' => '',
			'modify_sid_file' => '', 'drop_sid_file' => '', 'reject_sid_file' => '', 'autoflowbitrules' => true,
		];
	}

	private static function section(DOMDocument $doc, bool $create = false): ?DOMElement {
		$parent = $doc->documentElement;
		foreach (['installedpackages', 'suricata'] as $name) {
			$next = XmlFields::child($parent, $name);
			if ($next === null && !$create) return null;
			$parent = $next ?? $parent->appendChild($doc->createElement($name));
		}
		return $parent;
	}

	public static function fromDocument(DOMDocument $doc): self {
		$section = self::section($doc);
		$text = $section === null ? '' : XmlFields::text($section);
		return $text === '' ? new self(self::defaults(), false) : self::fromJson($text);
	}

	public static function fromJson(string $text): self {
		$saved = strlen($text) <= self::MAX_BYTES ? json_decode($text, true, 32) : null;
		if (!is_array($saved) || array_is_list($saved) || array_diff_key($saved, self::defaults())) {
			throw new InvalidArgumentException('Invalid saved Suricata configuration.');
		}
		$data = $saved + self::defaults();
		$data['config'] += Spec::globalDefaults() + ['extra_rules' => []];
		self::check($data, null);
		return new self($data, true);
	}

	/** The configuration with some sections replaced, validated as a whole. `$roles`: assigned interface roles (null skips that check). */
	public function with(array $changes, ?array $roles): self {
		$data = $changes + $this->data;
		self::check($data, $roles);
		return new self($data, true);
	}

	/** One global setting changed or several. */
	public function withGlobal(array $settings, ?array $roles = null): self {
		return $this->with(['config' => $settings + $this->data['config']], $roles);
	}

	public function write(DOMDocument $doc): void {
		$json = json_encode($this->data, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
		if (strlen($json) > self::MAX_BYTES) throw new InvalidField('config', 'The Suricata configuration is too large.');
		self::section($doc, true)->textContent = $json;
	}

	/** Remove the saved configuration (the package is uninstalled and the operator did not ask to keep it). */
	public static function erase(DOMDocument $doc): void {
		$section = self::section($doc);
		$section?->parentNode?->removeChild($section);
	}

	public function revision(): string {
		return hash('sha256', json_encode($this->data, JSON_THROW_ON_ERROR));
	}

	public function global(string $key): mixed {
		return $this->data['config'][$key];
	}

	/** @return list<array> */
	public function interfaces(): array {
		return array_values($this->data['rule']);
	}

	public function interface(string $uuid): ?array {
		foreach ($this->data['rule'] as $row) if ($row['uuid'] === $uuid) return $row;
		return null;
	}

	/** @return list<array> the records of a list section by position. */
	public function records(string $section): array {
		return array_values($this->data[$section]);
	}

	public function record(string $section, string $name): ?array {
		foreach ($this->data[$section] as $row) if ($row['name'] === $name) return $row;
		return null;
	}

	/** Enabled interfaces that block offenders. */
	public function blocking(): array {
		return array_values(array_filter($this->interfaces(), static fn(array $i): bool => $i['enable'] && $i['blockoffenders']));
	}

	private static function ensure(bool $ok, string $field, string $message): void {
		if (!$ok) throw new InvalidField($field, $message);
	}

	private static function check(array $d, ?array $roles): void {
		$global = $d['config'];
		self::ensure(array_diff_key($global, Spec::globalDefaults() + ['extra_rules' => []]) === [], 'config', 'Unknown Suricata setting.');
		foreach (Spec::global() as $key => $def) {
			$error = Spec::problem($def, $global[$key] ?? null);
			self::ensure($error === null, $key, (string)$error);
		}
		self::ensure(Text::clock($global['autoruleupdatetime']) !== null, 'autoruleupdatetime', 'Enter the start time as HH:MM on a 24-hour clock.');
		foreach (['etopen' => 'etopen_custom_rule_url', 'etpro' => 'etpro_custom_rule_url', 'snort' => 'snort_custom_url', 'gplv2' => 'gplv2_custom_url'] as $name => $key) {
			$switch = $name === 'snort' ? 'enable_snort_custom_url' : "enable_{$name}_custom_url";
			self::ensure($global[$key] === '' || Text::httpsUrl($global[$key]), $key, 'Enter an HTTPS URL, including the file name.');
			self::ensure(!$global[$switch] || $global[$key] !== '', $key, 'Enter the custom download URL or turn it off.');
		}
		self::ensure(!$global['enable_vrt_rules'] || ($global['oinkcode'] !== '' && $global['snort_rules_file'] !== ''), 'oinkcode',
			'Enter the Oinkmaster code and the rules file name to use the Snort rules.');
		self::ensure(!$global['enable_etpro_rules'] || $global['etprocode'] !== '', 'etprocode', 'Enter the ET Pro subscription code.');
		self::ensure(!($global['enable_etpro_rules'] && $global['enable_etopen_rules']), 'enable_etpro_rules', 'ET Pro includes the ET Open rules: turn ET Open off.');
		self::ensure(preg_match('/\A[A-Za-z0-9]*\z/D', $global['oinkcode'] . $global['etprocode']) === 1, 'oinkcode', 'The codes contain letters and digits only.');
		self::ensure($global['snort_rules_file'] === '' || preg_match('/\A[A-Za-z0-9][A-Za-z0-9._-]*\.tar\.gz\z/D', $global['snort_rules_file']) === 1, 'snort_rules_file',
			'Enter the .tar.gz file name only.');
		$extra = $global['extra_rules'] ?? null;
		self::ensure(is_array($extra) && array_is_list($extra) && count($extra) <= self::MAX_EXTRA_RULES, 'extra_rules', 'At most 16 extra rule files.');
		$seen = [];
		foreach ($extra as $rule) {
			self::ensure(is_array($rule) && array_keys($rule) === ['name', 'url', 'md5'] && is_string($rule['name']) && is_string($rule['url']) && is_bool($rule['md5']), 'extra_rules', 'Invalid extra rule entry.');
			self::ensure(preg_match('/\A[A-Za-z0-9_]{1,32}\z/D', $rule['name']) === 1, 'extra_rules', 'The rule name has letters, digits and underscores only.');
			self::ensure(Text::httpsUrl($rule['url']) && (str_ends_with($rule['url'], '.rules') || str_ends_with($rule['url'], '.tar.gz')), 'extra_rules',
				'Each extra rule URL is an HTTPS address of a .rules or .tar.gz file.');
			self::ensure(!isset($seen[$rule['name']]), 'extra_rules', 'Each extra rule name is used once.');
			$seen[$rule['name']] = true;
		}
		self::checkLists($d);
		self::checkInterfaces($d, $roles);
	}

	private static function checkLists(array $d): void {
		foreach (['passlist', 'suppress', 'sidlist'] as $section) {
			self::ensure(is_array($d[$section]) && array_is_list($d[$section]) && count($d[$section]) <= self::MAX_LISTS, $section, 'Too many lists.');
			$names = [];
			foreach ($d[$section] as $row) {
				$expect = match ($section) {
					'passlist' => ['name', 'descr', 'addresses', ...self::PASS_FLAGS],
					'suppress' => ['name', 'descr', 'rules'],
					default => ['name', 'content'],
				};
				self::ensure(is_array($row) && array_keys($row) === $expect && is_string($row['name']), $section, 'Invalid list.');
				self::ensure(Text::listName($row['name']) && $row['name'] !== 'default' && $row['name'] !== 'none', $section, 'Use letters, digits, dot, dash and underscore; "default" and "none" are reserved.');
				self::ensure(!isset($names[$row['name']]), $section, 'Each list name is used once.');
				$names[$row['name']] = true;
				if ($section === 'passlist') {
					self::ensure(is_string($row['descr']) && strlen($row['descr']) <= 200 && is_array($row['addresses']) && array_is_list($row['addresses']) && count($row['addresses']) <= 5000
						&& array_all(self::PASS_FLAGS, static fn(string $f): bool => is_bool($row[$f])), 'passlist', 'Invalid pass list.');
					foreach ($row['addresses'] as $address) {
						self::ensure(is_string($address) && Text::address($address) === $address, 'addresses', 'Enter IP addresses or networks in their canonical form.');
					}
				} elseif ($section === 'suppress') {
					self::ensure(is_string($row['descr']) && strlen($row['descr']) <= 200 && is_string($row['rules']) && strlen($row['rules']) <= 65536
						&& array_all(Text::lines($row['rules']), static fn(string $l): bool => self::suppressLine($l)), 'rules', 'Each suppress line is a suppress, event_filter, rate_filter or threshold entry.');
				} else {
					self::ensure(str_ends_with($row['name'], '.conf') && is_string($row['content']) && strlen($row['content']) <= 262144
						&& preg_match('/\A[^\x00-\x08\x0b\x0c\x0e-\x1f\x7f]*\z/u', $row['content']) === 1, 'sidlist', 'A SID list is a .conf name with plain text.');
				}
			}
		}
	}

	/** One line of a suppress list (a comment counts). */
	public static function suppressLine(string $line): bool {
		if ($line === '' || $line[0] === '#') return strlen($line) <= 500 && preg_match('/\A[^\x00-\x08\x0b\x0c\x0e-\x1f\x7f]*\z/u', $line) === 1;
		return preg_match('/\A(suppress|event_filter|rate_filter|threshold) [A-Za-z0-9 ,._:\/\[\]!-]{1,400}\z/D', $line) === 1;
	}

	private static function checkInterfaces(array $d, ?array $roles): void {
		$rows = $d['rule'];
		self::ensure(is_array($rows) && array_is_list($rows) && count($rows) <= self::MAX_INTERFACES, 'rule', 'Too many Suricata interfaces.');
		$keys = array_keys(self::newInterface('1', 'lan'));
		$uuids = [];
		$used = [];
		$passes = array_column($d['passlist'], 'name');
		$suppress = array_column($d['suppress'], 'name');
		$sids = array_column($d['sidlist'], 'name');
		foreach ($rows as $row) {
			self::ensure(is_array($row) && array_keys($row) === $keys, 'rule', 'Invalid Suricata interface.');
			self::ensure(is_string($row['uuid']) && preg_match('/\A[1-9][0-9]{0,9}\z/D', $row['uuid']) === 1 && !isset($uuids[$row['uuid']]), 'uuid', 'Invalid interface instance.');
			$uuids[$row['uuid']] = true;
			self::ensure(is_string($row['interface']) && preg_match('/\A[a-z][a-z0-9_]{0,31}\z/D', $row['interface']) === 1 && !isset($used[$row['interface']]), 'interface',
				'Each interface has one Suricata instance.');
			$used[$row['interface']] = true;
			self::ensure($roles === null || in_array($row['interface'], $roles, true), 'interface', 'Choose an assigned interface.');
			foreach (Spec::interface() as $key => $def) {
				$error = Spec::problem($def, $row[$key]);
				self::ensure($error === null, $key, (string)$error);
			}
			foreach (['http_log_socket', 'eve_output_socket', 'suricata_telegraf_unix_socket_name'] as $key) {
				self::ensure(Text::socketName($row[$key]), $key, 'Enter a file name only: no slash and no "..".');
			}
			self::ensure(Text::logSubdirectory($row['file_store_logdir']), 'file_store_logdir', 'Use a directory below ' . Paths::LOG_DIR . '/.');
			self::ensure(array_all(Text::lines($row['configpassthru']), static fn(string $l): bool => preg_match('/\A[A-Za-z][A-Za-z0-9_.-]*: ?[^\x00-\x1f]{0,200}\z/D', $l) === 1), 'configpassthru',
				'Each pass-through line is "name: value".');
			self::ensure(!$row['blockoffenders'] || ($row['enable_eve_log'] && $row['eve_log_alerts'] && $row['eve_output_type'] === 'regular'), 'blockoffenders',
				'Blocking reads the alerts from the EVE JSON file: turn on the EVE JSON log, Log alerts and the FILE output.');
			foreach (['homelistname' => $passes, 'externallistname' => $passes, 'passlistname' => [...$passes, 'none']] as $key => $names) {
				self::ensure($row[$key] === 'default' || in_array($row[$key], $names, true), $key, 'Choose an existing list.');
			}
			self::ensure($row['suppresslistname'] === 'default' || in_array($row['suppresslistname'], $suppress, true), 'suppresslistname', 'Choose an existing suppress list.');
			self::ensure(is_array($row['rulesets']) && array_is_list($row['rulesets']) && count($row['rulesets']) <= self::MAX_RULESETS
				&& array_all($row['rulesets'], static fn(mixed $r): bool => is_string($r) && Text::fileName($r) && str_ends_with($r, '.rules')) && count($row['rulesets']) === count(array_unique($row['rulesets'])),
				'rulesets', 'Choose rule categories from the list.');
			foreach (['rule_sid_off', 'rule_sid_on'] as $key) {
				self::ensure(is_array($row[$key]) && array_is_list($row[$key]) && count($row[$key]) <= self::MAX_SIDS && array_all($row[$key], static fn(mixed $k): bool => is_string($k) && Text::sidKey($k))
					&& count($row[$key]) === count(array_unique($row[$key])), $key, 'Invalid rule list.');
			}
			self::ensure(is_array($row['sid_action']) && count($row['sid_action']) <= self::MAX_SIDS && array_all(array_keys($row['sid_action']), static fn(mixed $k): bool => Text::sidKey((string)$k))
				&& array_all($row['sid_action'], static fn(mixed $a): bool => in_array($a, self::ACTIONS, true)), 'sid_action', 'Invalid rule action.');
			foreach (self::SID_FILES as $key) {
				self::ensure(is_string($row[$key]) && ($row[$key] === '' || in_array($row[$key], $sids, true)), $key, 'Choose an existing SID list.');
			}
			self::ensure(is_bool($row['autoflowbitrules']), 'autoflowbitrules', 'Invalid switch.');
		}
	}
}
