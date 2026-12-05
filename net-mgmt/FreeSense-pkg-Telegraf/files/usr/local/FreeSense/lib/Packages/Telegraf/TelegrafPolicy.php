<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Telegraf;

use DOMDocument;
use DOMElement;
use DomainException;
use FreeSense\Config\JsonInput;
use FreeSense\Config\SystemIdentity;
use FreeSense\Config\XmlFields;
use FreeSense\Http\Packages\PackageRegistration;
use FreeSense\Network\IpLiteral;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;
use InvalidArgumentException;

final readonly class TelegrafPolicy {
	private const array DEFAULTS = [
		'enabled'=>false, 'interval'=>10, 'shortHostname'=>false, 'hostname'=>'', 'netstat'=>false,
		'output'=>'influxdb', 'host'=>'', 'port'=>8086, 'transport'=>'http', 'database'=>'telegraf',
		'username'=>'', 'credential'=>'', 'prefix'=>'', 'timeout'=>2,
		'insecureSkipVerify'=>false, 'haproxy'=>false, 'haproxyPort'=>2200, 'ping'=>false, 'pingHosts'=>[], 'rawConfig'=>'',
	];
	private const array HOSTS = ['pingHosts'];

	private function __construct(private array $settings) {}

	public function record(): array { return $this->settings; }

	private static function fields(#[\SensitiveParameter] array $input): array {
		static $registration;
		$registration ??= PackageRegistration::installed(dirname(__DIR__,4))['telegraf'] ?? throw new \RuntimeException('Telegraf form registration is unavailable.');
		$fields = $registration->draftFields('save',$input);
		if (isset($fields['host'])) {
			$fields['host'] = IpLiteral::parse($fields['host'])?->selector() ?? strtolower(rtrim($fields['host'],'.'));
		}
		if (isset($fields['pingHosts'])) {
			$fields['pingHosts'] = array_map(static fn(string $host): string => IpLiteral::parse($host)?->selector() ?? strtolower(rtrim($host,'.')),$fields['pingHosts']);
			if (count(array_unique($fields['pingHosts'])) !== count($fields['pingHosts'])) throw new InvalidField('pingHosts','Enter each ping host once.');
		}
		if (isset($fields['rawConfig']) && preg_match('/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/',$fields['rawConfig'])) {
			throw new InvalidField('rawConfig','The additional configuration is text without control characters.');
		}
		return $fields;
	}

	/** Public settings are validated with the same form schema on save and confirmed replay. */
	private static function assemble(array $fields, string $hostname, string $credential): self {
		if (isset($fields['password'])) throw new InvalidArgumentException('Unexpected credential in export settings.');
		$graphite = $fields['output'] === 'graphite';
		$elastic = $fields['output'] === 'elasticsearch';
		$transport = $graphite ? 'tcp' : ($elastic ? $fields['elasticsearchTransport'] : $fields['transport']);
		unset($fields['elasticsearchTransport']);
		$record = array_replace(self::DEFAULTS,$fields,[
			'hostname'=>$hostname, 'credential'=>$credential, 'transport'=>$transport,
			'database'=>$graphite || $elastic ? '' : $fields['database'], 'prefix'=>$graphite ? ($fields['prefix'] ?? 'monitor') : '',
		]);
		if ($record['insecureSkipVerify'] && ($graphite || $transport !== 'https')) {
			throw new InvalidField('insecureSkipVerify','Certificate verification can only be skipped for an HTTPS collector.');
		}
		if (!$record['haproxy']) $record['haproxyPort'] = self::DEFAULTS['haproxyPort'];
		if ($record['shortHostname'] ? !TextFormat::DnsLabel->accepts($hostname) : $hostname !== '') {
			throw new InvalidField('shortHostname','Configure a valid System hostname before using its short name.');
		}
		if (($record['username'] !== '') !== ($credential !== '') || ($credential !== '' && !TextFormat::Identifier128->accepts($credential))) {
			throw new InvalidField('password','Enter a password for the selected HTTPS collector and username.');
		}
		if ($record['username'] !== '' && $record['host'] === '') {
			throw new InvalidField('host','Enter the HTTPS collector before storing a password.');
		}
		return new self($record);
	}

	public static function fromRecord(mixed $record): self {
		if (!is_array($record) || array_diff_key(self::DEFAULTS,$record) || array_diff_key($record,self::DEFAULTS)
			|| !is_string($record['hostname']) || !is_string($record['credential'])) {
			throw new InvalidArgumentException('Invalid approved Telegraf configuration.');
		}
		$fields = array_intersect_key($record,array_flip(['enabled','interval','shortHostname','netstat','output','port','haproxy','ping']));
		if ($record['host'] !== '') $fields['host'] = $record['host'];
		if ($record['haproxy']) $fields['haproxyPort'] = $record['haproxyPort'];
		if ($record['pingHosts'] !== []) $fields['pingHosts'] = $record['pingHosts'];
		if ($record['rawConfig'] !== '') $fields['rawConfig'] = $record['rawConfig'];
		if ($record['insecureSkipVerify']) $fields['insecureSkipVerify'] = true;
		if ($record['output'] === 'graphite') {
			$fields += ['prefix'=>$record['prefix'],'timeout'=>$record['timeout']];
		} elseif ($record['output'] === 'elasticsearch') {
			$fields['elasticsearchTransport'] = $record['transport'];
		} else {
			$fields += ['transport'=>$record['transport'],'database'=>$record['database']];
			if ($record['username'] !== '') $fields['username'] = $record['username'];
		}
		$policy = self::assemble(self::fields($fields),$record['hostname'],$record['credential']);
		foreach ($policy->settings as $field=>$value) {
			if ($record[$field] !== $value) throw new InvalidArgumentException('Expected canonical approved Telegraf settings.');
		}
		return $policy;
	}

	private static function shortName(DOMDocument $doc): string {
		return explode('.',SystemIdentity::name($doc) ?? '',2)[0];
	}

	/** Build the complete candidate before any private credential is published. */
	public static function draft(#[\SensitiveParameter] array $input, DOMDocument $doc, string $credential): self {
		$fields = self::fields($input);
		unset($fields['password']);
		return self::assemble($fields,$fields['shortHostname'] ? self::shortName($doc) : '',$credential);
	}

	public function requireHostname(DOMDocument $doc): void {
		if ($this->settings['enabled'] && $this->settings['shortHostname'] && $this->settings['hostname'] !== self::shortName($doc)) {
			throw new DomainException('The System hostname changed. Save and approve the updated short hostname.');
		}
	}

	/** Compare exact private credential audiences, including the database and the principal. */
	public function audience(): array {
		return array_intersect_key($this->settings,array_flip(['output','host','port','transport','database','username']));
	}

	public function snapshot(DOMDocument $doc): array {
		$visible = $this->settings;
		unset($visible['hostname'],$visible['credential']);
		$visible['hasPassword'] = $this->settings['credential'] !== '';
		$visible['revision'] = hash('sha256',json_encode([$this->settings,
			$this->settings['shortHostname'] ? self::shortName($doc) : ''],JSON_THROW_ON_ERROR));
		return $visible;
	}

	private static function section(DOMDocument $doc, bool $create = false): ?DOMElement {
		$parent = $doc->documentElement;
		foreach (['installedpackages','telegraf'] as $name) {
			$child = XmlFields::child($parent,$name);
			if ($child === null && !$create) return null;
			$parent = $child ?? $parent->appendChild($doc->createElement($name));
		}
		return $parent;
	}

	public static function fromDocument(DOMDocument $doc): self {
		$section = self::section($doc);
		if ($section === null) return new self(self::DEFAULTS);
		$record = JsonInput::decode(XmlFields::text($section),65536);
		if (!$record instanceof \stdClass) throw new InvalidArgumentException('Expected a saved Telegraf configuration.');
		return self::fromRecord(get_object_vars($record));
	}

	public function write(DOMDocument $doc): void {
		self::section($doc,true)->textContent = json_encode($this->settings,JSON_THROW_ON_ERROR);
	}
}
