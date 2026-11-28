<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Softflowd;

use DOMDocument;
use DOMElement;
use FreeSense\Config\JsonInput;
use FreeSense\Config\XmlFields;
use FreeSense\Http\Packages\PackageRegistration;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\IpLiteral;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/** Reviewed export settings and the ordered capture devices associated with their interface indices. */
final readonly class FlowPolicy {
	private const array DEFAULTS = ['enabled'=>false, 'roles'=>[], 'sample'=>0, 'version'=>'10', 'flowtracking'=>'full', 'flowtimestamp'=>'sec'];
	private const array TIMEOUTS = ['general'=>'general', 'maxlife'=>'maxlife', 'expint'=>'expint', 'tcp'=>'tcp',
		'tcp_rst'=>'tcp.rst', 'tcp_fin'=>'tcp.fin', 'udp'=>'udp'];

	private function __construct(public array $fields, public array $bindings, public bool $configured) {}

	private static function validated(array $input): array {
		static $registration;
		$registration ??= PackageRegistration::installed(dirname(__DIR__,4))['softflowd'] ?? throw new \RuntimeException('The softflowd registration is unavailable.');
		$fields = $registration->draftFields('save',$input);
		if (isset($fields['host'])) $fields['host'] = IpLiteral::parse($fields['host'])->selector();
		if (($fields['biflows'] ?? false) === false) unset($fields['biflows']);
		return $fields;
	}

	private static function section(DOMDocument $doc, bool $create = false): ?DOMElement {
		$parent = $doc->documentElement;
		foreach (['installedpackages','softflowd'] as $name) {
			$next = XmlFields::child($parent,$name);
			if ($next === null && !$create) return null;
			$parent = $next ?? $parent->appendChild($doc->createElement($name));
		}
		return $parent;
	}

	public static function fromDocument(DOMDocument $doc): self {
		$section = self::section($doc);
		if ($section === null) return new self(self::DEFAULTS,[],false);
		$saved = JsonInput::decode(XmlFields::text($section),16384);
		if (!$saved instanceof \stdClass || count(get_object_vars($saved)) !== 2
			|| !($saved->settings ?? null) instanceof \stdClass || !($saved->bindings ?? null) instanceof \stdClass) {
			throw new InvalidArgumentException('Invalid saved softflowd configuration.');
		}
		return self::fromRecord(['settings'=>get_object_vars($saved->settings), 'bindings'=>get_object_vars($saved->bindings)]);
	}

	/** Recreate the approved capture and export data from a private activation receipt. */
	public static function fromRecord(mixed $record): self {
		if (!is_array($record) || count($record) !== 2 || !is_array($record['settings'] ?? null) || !is_array($record['bindings'] ?? null)) {
			throw new InvalidArgumentException('Invalid softflowd approval record.');
		}
		$fields = self::validated($record['settings']);
		$bindings = $record['bindings'];
		if (array_keys($bindings) !== ($fields['enabled'] ? $fields['roles'] : [])
			|| array_any($bindings,static fn(mixed $device): bool => !is_string($device) || !InterfaceBinding::validDevice($device))
			|| count(array_unique($bindings)) !== count($bindings)) {
			throw new InvalidArgumentException('Invalid saved softflowd interface bindings.');
		}
		return new self($fields,$bindings,true);
	}

	public function record(): array { return ['settings'=>$this->fields,'bindings'=>$this->bindings]; }

	private static function resolve(array $fields, DOMDocument $doc): array {
		$bindings = [];
		if ($fields['enabled']) {
			$choices = InterfaceBinding::diagnosticAssignments($doc);
			foreach ($fields['roles'] as $role) {
				$bindings[$role] = $choices[$role] ?? throw new InvalidField('roles','Select currently enabled, assigned interfaces.');
			}
		}
		return $bindings;
	}

	public static function draft(array $input, DOMDocument $doc): self {
		$fields = self::validated($input);
		return new self($fields,self::resolve($fields,$doc),true);
	}

	public function requireBindings(DOMDocument $doc): void {
		if (self::resolve($this->fields,$doc) !== $this->bindings) {
			throw new InvalidField('roles','A capture interface changed. Review the interface indices and save again.');
		}
	}

	public function write(DOMDocument $doc): void {
		$section = self::section($doc,true);
		$section->textContent = json_encode(['settings'=>$this->fields,'bindings'=>(object)$this->bindings],JSON_THROW_ON_ERROR);
	}

	/** Common native argv. Each worker receives its own approved, one-based -i index and private control path. */
	public function arguments(): array {
		$f = $this->fields;
		if (!$f['enabled']) throw new \DomainException('Enable and review the export settings before starting softflowd.');
		$host = str_contains($f['host'],':') ? '['.$f['host'].']' : $f['host'];
		$args = ['-n',$host.':'.$f['port'],'-v',$f['version'],'-T',$f['flowtracking']];
		if ($f['flowtimestamp'] !== 'omit') array_push($args,'-A',$f['flowtimestamp']);
		if ($f['biflows'] ?? false) $args[] = '-b';
		if ($f['sample'] > 0) array_push($args,'-s',(string)$f['sample']);
		if (isset($f['maxflows'])) array_push($args,'-m',(string)$f['maxflows']);
		if (isset($f['hoplimit'])) array_push($args,'-L',(string)$f['hoplimit']);
		foreach (self::TIMEOUTS as $name=>$option) {
			if (isset($f['timeout_'.$name])) array_push($args,'-t',$option.'='.$f['timeout_'.$name]);
		}
		return $args;
	}
}
