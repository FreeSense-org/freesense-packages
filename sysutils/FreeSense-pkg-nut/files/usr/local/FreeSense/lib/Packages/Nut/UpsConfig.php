<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Nut;

use FreeSense\Http\Packages\PackageRegistration;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/** One monitored supply. Stored credentials never enter the presentation model or native process arguments. */
final readonly class UpsConfig {
	private const array OPTIONS = [
		'disabled'=>[], 'dummy'=>[], 'local_usb'=>['usbDriver'], 'local_serial'=>['serialDriver','serialPort'],
		'local_generic'=>['serialPort','genericType'], 'remote_nut'=>['host','port','username','password'],
		'remote_apcupsd'=>['host','port'], 'remote_netxml'=>['host','port','protocol','username','password'],
		'remote_snmp'=>['host','password'],
	];
	private function __construct(#[\SensitiveParameter] private array $fields) {}

	public static function defaults(): self { return new self(['mode'=>'disabled','name'=>'ups','shutdown'=>'monitor','alerts'=>true]); }

	public static function from(#[\SensitiveParameter] array $input, ?self $previous=null): self {
		$fields = PackageRegistration::installed(dirname(__DIR__,4))['nut-settings']->draftFields('save',$input);
		$mode = $fields['mode'];
		$allowed = [...self::OPTIONS[$mode],'mode','name','shutdown','alerts'];
		foreach (array_keys($fields) as $name) {
			if (!in_array($name,$allowed,true)) { throw new InvalidField($name,'This field does not apply to the selected UPS type.'); }
		}
		if (in_array($mode,['dummy','disabled'],true) && $fields['shutdown'] !== 'monitor') {
			throw new InvalidField('shutdown','Use monitoring only when no physical UPS is selected.');
		}
		if (isset($fields['host'])) {
			$ip = @inet_pton($fields['host']);
			$fields['host'] = $ip === false ? strtolower($fields['host']) : inet_ntop($ip);
		}
		if (!isset($fields['password']) && $previous !== null && isset($previous->fields['password'])
			&& in_array('password',self::OPTIONS[$mode],true)) {
			// Never forward a saved credential to a changed connection, protocol or identity.
			$endpoint = array_flip(['mode','host','port','protocol','username','name']);
			if (array_intersect_key($fields,$endpoint) === array_intersect_key($previous->fields,$endpoint)) {
				$fields['password'] = $previous->fields['password'];
			}
		}
		if ($mode === 'remote_nut' && !isset($fields['password'])) {
			throw new InvalidField('password','Supply the password for this remote UPS monitor.');
		}
		if ($mode === 'remote_netxml' && isset($fields['password']) && !isset($fields['username'])) {
			throw new InvalidField('username','Supply the account for this remote UPS password.');
		}
		return new self($fields);
	}

	public function publicFields(): array {
		$output=$this->fields; unset($output['password']);
		return $output + ['hasPassword'=>isset($this->fields['password'])];
	}

	/** Only the protected configuration store calls this serializer. */
	public function encode(): string { return json_encode($this->fields,JSON_THROW_ON_ERROR); }
	public function mode(): string { return $this->fields['mode']; }
	public function name(): string { return $this->fields['name']; }

	public function driver(): ?string {
		return match ($this->mode()) {
			'local_usb'=>$this->fields['usbDriver'], 'local_serial'=>$this->fields['serialDriver'], 'local_generic'=>'genericups',
			'remote_apcupsd'=>'apcupsd-ups','remote_netxml'=>'netxml-ups','remote_snmp'=>'snmp-ups','dummy'=>'dummy-ups',
			default=>null,
		};
	}

	private function endpoint(): string {
		$host=$this->fields['host'];
		return (str_contains($host,':') ? "[$host]" : $host) . (isset($this->fields['port']) ? ':'.$this->fields['port'] : '');
	}

	public function source(): string {
		return $this->name().'@'.($this->mode()==='remote_nut' ? $this->endpoint() : '127.0.0.1');
	}

	private static function quote(#[\SensitiveParameter] string $value): string {
		return '"' . str_replace(['\\','"'],['\\\\','\\"'],$value) . '"';
	}

	/** The controller installs these files root-owned with read permission only for the NUT service group. */
	public function files(string $directory, #[\SensitiveParameter] string $localPassword): array {
		if (!preg_match('~\A/(?:[a-zA-Z0-9._-]+/)*[a-zA-Z0-9._-]+\z~D',$directory) || !preg_match('/\A[a-f0-9]{48}\z/D',$localPassword)) {
			throw new InvalidArgumentException('Invalid controller arguments.');
		}
		if ($this->mode()==='disabled') { return []; }
		$driver = $this->driver();
		$values = $this->fields;
		$files=[];
		if ($driver !== null) {
			$port = match ($this->mode()) {
				'local_usb'=>'auto','local_serial','local_generic'=>$values['serialPort'],'dummy'=>"$directory/simulation.dev",
				'remote_netxml'=>$values['protocol'].'://'.$this->endpoint(), default=>$this->endpoint(),
			};
			$lines = ['['.$this->name().']','driver = '.$driver,'port = '.self::quote($port)];
			if ($this->mode()==='local_generic') { $lines[]='upstype = '.$values['genericType']; }
			if ($this->mode()==='remote_netxml' && isset($values['username'])) {
				$lines[]='login = '.self::quote($values['username']);
				if (isset($values['password'])) { $lines[]='password = '.self::quote($values['password']); }
			}
			if ($this->mode()==='remote_snmp' && isset($values['password'])) { $lines[]='community = '.self::quote($values['password']); }
			if ($this->mode()==='dummy') {
				$files['simulation.dev'] = "device.mfr: FreeSense\nups.model: Simulated UPS\nups.status: OL\nbattery.charge: 100\nbattery.runtime: 1800\nups.load: 10\n";
			}
			$files['ups.conf'] = implode("\n",$lines)."\n";
			$files['upsd.conf'] = "LISTEN 127.0.0.1 3493\nLISTEN ::1 3493\n";
			$files['upsd.users'] = "[local-monitor]\npassword = ".self::quote($localPassword)."\nupsmon primary\n";
		}
		$account = $driver === null ? $values['username'] : 'local-monitor';
		$password = $driver === null ? $values['password'] : $localPassword;
		$monitor = ['MONITOR '.$this->source().' 1 '.self::quote($account).' '.self::quote($password).' '.($driver===null?'secondary':'primary'),
			'MINSUPPLIES 1','RUN_AS_USER nut','SHUTDOWNCMD "/usr/local/sbin/freesense-ups-power"', 'FINALDELAY 5'];
		foreach (['ONLINE','ONBATT','LOWBATT','FSD','COMMOK','COMMBAD','SHUTDOWN','REPLBATT','NOCOMM','NOPARENT'] as $event) {
			$monitor[] = 'NOTIFYFLAG '.$event.' '.($values['alerts']?'SYSLOG+WALL':'IGNORE');
		}
		$files['upsmon.conf'] = implode("\n",$monitor)."\n";
		return $files;
	}
}
