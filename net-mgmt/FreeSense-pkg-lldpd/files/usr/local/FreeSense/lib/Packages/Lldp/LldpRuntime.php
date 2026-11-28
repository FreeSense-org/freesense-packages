<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Lldp;

use FreeSense\Config\PrivateFile;
use FreeSense\System\{CommandOutput,PrivateServiceState,ProcessLookup,SupervisedDaemon};
use FreeSense\System\Native\{NetworkFacts,ProcessFacts,SystemInfo};
use RuntimeException;
use Throwable;

/** Own only a foreground lldpd instance with its private supervisor and control socket. */
final class LldpRuntime {
	private const string DIR = '/var/run/freesense-lldpd';
	private const string INSTANCE = self::DIR.'/instance.json';
	private const string ARTIFACTS = self::DIR.'/artifacts.json';
	private const string BINARY = '/usr/local/sbin/lldpd';
	private const string CLIENT = '/usr/local/sbin/lldpcli';

	public function __construct(private ProcessFacts $processes = new SystemInfo(), private NetworkFacts $network = new SystemInfo()) {}

	private static function process(PrivateServiceState $state,LldpPolicy $policy): SupervisedDaemon {
		$args=['-d','-u',LldpService::SOCKET,'-O','/dev/null',...$policy->approvedArguments()];
		// The supervised root monitor and its unprivileged worker both replace their argument vectors.
		return new SupervisedDaemon($state,self::BINARY,$args,selfDropUser:'root');
	}

	private static function record(): ?LldpPolicy {
		$json=PrivateFile::read(self::INSTANCE,32768);
		if ($json===null) return null;
		$policy=LldpPolicy::fromRecord(json_decode($json,true,flags:JSON_THROW_ON_ERROR));
		if (!$policy->fields['enable'] || json_encode($policy->record(),JSON_THROW_ON_ERROR)!==$json) throw new RuntimeException('Invalid LLDP process receipt.');
		return $policy;
	}

	private function sameJailInstances(): array {
		// The helper reports the current prison as JID 0 from inside a jail, as ps does; pgrep -j 0 does not select it.
		try {
			$rows = $this->processes->processes();
		} catch (RuntimeException) {
			throw new RuntimeException('Cannot establish existing LLDP process ownership.');
		}
		$current = null;
		$instances = [];
		foreach ($rows as $row) {
			if ($row['pid'] === getmypid()) $current = $row['jid'];
			if ($row['comm'] === 'lldpd') $instances[$row['jid']][] = $row['pid'];
		}
		if ($current === null) throw new RuntimeException('Cannot establish the LLDP service jail.');
		return $instances[$current] ?? [];
	}

	private function worker(int $monitor): ?int {
		$found = (new ProcessLookup($this->processes))->find(['ppid' => $monitor, 'user' => '_lldpd', 'comm' => 'lldpd']);
		if (count($found) !== 1 || $found[0]['path'] !== self::BINARY) return null;
		return $found[0]['pid'];
	}

	private function listeners(): array {
		try {
			$result = $this->network->sockets('unix');
		} catch (RuntimeException) {
			throw new RuntimeException('Cannot inspect the LLDP control socket.');
		}
		return array_values(array_filter($result, static fn(array $row): bool => ($row['local'] ?? null) === LldpService::SOCKET && ($row['connected'] ?? false) !== true));
	}

	private function socketOwner(int $worker): bool {
		clearstatcache(true,LldpService::SOCKET);
		$stat=@lstat(LldpService::SOCKET);
		if (!$stat || ($stat['mode']&0177777)!==0140770 || $stat['nlink']!==1 || realpath(LldpService::SOCKET)!==LldpService::SOCKET) return false;
		$uid=CommandOutput::read(['/usr/bin/id','-u','_lldpd'],128);
		$gid=CommandOutput::read(['/usr/bin/id','-g','_lldpd'],128);
		if ($uid->exitCode!==0 || $gid->exitCode!==0 || (string)$stat['uid']!==trim($uid->stdout) || (string)$stat['gid']!==trim($gid->stdout)) return false;
		$list=$this->listeners();
		return count($list)===1 && ($list[0]['user']??null)==='_lldpd' && ($list[0]['command']??null)==='lldpd'
			&& (string)($list[0]['pid']??'')===(string)$worker && ($list[0]['proto']??null)==='stream';
	}

	private static function requireFeatures(LldpPolicy $policy): void {
		$version=CommandOutput::read([self::BINARY,'-vv'],16384);
		if ($version->exitCode!==0 || !preg_match('/^Privilege separation:\s+enabled\s*$/m',$version->stdout)
			|| !preg_match('/^Privilege separation user:\s+_lldpd\s*$/m',$version->stdout)) throw new RuntimeException(
				'The native LLDP daemon must support its dedicated privilege separation account.');
		if ($policy->fields['agentx'] && !preg_match('/^SNMP support:\s+yes\s*$/m',$version->stdout)) throw new RuntimeException('The installed LLDP daemon lacks SNMP AgentX support.');
		preg_match('/^Additional protocols:\h*([^\r\n]*)/m',$version->stdout,$m);
		$features=array_map('trim',explode(',',$m[1]??''));
		foreach (['cdp_proto'=>'CDP','edp_proto'=>'EDP','fdp_proto'=>'FDP','ndp_proto'=>'SONMP'] as $field=>$feature) {
			if ($policy->fields[$field]!=='disabled' && !in_array($feature,$features,true)) throw new RuntimeException("The native LLDP daemon lacks $feature support.");
		}
	}

	private static function query(string $kind): ?array {
		$args=['/usr/bin/timeout','-s','KILL','2',self::CLIENT,'-u',LldpService::SOCKET,'-f','json0','show',$kind];
		if ($kind==='interfaces') $args[]='details';
		$observed=CommandOutput::read($args,1048576);
		if ($observed->exitCode!==0) return null;
		$data=json_decode($observed->stdout,true,depth:32);
		return is_array($data) ? $data : null;
	}

	private static function artifacts(): array {
		$files=[];
		foreach (['control.socket'=>0140770,'control.socket.lock'=>0100770] as $name=>$mode) {
			$path=self::DIR.'/'.$name;
			clearstatcache(true,$path);
			$row=@lstat($path);
			if ($row===false) continue;
			if (($row['mode']&0177777)!==$mode || $row['nlink']!==1 || realpath($path)!==$path) throw new RuntimeException('Foreign LLDP socket or lock artifact.');
			$files[$name]=[$row['dev'],$row['ino'],$row['uid'],$row['gid'],$mode];
		}
		return $files;
	}

	private function ready(int $monitor,LldpPolicy $policy,bool $remember=false): bool {
		$worker=$this->worker($monitor);
		if ($worker===null || !$this->socketOwner($worker)) return false;
		$files=self::artifacts();
		if (count($files)!==2 || array_slice($files['control.socket'],2,2)!==array_slice($files['control.socket.lock'],2,2)) return false;
		$identity=json_encode($files,JSON_THROW_ON_ERROR);
		$previous=PrivateFile::read(self::ARTIFACTS,1024);
		if ($previous!==null && $previous!==$identity) throw new RuntimeException('LLDP control socket identity changed.');
		if ($previous===null) {
			if (!$remember) return false;
			PrivateFile::replace(self::ARTIFACTS,$identity);
		}
		$expected=array_column($policy->bindings['ports'],'device');
		$config=self::query('configuration')['configuration'][0]['config'][0]??[];
		$transmit=!$policy->fields['receiveonly'];
		foreach (['rx-only'=>$transmit?'no':'yes','iface-pattern'=>implode(',',$expected),
			'cid-pattern'=>$transmit?$policy->bindings['chassis']['device']:'(none)',
			'mgmt-pattern'=>$transmit?implode(',',$policy->bindings['management']['addresses']):'(none)'] as $key=>$value) {
			if (($config[$key][0]['value']??null)!==$value) return false;
		}
		$rows=self::query('interfaces')['lldp'][0]['interface']??null;
		if (!is_array($rows) || count($rows)!==count($expected)) return false;
		$names=[];
		foreach ($rows as $row) {
			$name=$row['name']??null;
			if (!in_array($name,$expected,true) || isset($names[$name])) return false;
			$names[$name]=true;
			if (!$policy->fields['receiveonly']) {
				$chassis=$row['chassis'][0]??[];
				$addresses=array_column($chassis['mgmt-ip']??[],'value');
				$wanted=$policy->bindings['management']['addresses'];
				sort($addresses);
				sort($wanted);
				if (($chassis['id'][0]??null)!==['type'=>'mac','value'=>$policy->bindings['chassis']['mac']] || $addresses!==$wanted) return false;
			}
		}
		return true;
	}

	public function status(): array {
		if (!file_exists(self::DIR) && !is_link(self::DIR)) return ['running'=>false,'generation'=>null];
		$state=new PrivateServiceState(self::DIR);
		return $state->exclusive(function () use ($state): array {
			$policy=self::record();
			if ($policy===null) { self::requireEmpty(); return ['running'=>false,'generation'=>null]; }
			$pid=self::process($state,$policy)->pid();
			if ($pid===null) return ['running'=>false,'generation'=>null];
			if (!$this->ready($pid,$policy)) throw new RuntimeException('Cannot verify the owned LLDP worker, socket or advertised links.');
			return ['running'=>true,'generation'=>LldpService::identity($policy)];
		});
	}

	private static function requireEmpty(): void {
		foreach (['child.pid','child.pid.supervisor','control.socket','control.socket.lock','artifacts.json'] as $entry) {
			clearstatcache(true,self::DIR.'/'.$entry);
			if (file_exists(self::DIR.'/'.$entry) || is_link(self::DIR.'/'.$entry)) throw new RuntimeException('An unverified LLDP artifact occupies the private service directory.');
		}
	}

	private function stop(PrivateServiceState $state,LldpPolicy $policy): void {
		$owned=self::process($state,$policy);
		$pid=$owned->pid();
		if ($pid!==null) {
			if (PrivateFile::read(self::ARTIFACTS,1024)===null) $this->ready($pid,$policy,true);
			$owned->stop();
		}
		// lldpd can leave both socket nodes after its foreground privilege monitor has exited.
		$bytes=PrivateFile::read(self::ARTIFACTS,1024);
		$known=$bytes===null ? [] : json_decode($bytes,true,flags:JSON_THROW_ON_ERROR);
		$files=self::artifacts();
		foreach ($files as $name=>$identity) {
			if (($known[$name]??null)!==$identity) throw new RuntimeException('Cannot remove an unowned LLDP control artifact.');
		}
		if ($files) {
			if ($this->listeners()) throw new RuntimeException('A process still owns the LLDP control socket.');
			$lock=isset($files['control.socket.lock']) ? fopen(LldpService::SOCKET.'.lock','r') : null;
			try {
				if ($lock!==null && ($lock===false || !flock($lock,LOCK_EX|LOCK_NB))) throw new RuntimeException('A process still owns the LLDP control lock.');
				foreach ($files as $name=>$_) if (!unlink(self::DIR.'/'.$name)) throw new RuntimeException('Cannot retire the released LLDP socket.');
			} finally { if (is_resource($lock)) fclose($lock); }
		}
		if ($bytes!==null && !unlink(self::ARTIFACTS)) throw new RuntimeException('Cannot retire the LLDP artifact receipt.');
		self::requireEmpty();
		if (!unlink(self::INSTANCE)) throw new RuntimeException('Cannot retire the stopped LLDP instance.');
	}

	public function reconcile(?LldpPolicy $policy): void {
		$enabled=$policy?->fields['enable']??false;
		if (!$enabled && !file_exists(self::DIR) && !is_link(self::DIR)) return;
		$state=new PrivateServiceState(self::DIR);
		$state->exclusive(function () use ($state,$policy,$enabled): void {
			if ($enabled) self::requireFeatures($policy);
			$old=self::record();
			if ($old!==null) {
				$pid=self::process($state,$old)->pid();
				if ($enabled && $old->record()===$policy->record() && $pid!==null && $this->ready($pid,$old)) return;
				if ($enabled && $pid!==null && array_diff($this->sameJailInstances(),[$pid,$this->worker($pid)])) {
					throw new RuntimeException('Another LLDP instance is running. The confirmed LLDP process was left in place.');
				}
				$this->stop($state,$old);
			}
			self::requireEmpty();
			if (!$enabled) return;
			if ($this->sameJailInstances()) throw new RuntimeException('An independently started LLDP daemon already owns discovery on this appliance.');
			PrivateFile::replace(self::INSTANCE,json_encode($policy->record(),JSON_THROW_ON_ERROR));
			try {
				self::process($state,$policy)->start(fn(int $pid):bool => $this->ready($pid,$policy,true));
			} catch (Throwable $failure) {
				$this->stop($state,$policy);
				throw $failure;
			}
		});
	}
}
