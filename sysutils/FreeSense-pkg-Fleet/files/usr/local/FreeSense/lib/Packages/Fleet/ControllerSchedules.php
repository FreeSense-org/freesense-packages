<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Fleet;

use Closure;
use DateTimeImmutable;
use DateTimeZone;
use DomainException;
use FreeSense\Validation\InvalidField;

final readonly class ControllerSchedules {
	public const array DAYS = ['Mon','Tue','Wed','Thu','Fri','Sat','Sun'];

	public function __construct(private ControllerVault $vault) {}

	private static function days(array $schedule): array {
		if (isset($schedule['days'])) return $schedule['days'];
		return ($schedule['weekday'] ?? 'Daily') === 'Daily' ? self::DAYS : [$schedule['weekday']];
	}

	/** A missing local wall-clock minute is skipped. A repeated minute has one canonical occurrence. */
	public static function next(int $after,string $zone,array $days,string $clock): int {
		if (!preg_match('/\A(?:[01][0-9]|2[0-3]):[0-5][0-9]\z/', $clock)) throw new InvalidField('clock','Enter a time as HH:MM.');
		if (!$days || !array_is_list($days) || count($days) > 7 || count(array_unique($days)) !== count($days)
			|| !array_all($days, static fn(mixed $day): bool => in_array($day,self::DAYS,true))) {
			throw new InvalidField('days','Choose one or more distinct weekdays.');
		}
		$tz=new DateTimeZone($zone);
		$date=(new DateTimeImmutable('@'.$after))->setTimezone($tz)->setTime(12,0);
		for ($i=0;$i<=14;$i++,$date=$date->modify('+1 day')) {
			if (!in_array($date->format('D'),$days,true)) continue;
			$instant=new DateTimeImmutable($date->format('Y-m-d').' '.$clock,$tz);
			if ($instant->format('H:i')===$clock && $instant->getTimestamp()>$after) return $instant->getTimestamp();
		}
		throw new DomainException('No next occurrence for this schedule.');
	}

	private static function targets(array $db): array {
		$targets=['all'=>'All firewalls'];
		foreach ($db['groups'] ?? [] as $group) $targets['g:'.$group['id']]=$group['name'];
		foreach ($db['nodes'] as $id=>$node) if (($node['role'] ?? '')==='managed') $targets['n:'.$id]=$node['label'];
		return $targets;
	}

	private static function revision(array $db): string {
		return hash('sha256',json_encode([self::targets($db),MaintenanceWindows::revision($db),array_column($db['schedules'] ?? [],'revision','id')],JSON_THROW_ON_ERROR));
	}

	public function view(): array {
		return $this->vault->inspect(static function(array $db): array {
			$rows=[];
			foreach ($db['schedules'] ?? [] as $s) {
				$s['days']=self::days($s);
				unset($s['queue'],$s['lease'],$s['weekday']);
				$rows[]=$s;
			}
			return ['schedules'=>$rows,'targets'=>self::targets($db),'revision'=>self::revision($db)]+MaintenanceWindows::view($db,time());
		});
	}

	public function change(string $action,array $fields,int $now,string $zone): void {
		$this->vault->transaction(static function(array &$db) use ($action,$fields,$now,$zone): void {
			if (!hash_equals(self::revision($db),$fields['revision'])) throw new DomainException('Schedules or targets changed. Refresh first.');
			$id=$fields['id'] ?? null;
			if ($id!==null && !isset($db['schedules'][$id])) throw new InvalidField('id','Choose an existing schedule.');
			if ($action==='save') {
				$name=trim($fields['name']);
				if (!ControllerCatalog::label($name)) throw new InvalidField('name','Enter a printable schedule name.');
				if (!isset(self::targets($db)[$fields['target']])) throw new InvalidField('target','Choose a managed firewall or group.');
				if (!in_array($fields['job'],['backup','dns','time'],true)) throw new InvalidField('job','Choose a supported job.');
				if ($id===null && count($db['schedules'] ?? [])>=32) throw new DomainException('The schedule limit is 32.');
				$id ??= bin2hex(random_bytes(16));
				$old=$db['schedules'][$id] ?? [];
				if (($old['running'] ?? false)) throw new DomainException('Pause the schedule before changing a running job.');
				$window = $fields['window'] ?? null;
				if ($window !== null && !isset($db['windows'][$window])) throw new InvalidField('window','Choose an existing maintenance window.');
				$days=$fields['days'];
				$next=self::next($now,$zone,$days,$fields['clock']);
				$db['schedules'][$id]=['id'=>$id,'name'=>$name,'zone'=>$zone,'next'=>$next,'paused'=>$old['paused'] ?? false,
					'window'=>$window,'days'=>array_values(array_intersect(self::DAYS,$days)),'running'=>false,'last'=>$old['last'] ?? null,'result'=>$old['result'] ?? null,'revision'=>bin2hex(random_bytes(16))]
					+array_intersect_key($fields,array_flip(['job','target','clock']));
				return;
			}
			if ($id===null) throw new InvalidField('id','Choose a schedule.');
			$s=&$db['schedules'][$id];
			if (($s['lease']['until'] ?? 0)>$now) throw new DomainException('A firewall operation is in progress. Retry when it returns.');
			$s['revision']=bin2hex(random_bytes(16));
			switch ($action) {
				case 'delete': unset($db['schedules'][$id]); break;
				case 'pause':
					$s['paused']=true;
					if ($s['running']) $s['result']='Paused';
					$s['running']=false;
					unset($s['queue'],$s['lease']);
					break;
				case 'resume':
					$s['paused']=false;
					$s['next']=self::next($now,$s['zone'],self::days($s),$s['clock']);
					break;
				case 'run':
					if ($s['running'] || $s['paused']) throw new DomainException('Resume or finish this schedule first.');
					if (!self::permitted($db,$s,$now)) throw new DomainException('The maintenance window is closed.');
					self::begin($db,$s,$now);
					break;
				default: throw new DomainException('Unknown schedule action.');
			}
		});
	}

	private static function permitted(array $db, array $schedule, int $now): bool {
		$id = $schedule['window'] ?? null;
		return $id === null || (isset($db['windows'][$id]) && MaintenanceWindows::closing($db['windows'][$id],$now) !== null);
	}

	private static function begin(array &$db,array &$s,int $now): void {
		$s['last']=$now;
		$s['done']=0;
		$targets=self::targets($db);
		$members=isset($targets[$s['target']]) ? ControllerGroups::resolve($db,[$s['target']]) : [];
		$s['queue']=array_values(array_filter($members,static fn(string $id): bool => ($db['nodes'][$id]['role'] ?? '')==='managed'));
		$s['running']=(bool)$s['queue'];
		$s['result']=$s['running']?'Queued':'No managed targets';
		if (!$s['running']) ActivityLog::record($db, 'Schedule run', $s['name'], $s['result']);
	}

	/** One claimed node per step. No vault lock is held during the authenticated remote exchange. */
	public function step(int $now,Closure $execute): bool {
		$claim=$this->vault->transaction(static function(array &$db) use ($now): ?array {
			foreach (array_keys($db['schedules'] ?? []) as $id) {
				$s=&$db['schedules'][$id];
				if ($s['paused']) continue;
				if ($s['next']<=$now) {
					$due=$s['next'];
					$s['next']=self::next($now,$s['zone'],self::days($s),$s['clock']);
					if (!$s['running'] && $now-$due<=900) self::begin($db,$s,$now);
					elseif (!$s['running']) {
						$s['last']=$due;
						$s['done']=0;
						$s['result']='Missed';
						ActivityLog::record($db, 'Schedule run', $s['name'], $s['result']);
					}
				}
				if (!$s['running']) continue;
				if (isset($s['lease'])) {
					if ($s['lease']['until']>$now) continue;
					$s['result']='Interrupted';
					ActivityLog::record($db, 'Schedule run', $s['name'], $s['result']);
					$s['running']=false;
					unset($s['lease'],$s['queue']);
					continue;
				}
				if (!self::permitted($db,$s,$now)) {
					$s['running']=false;
					$s['result']='Window closed';
					unset($s['queue']);
					ActivityLog::record($db,'Schedule run',$s['name'],$s['result']);
					continue;
				}
				$node=array_shift($s['queue']);
				if (($db['nodes'][$node]['role'] ?? '')!=='managed' || !isset(self::targets($db)[$s['target']])
					|| !in_array($node,ControllerGroups::resolve($db,[$s['target']]),true)) {
					$s['running']=false; $s['result']='Target changed';
					ActivityLog::record($db, 'Schedule run', $s['name'], $s['result']);
					unset($s['queue']);
					continue;
				}
				$token=bin2hex(random_bytes(16));
				$s['lease']=['until'=>$now+120,'token'=>$token];
				$s['result']='Running';
				return ['id'=>$id,'node'=>$node,'job'=>$s['job'],'token'=>$token];
			}
			return null;
		});
		if ($claim===null) return false;
		try { $result=$execute($claim['job'],$claim['node']); }
		catch (\RuntimeException|\DomainException|\InvalidArgumentException) { $result='Unavailable'; }
		$this->vault->transaction(static function(array &$db) use ($claim,$result): void {
			$id=$claim['id'];
			if (($db['schedules'][$id]['lease']['token'] ?? null)!==$claim['token']) return;
			$s=&$db['schedules'][$id]; unset($s['lease']);
			$s['done']++;
			$ok=in_array($result,['Collected','Unchanged','In sync'],true);
			$s['running']=$ok && (bool)$s['queue'];
			$s['result']=$s['running']?'Running':($ok?'Completed':$result);
			if (!$s['running']) {
				unset($s['queue']);
				ActivityLog::record($db, 'Schedule run', $s['name'], $ok ? 'Completed' : 'Stopped');
			}
		});
		return true;
	}
}
