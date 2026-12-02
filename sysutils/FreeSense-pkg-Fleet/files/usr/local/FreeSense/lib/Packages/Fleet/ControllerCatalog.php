<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Fleet;

use FreeSense\Fleet\JoinProof;

use DomainException;
use FreeSense\Fleet\FactorySeed;
use FreeSense\Validation\TextFormat;
use RuntimeException;

final readonly class ControllerCatalog {
	public function __construct(private ControllerVault $vault) {}

	public static function label(string $label): bool {
		return strlen($label)<=80 && trim($label)!=='' && TextFormat::PrintableLine->accepts($label) && strpbrk($label,'<>')===false;
	}

	/** Withdraw one open invitation under its controller vault lock. */
	public static function withdrawOpenInvitation(array &$db,array &$invitation): void {
		if ($invitation['state'] !== 'open') throw new DomainException('This invitation or request is no longer eligible.');
		$invitation['state'] = 'withdrawn';
		unset($invitation['material'],$invitation['challenge']);
		ActivityLog::record($db,'Invitation withdrawn',$invitation['label']);
	}

	public static function expire(array &$db, int $now): void {
		foreach ($db['requests'] as $key=>$r) {
			$invite=$db['invitations'][$r['invitation']] ?? null;
			if ($invite===null || ($r['state']!=='joined' && ($now>$r['created']+3600 || $now>$invite['expires']))) unset($db['requests'][$key]);
		}
		foreach ($db['invitations'] as $key=>$invite) {
			if ($now > $invite['expires']+86400) {
				unset($db['invitations'][$key]);
				foreach ($db['requests'] as $eid=>$row) if ($row['invitation']===$key) unset($db['requests'][$eid]);
			}
		}
	}

	/** Bind the operator's form to the listener and to the last browser-issued invitation. */
	public static function factoryRevision(?ControllerEndpoint $endpoint, array $db): string {
		return hash('sha256', json_encode([$endpoint, $db['factoryGeneration'] ?? null], JSON_THROW_ON_ERROR));
	}

	/** An operator transfers this private file to the installer media as fleet_seed. */
	public function invite(ControllerEndpoint $endpoint, string $fingerprint, string $label, int $hours, string $serial='', string $instance='', string $mode='unattended', bool $automatic=false, ?string $client=null, string $role='monitor', bool $webExport=false, ?string $expectedRevision=null): array {
		$row = self::device($endpoint,$label,$hours,$serial,$instance,$mode,$automatic,$client,$role);
		return $this->issueDevices($endpoint,$fingerprint,[$row],$webExport,$expectedRevision,null)[0];
	}

	private static function device(ControllerEndpoint $endpoint,string $label,int $hours,string $serial,string $instance,string $mode,bool $automatic,?string $client,string $role): array {
		if (!self::label($label) || $hours<1 || $hours>720) throw new \InvalidArgumentException(
			'Choose a label and an invitation lifetime from 1 to 720 hours.');
		foreach ([$serial,$instance] as $binding) {
			if (strlen($binding)>128 || ($binding!=='' && !TextFormat::PrintableLine->accepts($binding))) throw new \InvalidArgumentException('Invalid Factory binding.');
		}
		if (!in_array($role,['monitor','managed'],true) || ($automatic && $role === 'managed')) throw new \InvalidArgumentException('Managed access requires separate local and controller approval.');
		$peers = $endpoint->peers();
		if ($client === null && count($peers) === 1) $client = $peers[0];
		if (!in_array($client, $peers, true)) throw new \InvalidArgumentException('Choose one of the approved LAN peers for the invitation.');
		if ($automatic && ($mode !== 'unattended' || ($serial === '' && $instance === ''))) {
			throw new \InvalidArgumentException('Automatic enrollment requires an unattended invitation bound to a serial or instance.');
		}
		if (!in_array($mode,['attended','pin','unattended'],true)) throw new \InvalidArgumentException('Choose a Factory enrollment mode.');
		return compact('label','hours','serial','instance','mode','automatic','client','role');
	}

	/** Preview and issue share device validation. The batch has one common role, lifetime and enrollment mode. */
	public static function batchRows(ControllerEndpoint $endpoint, array $fields): array {
		if (!self::label($fields['batch'])) throw new \InvalidArgumentException('Enter a batch name.');
		$csv = $fields['devices'];
		if (strlen($csv)>8192) throw new \InvalidArgumentException('Enter up to 16 device rows.');
		if (str_starts_with($csv,"\xEF\xBB\xBF")) $csv=substr($csv,3);
		$lines = explode("\n",str_replace("\r\n","\n",rtrim($csv,"\r\n")));
		if (array_shift($lines) !== 'label,peer,serial,instance' || count($lines)<1 || count($lines)>16) {
			throw new \InvalidArgumentException('Use the CSV header label,peer,serial,instance and enter 1 to 16 devices.');
		}
		$rows = []; $seen = [];
		$column = '(?:"(?:[^"\x00-\x1f]|"")*"|[^,"\x00-\x1f]*)';
		foreach ($lines as $index=>$line) {
			if (!preg_match('~\A'.$column.'(?:,'.$column.'){3}\z~u',$line)) throw new \InvalidArgumentException('Invalid CSV device row '.($index+2).'.');
			[$label,$client,$serial,$instance] = array_map(trim(...),str_getcsv($line,',','"',''));
			foreach (['label'=>$label,'serial'=>$serial,'instance'=>$instance] as $key=>$value) {
				if ($value==='') continue;
				$normalized = $key==='label' ? strtolower($value) : $value;
				if (isset($seen[$key][$normalized])) throw new \InvalidArgumentException('Duplicate device name or binding on row '.($index+2).'.');
				$seen[$key][$normalized]=true;
			}
			$automatic = $fields['mode']==='automatic';
			$rows[] = self::device($endpoint,$label,$fields['hours'],$serial,$instance,$automatic?'unattended':$fields['mode'],$automatic,$client,$fields['role']);
		}
		return $rows;
	}

	public function batch(ControllerEndpoint $endpoint, string $fingerprint, array $fields): int {
		$rows = self::batchRows($endpoint,$fields);
		$this->issueDevices($endpoint,$fingerprint,$rows,true,$fields['revision'],$fields['batch']);
		return count($rows);
	}

	private function issueDevices(ControllerEndpoint $endpoint,string $fingerprint,array $rows,bool $webExport,?string $expectedRevision,?string $batch): array {
		if (!preg_match('/\A[a-f0-9]{64}\z/',$fingerprint)) throw new \InvalidArgumentException('Invalid Fleet controller fingerprint.');
		try {
			return $this->vault->transaction(function(array &$db) use ($endpoint,$fingerprint,$rows,$webExport,$expectedRevision,$batch): array {
				if ($expectedRevision !== null && !hash_equals(self::factoryRevision($endpoint,$db),$expectedRevision)) {
					throw new DomainException('The listener or Factory invitations changed. Refresh before creating another invitation.');
				}
				$now=time(); FactoryExport::prune($this->vault,$db,$now); self::expire($db,$now);
				if (count($db['invitations'])+count($rows)>256 || count($db['nodes'])>=256) throw new RuntimeException('The controller inventory is full.');
				ControllerKeys::ensure($db,$this->vault);
				$files = [];
				$batchId = $batch === null ? null : bin2hex(random_bytes(16));
				foreach ($rows as $row) $files[] = $this->issue($db,$endpoint,$fingerprint,$row,$webExport,$batch,$batchId,$now);
				if ($webExport) $db['factoryGeneration'] = bin2hex(random_bytes(16));
				if ($batch !== null) ActivityLog::record($db,'Factory batch issued',$batch);
				return $files;
			});
		} catch (\Throwable $error) {
			// A failed transaction authorizes zero partial exports. Re-read the committed vault before collecting orphan files.
			if ($webExport) $this->vault->inspect(fn(array $committed) => FactoryExport::prune($this->vault,$committed,time()));
			throw $error;
		}
	}

	private function issue(array &$db,ControllerEndpoint $endpoint,string $fingerprint,array $row,bool $webExport,?string $batch,?string $batchId,int $now): array {
		['label'=>$label,'hours'=>$hours,'serial'=>$serial,'instance'=>$instance,'mode'=>$mode,'automatic'=>$automatic,'client'=>$client,'role'=>$role]=$row;
		do { $id=bin2hex(random_bytes(6)); } while (isset($db['invitations'][$id]));
		$bearer=rtrim(strtr(base64_encode(random_bytes(32)),'+/','-_'),'=');
		$alphabet='0123456789ABCDEFGHJKMNPQRSTVWXYZ';$data='';
		foreach (str_split(random_bytes(19)) as $byte) $data.=$alphabet[ord($byte)&31];
		$key='FLT-'.$data.$alphabet[ord(hash('sha256',$data,true)[0])>>3];
		$expires=$now+$hours*3600;
		$record=['version'=>1,'mode'=>'unattended','expires'=>$expires,'link'=>'https://'.$endpoint->authority().'/fleet/join#'.$id.'.'.$bearer.'.'.$fingerprint.'.t','key'=>$key];
		if ($role === 'managed') $record['role'] = $role;
		$json=json_encode($record,JSON_THROW_ON_ERROR);
		$seed=FactorySeed::parse($json,$now);
		$export=$this->vault->directory.($webExport?'/web-factory-':'/factory-').bin2hex(random_bytes(16));
		$db['invitations'][$id]=['label'=>$label,'expires'=>$expires,'hash'=>hash('sha256',$bearer),'material'=>base64_encode(JoinProof::material($seed,$record,null)),
			'fingerprint'=>$fingerprint,'authority'=>$endpoint->authority(),'peer'=>$client,'serial'=>$serial,'instance'=>$instance,
			'automatic'=>$automatic,'role'=>$role,'failures'=>0,'state'=>'open','ref'=>bin2hex(random_bytes(16))];
		if ($batch !== null) $db['invitations'][$id] += ['batch'=>$batch,'batchId'=>$batchId];
		if ($webExport) {
			$db['invitations'][$id]['export'] = basename($export);
			$db['invitations'][$id]['mode'] = $automatic ? 'automatic' : $mode;
		}
		if ($automatic) $record['auto_join'] = true;
		return FactoryExport::write($export, $record, $mode) + ['expires'=>$expires];
	}

	public function view(bool $operator): array {
		return $this->vault->inspect(static function(array &$db) use($operator): array {
			self::expire($db,time());
			return self::project($db,$operator,time());
		});
	}

	private static function project(array $db, bool $operator, int $now): array {
		$nodes=[];$requests=[];$invitations=[];
		foreach ($db['nodes'] as $node) {
			$groups = array_filter($db['groups'] ?? [], static fn(array $group): bool => in_array($node['node'],$group['members'],true));
			$health = \FreeSense\Fleet\NodeHealth::sample($node['observation']['health'] ?? [], $now);
			if ($health !== null) unset($health['carp']);
			$nodes[]=['node'=>$node['node'],'label'=>$node['label'],'hostname'=>$node['observation']['hostname'] ?? $node['hostname'],
				'role'=>$node['role'] ?? 'monitor','groups'=>array_values(array_column($groups,'name')),
				'joined'=>$node['joined'],'management'=>ControllerPolling::management($node,$now),'lastPoll'=>$node['lastPoll'] ?? null,
				'changePause'=>$node['observation']['changePause'] ?? null,
				'health'=>$health,
				'pulse'=>$node['pulse'] ?? [],'lastPath'=>$node['lastPath'] ?? null,
				'lastSeen'=>$node['lastSeen'] ?? null,'version'=>$node['observation']['version'] ?? ''];
		}
		if ($operator) {
			foreach ($db['invitations'] as $inv) {
				if ($inv['state']==='open' && $inv['expires'] >= $now) $invitations[]=['reference'=>$inv['ref'],'label'=>$inv['label'],'role'=>$inv['role'] ?? 'monitor','expires'=>$inv['expires']];
			}
			foreach ($db['requests'] as $r) {
				if (!in_array($r['state'],['pending','approved'],true) || ($db['invitations'][$r['invitation']]['state'] ?? '')!=='open') continue;
				$requests[]=['reference'=>$r['ref'],'label'=>$db['invitations'][$r['invitation']]['label'],'hostname'=>$r['hostname'],'role'=>$r['role'] ?? 'monitor','created'=>$r['created'],'state'=>$r['state']];
			}
		}
		$public=['nodes'=>$nodes]+($operator?['requests'=>$requests,'invitations'=>$invitations]:[]);
		// Background observations must not invalidate an unrelated operator's comparison and approval.
		$revision = [array_keys($db['nodes']), $requests, $invitations];
		return $public+($operator ? ControllerAlerts::settings($db) : [])+['revision'=>hash('sha256',json_encode($revision,JSON_THROW_ON_ERROR))];
	}

	/** Retire the callback, overlay authorization and targets under the same inventory lock. */
	public function retire(string $node, string $revision, \Closure $revoke): void {
		$this->vault->transaction(static function (array &$db) use ($node, $revision, $revoke): void {
			if (!isset($db['nodes'][$node]) || !hash_equals(self::project($db,true,time())['revision'], $revision)) {
				throw new DomainException('Fleet inventory changed. Refresh before removing a firewall.');
			}
			if (($db['nodes'][$node]['userPending']['until'] ?? 0) > time()) throw new DomainException('An account operation is in progress. Retry after it completes.');
			if (max($db['dnsSync'][$node]['busyUntil'] ?? 0,$db['timeSync'][$node]['busyUntil'] ?? 0) > time()) {
				throw new DomainException('A template operation is in progress. Retry after it completes.');
			}
			foreach ($db['groups'] ?? [] as $id=>$group) {
				if (isset($db['userGroupRuns'][$id]) && in_array($node,$group['members'],true)) GroupUserReview::clear($db,(int)$id);
			}
			$revoke($db['nodes'][$node], $db['identity']['prefix']);
			ActivityLog::record($db, 'Firewall removed', $db['nodes'][$node]['label'],node:$node);
			unset($db['nodes'][$node], $db['dnsSync'][$node], $db['timeSync'][$node], $db['backupStatus'][$node], $db['backupJobs'][$node]);
			foreach ($db['haPairs'] ?? [] as $id=>$members) {
				if (in_array($node, $members, true)) unset($db['haPairs'][$id]);
			}
			foreach ($db['policies'] ?? [] as $id=>$policy) {
				$db['policies'][$id]['targets'] = array_values(array_diff($policy['targets'], ['n:'.$node]));
			}
			foreach ($db['policyExceptions'] ?? [] as $id=>$exception) {
				if ($exception['node'] === $node) unset($db['policyExceptions'][$id]);
			}
			foreach ($db['schedules'] ?? [] as $id=>$schedule) {
				if ($schedule['target']==='n:'.$node) {
					$db['schedules'][$id]['paused']=true;
					$db['schedules'][$id]['running']=false;
					$db['schedules'][$id]['result']='Target removed';
					$db['schedules'][$id]['revision']=bin2hex(random_bytes(16));
					unset($db['schedules'][$id]['queue'],$db['schedules'][$id]['lease']);
				}
			}
			foreach ($db['groups'] ?? [] as $id=>$group) {
				$db['groups'][$id]['members'] = array_values(array_diff($group['members'], [$node]));
			}
			foreach ($db['backupSets'] ?? [] as $id=>$set) {
				$db['backupSets'][$id]['targets'] = array_values(array_diff($set['targets'],['n:'.$node]));
			}
			foreach (TemplateDomain::cases() as $domain) {
				foreach ($db[$domain->value.'Templates'] ?? [] as $id=>$template) {
					$db[$domain->value.'Templates'][$id]['targets'] = array_values(array_diff($template['targets'], ['n:'.$node]));
					unset($db[$domain->value.'Claims'][$id][$node]);
				}
			}
			foreach ($db['requests'] as $id=>$request) {
				if (($request['node'] ?? null) === $node) unset($db['invitations'][$request['invitation']], $db['requests'][$id]);
			}
		});
	}

	public function decision(string $action, string $reference, string $revision, ?string $code): void {
		if (!TextFormat::Identifier128->accepts($reference) || !in_array($action,['approve','approveManaged','reject','withdraw'],true)
			|| (in_array($action,['approve','approveManaged'],true) && (!is_string($code) || !TextFormat::ComparisonCode->accepts($code)))) throw new \InvalidArgumentException(
				'Invalid Fleet approval or request reference.');
		$this->vault->transaction(static function(array &$db) use($action,$reference,$revision,$code): void {
			$now=time();self::expire($db,$now);
			if (!hash_equals(self::project($db,true,$now)['revision'],$revision)) throw new DomainException('Fleet inventory changed. Refresh before deciding.');
			if ($action==='withdraw') {
				foreach ($db['invitations'] as &$inv) {
					if ($inv['ref']!==$reference || $inv['state']!=='open') continue;
					self::withdrawOpenInvitation($db,$inv);
					return;
				}
			} else {
				foreach ($db['requests'] as &$r) {
					if ($r['ref']!==$reference || $r['state']!=='pending' || $db['invitations'][$r['invitation']]['state']!=='open') continue;
					$approve = in_array($action,['approve','approveManaged'],true);
					if ($approve && ($action === 'approveManaged') !== (($r['role'] ?? 'monitor') === 'managed')) throw new DomainException('The reviewed Fleet role differs.');
					if ($approve && !hash_equals($r['code'],$code)) throw new \FreeSense\Validation\InvalidField('code','The two approval numbers do not match.');
					$r['state']=$approve?'approved':'rejected';
					unset($r['code']);
					ActivityLog::record($db, match ($action) {
						'approve' => 'Monitor approved', 'approveManaged' => 'Managed access approved', 'reject' => 'Enrollment rejected'
					}, $db['invitations'][$r['invitation']]['label']);
					return;
				}
			}
			throw new DomainException('This invitation or request is no longer eligible.');
		});
	}
}
