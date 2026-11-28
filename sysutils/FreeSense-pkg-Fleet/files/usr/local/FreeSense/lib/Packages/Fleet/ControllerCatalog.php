<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Fleet;

use DomainException;
use FreeSense\Config\PrivateFile;
use FreeSense\Fleet\FactorySeed;
use FreeSense\Validation\TextFormat;
use RuntimeException;

final readonly class ControllerCatalog {
	public function __construct(private ControllerVault $vault) {}

	public static function label(string $label): bool {
		return strlen($label)<=80 && trim($label)!=='' && TextFormat::PrintableLine->accepts($label) && strpbrk($label,'<>')===false;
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

	/** An operator transfers this private file to the installer media as fleet_seed. */
	public function invite(ControllerEndpoint $endpoint, string $fingerprint, string $label, int $hours, string $serial='', string $instance=''): array {
		if (!self::label($label) || $hours<1 || $hours>720 || !preg_match('/\A[a-f0-9]{64}\z/',$fingerprint)) throw new \InvalidArgumentException(
			'Choose a label and an invitation lifetime from 1 to 720 hours.');
		foreach ([$serial,$instance] as $binding) {
			if (strlen($binding)>128 || ($binding!=='' && !TextFormat::PrintableLine->accepts($binding))) throw new \InvalidArgumentException('Invalid Factory binding.');
		}
		return $this->vault->transaction(function (array &$db) use ($endpoint,$fingerprint,$label,$hours,$serial,$instance): array {
			$now=time(); self::expire($db,$now);
			if (count($db['invitations'])>=256 || count($db['nodes'])>=256) throw new RuntimeException('The controller inventory is full.');
			ControllerKeys::ensure($db,$this->vault);
			$id=bin2hex(random_bytes(6));$bearer=rtrim(strtr(base64_encode(random_bytes(32)),'+/','-_'),'=');
			$alphabet='0123456789ABCDEFGHJKMNPQRSTVWXYZ';$data='';
			foreach (str_split(random_bytes(19)) as $byte) $data.=$alphabet[ord($byte)&31];
			$key='FLT-'.$data.$alphabet[ord(hash('sha256',$data,true)[0])>>3];
			$expires=$now+$hours*3600;
			$record=['version'=>1,'mode'=>'unattended','expires'=>$expires,'link'=>'https://'.$endpoint->authority().'/fleet/join#'.$id.'.'.$bearer.'.'.$fingerprint.'.t','key'=>$key];
			$json=json_encode($record,JSON_THROW_ON_ERROR);
			$seed=FactorySeed::parse($json,$now);
			$export='seed-'.bin2hex(random_bytes(16)).'.json';
			$db['invitations'][$id]=['label'=>$label,'expires'=>$expires,'hash'=>hash('sha256',$bearer),'material'=>base64_encode(JoinProof::material($seed,$record,null)),
				'fingerprint'=>$fingerprint,'authority'=>$endpoint->authority(),'peer'=>$endpoint->peer,'serial'=>$serial,'instance'=>$instance,
				'failures'=>0,'state'=>'open','ref'=>bin2hex(random_bytes(16))];
			PrivateFile::replace($this->vault->directory.'/'.$export,$json);
			return ['seed'=>$this->vault->directory.'/'.$export,'expires'=>$expires];
		});
	}

	public function view(bool $operator): array {
		return $this->vault->inspect(static function(array &$db) use($operator): array {
			self::expire($db,time());
			return self::project($db,$operator,time());
		});
	}

	private static function project(array $db, bool $operator, int $now): array {
		$nodes=[];$requests=[];$invitations=[];
		foreach ($db['nodes'] as $node) $nodes[]=['node'=>$node['node'],'label'=>$node['label'],'hostname'=>$node['hostname'],'role'=>'monitor',
			'joined'=>$node['joined'],'management'=>'Transport pending'];
		if ($operator) {
			foreach ($db['invitations'] as $inv) {
				if ($inv['state']==='open' && $inv['expires'] >= $now) $invitations[]=['reference'=>$inv['ref'],'label'=>$inv['label'],'expires'=>$inv['expires']];
			}
			foreach ($db['requests'] as $r) {
				if (!in_array($r['state'],['pending','approved'],true) || ($db['invitations'][$r['invitation']]['state'] ?? '')!=='open') continue;
				$requests[]=['reference'=>$r['ref'],'label'=>$db['invitations'][$r['invitation']]['label'],'hostname'=>$r['hostname'],'created'=>$r['created'],'state'=>$r['state']];
			}
		}
		$public=['nodes'=>$nodes]+($operator?['requests'=>$requests,'invitations'=>$invitations]:[]);
		return $public+['revision'=>hash('sha256',json_encode($public,JSON_THROW_ON_ERROR))];
	}

	public function decision(string $action, string $reference, string $revision, ?string $code): void {
		if (!TextFormat::Identifier128->accepts($reference) || !in_array($action,['approve','reject','withdraw'],true)
			|| ($action==='approve' && (!is_string($code) || !TextFormat::ComparisonCode->accepts($code)))) throw new \InvalidArgumentException(
				'Invalid Fleet approval or request reference.');
		$this->vault->transaction(static function(array &$db) use($action,$reference,$revision,$code): void {
			$now=time();self::expire($db,$now);
			if (!hash_equals(self::project($db,true,$now)['revision'],$revision)) throw new DomainException('Fleet inventory changed. Refresh before deciding.');
			if ($action==='withdraw') {
				foreach ($db['invitations'] as &$inv) {
					if ($inv['ref']!==$reference || $inv['state']!=='open') continue;
					$inv['state']='withdrawn';unset($inv['material'],$inv['challenge']);return;
				}
			} else {
				foreach ($db['requests'] as &$r) {
					if ($r['ref']!==$reference || $r['state']!=='pending' || $db['invitations'][$r['invitation']]['state']!=='open') continue;
					if ($action==='approve' && !hash_equals($r['code'],$code)) throw new \FreeSense\Validation\InvalidField('code','The two approval numbers do not match.');
					$r['state']=$action==='approve'?'approved':'rejected';
					unset($r['code']);return;
				}
			}
			throw new DomainException('This invitation or request is no longer eligible.');
		});
	}
}
