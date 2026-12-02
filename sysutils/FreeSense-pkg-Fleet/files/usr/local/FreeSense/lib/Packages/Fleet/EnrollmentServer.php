<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Fleet;

use FreeSense\Fleet\JoinProof;

use FreeSense\Validation\TextFormat;

/** Process authenticated enrollment frames only. Operator decisions have a separate entry point. */
final readonly class EnrollmentServer {
	public function __construct(private ControllerVault $vault, private ControllerEndpoint $endpoint, private string $fingerprint) {}

	private static function error(int $status, string $code): array {
		return [$status,['error'=>['code'=>$code]]];
	}

	public function handle(string $method, string $path, #[\SensitiveParameter] string $authorization, #[\SensitiveParameter] array $body, string $peer, int $now): array {
		if (!in_array($peer, $this->endpoint->peers(), true) || !preg_match('/\ABearer ([A-Za-z0-9_-]{43})\z/',$authorization,$token)) return self::error(401,'unauthorized');
		if (!is_file($this->vault->directory.'/database.bin')) return self::error(401,'unauthorized');
		$status=[];
		$operation=match([$method,$path]) {
			['POST','/fleet/join/begin']=>'begin',['POST','/fleet/join/enroll']=>'enroll',['POST','/fleet/join/complete']=>'complete',['POST','/fleet/join/abort']=>'abort',
			default=>$method==='GET' && preg_match('~\A/fleet/join/status/(e-[a-f0-9]{20})\z~',$path,$status)?'status':null
		};
		if ($operation===null) return self::error(404,'not_found');
		$names=match($operation) {
			'begin'=>['token_id'],'enroll'=>['token_id','nonce','node_wg_pub','proof','inventory'],
			'complete'=>['enrollment_id','api_key','proof','node_cert_sha256'],'abort'=>['enrollment_id'],'status'=>[]
		};
		if (count($body)!==count($names) || array_diff($names,array_keys($body))) return self::error(400,'invalid_request');
		return $this->vault->transaction(function(array &$db) use($operation,$body,$status,$token,$now,$peer): array {
			ControllerCatalog::expire($db,$now);
			$eid=$operation==='status'?$status[1]:($body['enrollment_id'] ?? null);
			$id=$body['token_id'] ?? (is_string($eid)?($db['requests'][$eid]['invitation'] ?? null):null);
			if (!is_string($id) || !preg_match('/\A[a-f0-9]{12}\z/',$id) || !isset($db['invitations'][$id])) return self::error(401,'unauthorized');
			$inv=&$db['invitations'][$id];
			if (!hash_equals($inv['hash'],hash('sha256',$token[1])) || !hash_equals($inv['fingerprint'],$this->fingerprint)
				|| $inv['peer']!==$peer || $inv['authority']!==$this->endpoint->authority()) return self::error(401,'unauthorized');
			if ($eid!==null && (!is_string($eid) || !isset($db['requests'][$eid]))) return self::error(401,'unauthorized');
			$joined=$eid!==null && $db['requests'][$eid]['state']==='joined' && $inv['state']==='used' && in_array($operation,['complete','status'],true);
			if (!$joined && ($inv['expires']<$now || $inv['state']!=='open')) return self::error(410,$inv['state']==='burned'?'invitation_burned':'token_expired');
			if ($operation==='begin') {
				$challenge=base64_encode(random_bytes(32));$inv['challenge']=$challenge;$inv['issued']=$now;
				return [200,['challenge'=>$challenge,'controller_wg_pub'=>$db['identity']['public'],'time'=>$now,'role'=>$inv['role'] ?? 'monitor']];
			}
			if ($operation==='enroll') return $this->enroll($db,$id,$inv,$body,$now);
			$r=&$db['requests'][$eid];
			if ($operation==='status') return [200,['state'=>$r['state']]];
			if ($operation==='abort') {
				if (in_array($r['state'],['pending','approved'],true)) { $r['state']='aborted';unset($r['code']); }
				return [200,['state'=>$r['state']]];
			}
			return $this->complete($db,$inv,$r,$eid,$body,$now);
		});
	}

	private function enroll(array &$db, string $id, array &$inv, #[\SensitiveParameter] array $body,int $now): array {
		if (!isset($inv['challenge']) || $inv['issued']+300<$now) return self::error(409,'no_challenge');
		$challenge=base64_decode($inv['challenge'],true);unset($inv['challenge'],$inv['issued']);
		if (!is_string($body['nonce']) || !is_string($body['node_wg_pub']) || !TextFormat::Key32->accepts($body['nonce'])
			|| !TextFormat::Key32->accepts($body['node_wg_pub']) || !is_string($body['proof'])
				|| !preg_match('/\A[a-f0-9]{64}\z/',$body['proof'])) return self::error(400,'invalid_request');
		$nonce=base64_decode($body['nonce'],true);$public=base64_decode($body['node_wg_pub'],true);
		$proof=JoinProof::exchange(base64_decode($inv['material'],true),$challenge,$nonce,$id,$public,$this->fingerprint,$inv['role'] ?? 'monitor');
		if (!hash_equals($proof,$body['proof'])) {
			if (++$inv['failures']>=5) { $inv['state']='burned';unset($inv['material']);return self::error(410,'invitation_burned'); }
			return self::error(403,'bad_proof');
		}
		$inventory=$body['inventory'] instanceof \stdClass?get_object_vars($body['inventory']):$body['inventory'];
		if (!is_array($inventory) || count($inventory)>12) return self::error(400,'invalid_inventory');
		foreach (['hostname','serial','instance_id'] as $name) {
			$value=$inventory[$name] ?? '';
			if (!is_string($value) || strlen($value)>255 || !preg_match('/\A[\x20-\x7e]*\z/',$value)) return self::error(400,'invalid_inventory');
		}
		if (($inv['serial']!=='' || $inv['instance']!=='') && !($inv['serial']!=='' && $inv['serial']===($inventory['serial'] ?? ''))
			&& !($inv['instance']!=='' && $inv['instance']===($inventory['instance_id'] ?? ''))) return self::error(403,'binding_mismatch');
		if (count($db['requests'])>=512) return self::error(503,'capacity');
		foreach ($db['requests'] as $r) {
			if ($r['invitation']===$id && in_array($r['state'],['pending','approved'],true)) return self::error(409,'request_pending');
		}
		$eid='e-'.bin2hex(random_bytes(10));
		$db['requests'][$eid]=['ref'=>bin2hex(random_bytes(16)),'invitation'=>$id,'role'=>$inv['role'] ?? 'monitor','state'=>(($inv['automatic'] ?? false) && ($inv['role'] ?? 'monitor') === 'monitor') ? 'approved' : 'pending','public'=>$body['node_wg_pub'],
			'hostname'=>$inventory['hostname'] ?? '','created'=>$now,'code'=>JoinProof::code($public,base64_decode($db['identity']['public'],true),$challenge,$nonce)];
		return [200,['enrollment_id'=>$eid]];
	}

	private function complete(array &$db,array &$inv,array &$r,string $eid,#[\SensitiveParameter] array $body,int $now): array {
		$key=$body['api_key'];
		if (!is_string($key) || !preg_match('/\Afsk_[a-f0-9]{12}_[A-Za-z0-9_-]{43}\z/',$key)
			|| !is_string($body['proof']) || !preg_match('/\A[a-f0-9]{64}\z/',$body['proof'])
			|| !is_string($body['node_cert_sha256']) || !preg_match('/\A[a-f0-9]{64}\z/',$body['node_cert_sha256'])) return self::error(400,'invalid_request');
		if ($r['state']==='joined') {
			$node=$db['nodes'][$r['node']] ?? null;
			if ($node===null || !hash_equals($node['callback'],$key) || !hash_equals($node['completion'],$body['proof'])
				|| !hash_equals($node['fingerprint'],$body['node_cert_sha256'])) return self::error(403,'bad_proof');
		} else {
			if ($r['state']!=='approved') return self::error(409,'not_approved');
			if (!hash_equals(JoinProof::completion(base64_decode($inv['material'],true),$eid,$key),$body['proof'])) return self::error(403,'bad_proof');
			if (count($db['nodes'])>=256 || $db['next']>65535) return self::error(503,'capacity');
			if ($r['public'] === $db['identity']['public'] || in_array($r['public'], array_column($db['nodes'], 'public'), true)
				|| base64_decode($r['public'], true) === str_repeat("\0", 32)) return self::error(409,'identity_conflict');
			$nodeId='node-'.bin2hex(random_bytes(8));
			$node=['node'=>$nodeId,'label'=>$inv['label'],'role'=>$r['role'] ?? 'monitor','hostname'=>$r['hostname'],'joined'=>$now,'host'=>$db['next']++,
				'completion'=>$body['proof'],'callback'=>$key,'fingerprint'=>$body['node_cert_sha256'],'public'=>$r['public']];
			$db['nodes'][$nodeId]=$node;$r['node']=$nodeId;$r['state']='joined';$inv['state']='used';
			unset($inv['material'],$inv['challenge'],$r['code']);
		}
		$keys=$db['identity'];
		return [200,['role'=>$node['role'] ?? 'monitor','method'=>'wireguard','node_id'=>$node['node'],'signing_key'=>$keys['signing'],'hostname'=>'','domain'=>'',
			'overlay_address'=>ControllerKeys::host($keys['prefix'],$node['host']),'peers'=>[['public_key'=>$keys['public'],'endpoint'=>$this->endpoint->address.':'.$this->endpoint->tunnelPort,
				'allowed_ips'=>[ControllerKeys::host($keys['prefix'],1).'/128']]]]];
	}
}
