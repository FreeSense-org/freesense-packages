<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Fleet;

use Closure;
use DomainException;
use FreeSense\Config\Backup\ConfigurationRestore;
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\PrivateFile;
use FreeSense\Fleet\MonitorAccess;
use FreeSense\Fleet\NodeBackup;
use FreeSense\Fleet\NodeCallback;
use FreeSense\Fleet\PinnedConnection;
use FreeSense\Http\FileAttachment;
use RuntimeException;

/** An encrypted collection of independent, System-restorable configurations. The index is committed after the ciphertext. */
final readonly class BackupArchive {
	public const array DEFAULTS = ['last'=>10, 'daily'=>14, 'weekly'=>8, 'monthly'=>12];
	private const int MAX_BYTES = 536870912;
	private const int MAX_FILES = 2048;

	public function __construct(private ControllerVault $vault, private string $configDir, private ?Closure $fetch = null) {}

	/** Keep the newest per UTC calendar bucket, the latest captures, and operator pins independently for each firewall. */
	public static function retained(array $rows, array $policy, int $now): array {
		$keep = [];
		$counts = $buckets = [];
		$utc = (new \DateTimeImmutable('@'.$now))->setTime(0, 0);
		$cutoffs = ['daily'=>$utc->modify('-'.max(0,$policy['daily']-1).' days')->getTimestamp(),
			'weekly'=>$utc->modify('monday this week')->modify('-'.max(0,$policy['weekly']-1).' weeks')->getTimestamp(),
			'monthly'=>$utc->modify('first day of this month')->modify('-'.max(0,$policy['monthly']-1).' months')->getTimestamp()];
		foreach (array_reverse($rows, true) as $id=>$row) {
			$node = $row['node'];
			$count = $counts[$node] ?? 0;
			$counts[$node] = $count + 1;
			$included = $row['pinned'] || $count < $policy['last'];
			foreach (['daily'=>'Y-m-d','weekly'=>'o-W','monthly'=>'Y-m'] as $period=>$format) {
				$bucket = gmdate($format,$row['time']);
				if ($policy[$period] && $row['time'] >= $cutoffs[$period] && !isset($buckets[$node][$period][$bucket])) {
					$buckets[$node][$period][$bucket] = true;
					$included = true;
				}
			}
			if ($included) $keep[$id] = $row;
		}
		return array_reverse($keep, true);
	}

	private function key(string $id): string {
		$master = $this->vault->read('master.key', 32);
		if ($master === null) throw new RuntimeException('The archive key is unavailable.');
		return sodium_crypto_generichash('Fleet backup '.$id, $master, 32);
	}

	private static function blob(string $id): string {
		if (!preg_match('/\A[a-f0-9]{32}\z/', $id)) throw new RuntimeException('Invalid archive identifier.');
		return 'backup-'.$id.'.bin';
	}

	/** Reclaim discarded or interrupted writes only after the committed index can be reread under its lock. */
	private function clean(): void {
		$this->vault->inspect(function(array $db): void {
			foreach (glob($this->vault->directory.'/backup-*.bin') ?: [] as $path) {
				if (preg_match('/\Abackup-([a-f0-9]{32})\.bin\z/', basename($path), $m) && !isset($db['backups'][$m[1]]) && !unlink($path)) {
					throw new RuntimeException('Could not reclaim archive space.');
				}
			}
		});
	}

	private static function peer(array $db,string $node): array {
		$peer=$db['nodes'][$node] ?? null;
		if (($peer['role'] ?? '')!=='managed') throw new DomainException('Choose an enrolled managed firewall.');
		return ['authority'=>ControllerKeys::callbackAuthority($db['identity']['prefix'],$peer['host']),'fingerprint'=>$peer['fingerprint'],'callback'=>$peer['callback']];
	}

	private function fetchConfig(string $node,array $peer): array {
		return $this->fetch===null
			? PinnedConnection::forPeer($this->configDir,$peer['authority'],$peer['fingerprint'])->nodeRequest($node,'managed','GET',NodeCallback::BACKUP_PATH,$peer['callback'],null)
			: ($this->fetch)($node);
	}

	public function collect(string $node): array {
		$attempt = bin2hex(random_bytes(16));
		$claim = $this->vault->transaction(static function(array &$db) use ($node,$attempt): array {
			$peer = self::peer($db,$node);
			if (($db['backupJobs'][$node]['until'] ?? 0) > time()) throw new DomainException('Collection is in progress for this firewall.');
			$db['backupJobs'][$node] = ['attempt'=>$attempt,'until'=>time()+45];
			return $peer;
		});
		$result = 'Unavailable';
		$xml = null;
		try {
			[$status,$reply] = $this->fetchConfig($node,$claim);
			if ($status === 200 && is_object($reply->data->values ?? null)) $xml = NodeBackup::unpack($reply->data->values,$node);
			elseif ($status === 403) $result = 'Refused';
			elseif ($status === 413) $result = 'Too large';
		} catch (RuntimeException|\InvalidArgumentException|DomainException) {
			// Malformed or unavailable responses never enter the archive or its public history.
		}
		$result = $this->vault->transaction(function(array &$db) use ($node,$claim,$xml,$result,$attempt): string {
			$peer = $db['nodes'][$node] ?? null;
			if (($db['backupJobs'][$node]['attempt'] ?? null) !== $attempt) return 'Unavailable';
			unset($db['backupJobs'][$node]);
			if (($peer['role'] ?? '') !== 'managed' || $peer['fingerprint'] !== $claim['fingerprint'] || $peer['callback'] !== $claim['callback']) return 'Unavailable';
			if (isset($db['backups'])) $db['backups'] = BackupSets::prune($db,$db['backups'],time());
			if ($xml !== null) {
				$id = bin2hex(random_bytes(16));
				$hash = hash('sha256',$xml);
				$rows = $db['backups'] ?? [];
				$prior = null;
				foreach ($rows as $key=>$row) if ($row['node'] === $node) $prior = $key;
				$unchanged = false;
				if ($prior !== null && $rows[$prior]['sha256'] === $hash && ($rows[$prior]['fingerprint'] ?? $claim['fingerprint']) === $claim['fingerprint']) {
					try {
						$unchanged = $this->open($prior,$rows[$prior]) === $xml;
					} catch (RuntimeException) {
						// Store a fresh verified copy when the previous unchanged capture is unavailable.
					}
				}
				if ($unchanged) $result = 'Unchanged';
				else {
					$rows[$id] = ['node'=>$node,'label'=>$peer['label'],'time'=>time(),'bytes'=>strlen($xml),'sha256'=>$hash,'fingerprint'=>$claim['fingerprint'],'pinned'=>false];
					$rows = BackupSets::prune($db,$rows,time());
					if (count($rows) > self::MAX_FILES || array_sum(array_column($rows,'bytes')) > self::MAX_BYTES) $result = 'Archive full';
					else {
						$nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
						PrivateFile::replace($this->vault->directory.'/'.self::blob($id),$nonce.sodium_crypto_secretbox($xml,$nonce,$this->key($id)));
						$db['backups'] = $rows;
						$result = 'Collected';
					}
				}
			}
			$db['backupStatus'][$node] = ['time'=>time(),'result'=>$result];
			ActivityLog::record($db,'Backup collection',$peer['label'],$result,node:$node);
			return $result;
		});
		$this->clean();
		return ['result'=>$result];
	}

	private static function revision(array $db): string {
		return hash('sha256',json_encode([$db['backupPolicy'] ?? self::DEFAULTS,$db['backups'] ?? [],$db['backupSets'] ?? [],BackupSets::targets($db),array_column($db['groups'] ?? [],'members','id')],JSON_THROW_ON_ERROR));
	}

	public function view(): array {
		return $this->vault->inspect(static function(array $db): array {
			$nodes = $rows = [];
			foreach ($db['nodes'] as $id=>$peer) if (($peer['role'] ?? '') === 'managed') {
				$nodes[] = ['node'=>$id,'label'=>$peer['label'],'last'=>$db['backupStatus'][$id] ?? null];
			}
			$latest = [];
			foreach (array_reverse($db['backups'] ?? [],true) as $id=>$row) {
				$deletable = !$row['pinned'] && (!isset($db['nodes'][$row['node']]) || isset($latest[$row['node']]));
				$latest[$row['node']] = true;
				$rows[] = ['filename'=>'config-'.$id.'.xml','node'=>$row['node'],'label'=>$row['label'],'time'=>$row['time'],'bytes'=>$row['bytes'],'pinned'=>$row['pinned'],'deletable'=>$deletable];
			}
			return ['revision'=>self::revision($db),'policy'=>$db['backupPolicy'] ?? self::DEFAULTS,'nodes'=>$nodes,'archives'=>$rows,
				'sets'=>array_values($db['backupSets'] ?? []),'targets'=>BackupSets::targets($db)];
		});
	}

	public function change(string $operation,array $fields): void {
		$this->vault->transaction(static function(array &$db) use ($operation,$fields): void {
			if (!hash_equals(self::revision($db),$fields['revision'])) throw new DomainException('The backup archive changed. Refresh first.');
			if ($operation === 'retention') {
				$db['backupPolicy'] = BackupSets::policy($fields);
			} elseif ($operation === 'saveSet' || $operation === 'deleteSet') {
				BackupSets::change($db,$operation,$fields);
			} elseif ($operation === 'pin' || $operation === 'delete') {
				if (!preg_match('/\Aconfig-([a-f0-9]{32})\.xml\z/',$fields['filename'],$m) || !isset($db['backups'][$m[1]])) throw new DomainException('Choose an archived configuration.');
				if ($operation === 'pin') $db['backups'][$m[1]]['pinned'] = !$db['backups'][$m[1]]['pinned'];
				else {
					$selected = $db['backups'][$m[1]];
					$matching = array_filter($db['backups'],static fn(array $r): bool => $r['node'] === $selected['node']);
					if ($selected['pinned'] || (isset($db['nodes'][$selected['node']]) && array_key_last($matching) === $m[1])) {
						throw new DomainException('Pinned backups and the newest enrolled firewall backup are protected.');
					}
					unset($db['backups'][$m[1]]);
				}
			} else throw new DomainException('Unknown backup action.');
			$db['backups'] = BackupSets::prune($db,$db['backups'] ?? [],time());
		});
		$this->clean();
	}

	private function open(string $id,array $row): string {
		$cipher = $this->vault->read(self::blob($id),$row['bytes']+40);
		if ($cipher === null || strlen($cipher) !== $row['bytes']+40) throw new RuntimeException('Backup content is unavailable.');
		$xml = sodium_crypto_secretbox_open(substr($cipher,24),substr($cipher,0,24),$this->key($id));
		if ($xml === false || !hash_equals($row['sha256'],hash('sha256',$xml))) throw new RuntimeException('Backup verification failed.');
		return $xml;
	}

	/** Compare the verified archived payload against a fresh consented export of its currently enrolled firewall. */
	public function restorePreview(string $filename,string $node): array {
		if (!preg_match('/\Aconfig-([a-f0-9]{32})\.xml\z/',$filename,$match)) throw new DomainException('Choose a retained backup of this firewall.');
		$id=$match[1];
		[$row,$peer,$archive]=$this->vault->inspect(function(array $db) use ($id,$node): array {
			$row=$db['backups'][$id] ?? null;
			if (($row['node'] ?? null)!==$node) throw new DomainException('Choose a retained backup of this firewall.');
			$peer=self::peer($db,$node);
			if (isset($row['fingerprint']) && !hash_equals($row['fingerprint'],$peer['fingerprint'])) throw new DomainException('The enrolled firewall identity changed.');
			return [$row,$peer,$this->open($id,$row)];
		});
		try {
			[$status,$reply]=$this->fetchConfig($node,$peer);
			if ($status!==200 || !is_object($reply->data->values ?? null)) throw new RuntimeException();
			$current=NodeBackup::unpack($reply->data->values,$node);
		} catch (RuntimeException|\InvalidArgumentException|DomainException) {
			throw new DomainException('A current configuration export with node consent is required.');
		}
		$live=ConfigurationDocument::parse($current);
		$candidate=ConfigurationDocument::parse($archive);
		$membership=MonitorAccess::membership($live);
		NodeBackup::requireFull($candidate,$node);
		if ($membership===null || $membership!==MonitorAccess::membership($candidate)) throw new DomainException('The enrolled firewall identity changed.');
		$verifier=(new \DOMXPath($live))->evaluate('string(/freesense/restapi/apitoken[username="fleet-controller"]/hash)');
		if (!preg_match('/\A[a-f0-9]{64}\z/',$verifier)) throw new DomainException('The enrolled firewall identity changed.');
		foreach ([$live,$candidate] as $document) MonitorAccess::requireCredential($document,$membership['id'],$verifier);
		$draft=ConfigurationRestore::merge($live,$candidate,null);
		$changes=BackupComparison::changes($live->saveXML(),$draft->saveXML());
		return $this->vault->inspect(static function(array $db) use($row,$peer,$id,$node,$changes): array {
			if (($db['backups'][$id]['sha256'] ?? null)!==$row['sha256'] || self::peer($db,$node)!==$peer) throw new DomainException('The archive or enrollment changed. Preview again.');
			return ['node'=>$node,'label'=>$db['nodes'][$node]['label'],'collected'=>$row['time'],'checked'=>time(),'changes'=>$changes];
		});
	}

	public function compare(string $first,string $second): array {
		return $this->vault->inspect(function(array $db) use ($first,$second): array {
			$selected = [];
			foreach ([$first,$second] as $filename) {
				if (!preg_match('/\Aconfig-([a-f0-9]{32})\.xml\z/',$filename,$m) || !isset($db['backups'][$m[1]])) {
					throw new \FreeSense\Validation\InvalidField('first','Choose two retained versions of the same firewall.');
				}
				$selected[$m[1]] = $db['backups'][$m[1]];
			}
			if (count($selected) !== 2 || count(array_unique(array_column($selected,'node'))) !== 1) {
				throw new \FreeSense\Validation\InvalidField('second','Choose two retained versions of the same firewall.');
			}
			$xml = [];
			foreach ($selected as $id=>$row) $xml[] = $this->open($id,$row);
			return ['changes'=>BackupComparison::changes($xml[0],$xml[1])];
		});
	}

	public function download(string $filename): ?FileAttachment {
		if (!preg_match('/\Aconfig-([a-f0-9]{32})\.xml\z/',$filename,$m)) return null;
		return $this->vault->inspect(function(array $db) use ($filename,$m): ?FileAttachment {
			$id = $m[1];
			$row = $db['backups'][$id] ?? null;
			if ($row === null) return null;
			$xml = $this->open($id,$row);
			$stream = fopen('php://memory','w+b');
			if (!$stream || fwrite($stream,$xml) !== strlen($xml) || !rewind($stream)) throw new RuntimeException('Could not prepare backup download.');
			return new FileAttachment($filename,strlen($xml),$stream);
		});
	}
}
