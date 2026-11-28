<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Fleet;

use Closure;
use DOMDocument;
use DOMXPath;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\PrivateFile;
use FreeSense\Fleet\FactorySeed;
use FreeSense\Management\ServerCertificate;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\System\Native\{SystemFacts,SystemInfo};
use FreeSense\System\PrivateServiceState;
use FreeSense\Validation\TextFormat;
use RuntimeException;

final readonly class NodeEnrollment {
	private NodeFiles $files;

	public function __construct(private ConfigurationStore $store, private ?Closure $controller = null,
		private SystemFacts $system = new SystemInfo(), private ?Closure $editor = null) {
		$this->files = new NodeFiles($store->directory);
	}

	/** Edit the configuration. The web page runs inside the configuration transaction and passes its own document through $editor; then the
	 *  step that follows the commit (finish, identity removal) is left for the next call, see settle(). */
	private function edit(callable $change): void {
		if ($this->editor !== null) ($this->editor)($change);
		else $this->store->editDocument($change);
	}

	private function requestTo(FactorySeed $seed, string $method, string $path, #[\SensitiveParameter] string $bearer, #[\SensitiveParameter] ?array $body = null): array {
		return $this->controller === null ? (new PinnedController($seed))->request($method, $path, $bearer, $body)
			: ($this->controller)($seed, $method, $path, $bearer, $body);
	}

	public function request(#[\SensitiveParameter] ?string $typed = null): void {
		(new PrivateServiceState($this->files->directory))->exclusive(function () use ($typed): void {
			if ($this->files->read($this->files->pending) !== null) throw new RuntimeException('A Fleet enrollment is already pending. Resume or cancel it.');
			$doc = $this->store->document();
			$old = $this->files->identity();
			if ($old !== null && ($old['retiring'] ?? false) && MonitorAccess::membership($doc) === null) $this->files->remove($this->files->directory . '/identity.json');
			elseif ($old !== null) throw new RuntimeException('A local Fleet identity already exists.');
			$bytes = $this->files->read($this->files->seed) ?? throw new RuntimeException('No Factory seed is staged.');
			$seed = FactorySeed::parse($bytes, time());
			if ($seed->transport === 'tailscale') throw new RuntimeException('Tailscale enrollment is unavailable.');
			$id = bin2hex(random_bytes(6));
			MonitorAccess::preflight($doc, $id);
			[$lan] = InterfaceBinding::forRole($doc, 'lan')->configuredStaticIpv4();
			$cert = ServerCertificate::forAddress($this->files->directory . '/node-tls', $lan, true);
			$inventory = self::inventory($doc, $this->system);
			$seed->withInvitation(function ($token, $bearer, $record) use ($seed, $typed, $id, $inventory, $bytes, $cert, $lan): void {
				$material = JoinProof::material($seed, $record, $typed);
				$begin = $this->requestTo($seed, 'POST', '/fleet/join/begin', $bearer, ['token_id'=>$token]);
				if (($begin['role'] ?? null) !== 'monitor' || !is_int($begin['time'] ?? null) || abs(time() - $begin['time']) > 300
					|| !is_string($begin['controller_wg_pub'] ?? null) || !TextFormat::Key32->accepts($begin['controller_wg_pub'])
					|| !is_string($begin['challenge'] ?? null) || !TextFormat::Key32->accepts($begin['challenge'])) {
					throw new RuntimeException('Fleet requires a monitor invitation, synchronized clocks and a valid controller challenge.');
				}
				$pair = sodium_crypto_box_keypair();
				$pub = sodium_crypto_box_publickey($pair);
				$nonce = random_bytes(32);
				$challenge = base64_decode($begin['challenge'], true);
				$result = $this->requestTo($seed, 'POST', '/fleet/join/enroll', $bearer, ['token_id'=>$token,'nonce'=>base64_encode($nonce),
					'node_wg_pub'=>base64_encode($pub),'proof'=>JoinProof::exchange($material,$challenge,$nonce,$token,$pub,$seed->fingerprint),'inventory'=>$inventory]);
				if (!is_string($result['enrollment_id'] ?? null) || !preg_match('/\Ae-[a-z0-9]{16,40}\z/',
					$result['enrollment_id'])) throw new RuntimeException('Invalid Fleet enrollment receipt.');
				$this->files->write(['version'=>1,'stage'=>'awaiting approval','digest'=>hash('sha256',$bytes),'id'=>$id,'eid'=>$result['enrollment_id'],
					'started'=>time(),'fingerprint'=>$cert->fingerprint,'lan'=>$lan,'key'=>base64_encode(sodium_crypto_box_secretkey($pair)),
					'material'=>base64_encode($material),'controller_key'=>$begin['controller_wg_pub'],
					'code'=>JoinProof::code($pub,base64_decode($begin['controller_wg_pub'],true),$challenge,$nonce)]);
			});
		});
	}

	private static function inventory(DOMDocument $doc, SystemFacts $system): array {
		$xp = new DOMXPath($doc);
		try {
			$serial = trim($system->kenvOrNull('smbios.system.serial') ?? '');
		} catch (RuntimeException) {
			$serial = '';
		}
		$version = is_file('/etc/version') ? trim((string)file_get_contents('/etc/version', length: 128)) : '';
		$fields = ['serial'=>$serial,'hostname'=>$xp->evaluate('string(/freesense/system/hostname)'),'version'=>$version,
			'instance_id'=>$xp->evaluate('string(/freesense/cloudinit/instance_id)'),'platform'=>php_uname('m')];
		foreach ($fields as $value) {
			if (strlen($value) > 255 || !preg_match('/\A[\x20-\x7e]*\z/', $value)) throw new RuntimeException('Invalid local Fleet inventory.');
		}
		return $fields;
	}

	private function pending(): array {
		return $this->files->journal() ?? throw new RuntimeException('No Fleet enrollment is pending.');
	}

	public function compare(): string {
		return $this->pending()['code'];
	}

	/** Returns true when this call installed the membership into the configuration (the web path then settles on the next call). */
	public function resume(): bool {
		$installed = false;
		(new PrivateServiceState($this->files->directory))->exclusive(function () use (&$installed): void {
			$p = $this->pending();
			$member = MonitorAccess::membership($this->store->document());
			if ($member !== null) {
				$this->recoverCommit($member, $p);
				return;
			}
			$seed = $this->checkedSeed($p, $p['stage'] === 'completing' ? $p['started'] : time());
			$seed->withInvitation(function ($token, $bearer) use ($p, $seed, &$installed): void {
				$reply = $this->requestTo($seed,'GET','/fleet/join/status/' . $p['eid'],$bearer);
				$state = $reply['state'] ?? null;
				if ($state === 'pending') return;
				if ($state !== 'approved' && !($state === 'joined' && $p['stage'] === 'completing')) {
					throw new RuntimeException('Enrollment was declined, withdrawn or completed elsewhere. Cancel the local request.');
				}
				$doc = $this->store->document();
				MonitorAccess::preflight($doc, $p['id']);
				$this->requireLocalCertificate($doc, $p);
				if ($p['stage'] !== 'completing') {
					$p['secret'] = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
					$p['stage'] = 'completing';
					$this->files->write($p);
				}
				$key = 'fsk_' . $p['id'] . '_' . $p['secret'];
				$reply = $this->requestTo($seed,'POST','/fleet/join/complete',$bearer,['enrollment_id'=>$p['eid'],'api_key'=>$key,
					'proof'=>JoinProof::completion(base64_decode($p['material'],true),$p['eid'],$key),'node_cert_sha256'=>$p['fingerprint']]);
				$membership = EnrollmentReply::verify($reply, $p['controller_key']);
				$public = ['node'=>$membership['node'],'controller'=>'https://' . $seed->authority,'role'=>'monitor','transport'=>$seed->transport];
				$hash = hash('sha256', $p['secret']);
				$identity = ['version'=>1,'key_id'=>$p['id'],'verifier'=>$hash,'local_private_key'=>$p['key'],'local_fingerprint'=>$p['fingerprint'],
					'controller_fingerprint'=>$seed->fingerprint,'membership'=>$membership];
				$path = $this->files->directory . '/identity.json';
				$encoded = json_encode($identity, JSON_THROW_ON_ERROR);
				$old = $this->files->read($path);
				if ($old !== null && !hash_equals($old,$encoded)) throw new RuntimeException('The saved Fleet identity differs.');
				if ($old === null) PrivateFile::replace($path,$encoded);
				$this->edit(function (DOMDocument $doc) use ($p,$public,$hash): void {
					$this->requireLocalCertificate($doc, $p);
					MonitorAccess::install($doc,$public,$p['id'],$hash);
				});
				$installed = true;
				if ($this->editor === null) $this->files->finish($p['digest']);
			});
		});
		return $installed;
	}

	private function requireLocalCertificate(DOMDocument $doc, array $p): void {
		[$lan] = InterfaceBinding::forRole($doc, 'lan')->configuredStaticIpv4();
		if ($lan !== $p['lan'] || ServerCertificate::forAddress($this->files->directory . '/node-tls',$lan)->fingerprint !== $p['fingerprint']) {
			throw new RuntimeException('The enrolled node TLS identity or LAN assignment changed.');
		}
	}

	private function checkedSeed(array $p, int $now): FactorySeed {
		$seed = $this->files->read($this->files->seed);
		if ($seed === null || !hash_equals($p['digest'],hash('sha256',$seed))) throw new RuntimeException('The pending Factory seed changed.');
		return FactorySeed::parse($seed,$now);
	}

	private function recoverCommit(array $member, #[\SensitiveParameter] array $p): void {
		$identity = $this->files->identity();
		if ($identity === null || $p['stage'] !== 'completing' || $member['id'] !== $p['id'] || $member['id'] !== $identity['key_id']
			|| $member['public']['node'] !== $identity['membership']['node'] || !hash_equals($identity['verifier'],hash('sha256',$p['secret']))) {
			throw new RuntimeException('The pending Fleet membership conflicts with the installed identity.');
		}
		MonitorAccess::requireCredential($this->store->document(), $member['id'], $identity['verifier']);
		$this->files->finish($p['digest']);
	}

	public function cancel(): void {
		(new PrivateServiceState($this->files->directory))->exclusive(function (): void {
			$p = $this->pending();
			if ($p['stage'] === 'completing' || MonitorAccess::membership($this->store->document()) !== null) throw new RuntimeException('Resume the approved enrollment before leaving.');
			$seed = $this->checkedSeed($p,$p['started']);
			$seed->withInvitation(fn($id,$bearer) => $this->requestTo($seed,'POST','/fleet/join/abort',$bearer,['enrollment_id'=>$p['eid']]));
			$this->files->remove($this->files->pending);
		});
	}

	public function discard(): void {
		(new PrivateServiceState($this->files->directory))->exclusive(function (): void {
			$p = $this->pending();
			if (MonitorAccess::membership($this->store->document()) !== null) throw new RuntimeException('Resume the committed Fleet membership before leaving.');
			$identity = $this->files->identity();
			if ($identity !== null) {
				if ($p['stage'] !== 'completing' || $identity['key_id'] !== $p['id']
					|| !hash_equals($identity['verifier'],hash('sha256',$p['secret']))) throw new RuntimeException('The pending identity belongs to another enrollment.');
				$this->files->remove($this->files->directory . '/identity.json');
			}
			$this->files->finish($p['digest']);
		});
	}

	public function leave(): void {
		(new PrivateServiceState($this->files->directory))->exclusive(function (): void {
			if ($this->files->read($this->files->pending) !== null) throw new RuntimeException('Resume or cancel the pending Fleet request first.');
			$identity = $this->files->identity() ?? throw new RuntimeException('No local Fleet identity exists.');
			$this->edit(function (DOMDocument $doc) use ($identity): void {
				$member = MonitorAccess::membership($doc);
				if ($member === null) return;
				if ($member['id'] !== $identity['key_id'] || $member['public']['node'] !== $identity['membership']['node']) throw new RuntimeException('Fleet identity ownership changed.');
				MonitorAccess::retire($doc,$member['id'],$identity['verifier']);
				// Disable the durable identity before committing the new XML (also covers interrupted leave).
				PrivateFile::replace($this->files->directory . '/identity.json',json_encode([...$identity,'retiring'=>true],JSON_THROW_ON_ERROR));
			});
			if ($this->editor === null) $this->files->remove($this->files->directory . '/identity.json');
		});
	}
}
