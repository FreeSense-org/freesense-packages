<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Fleet;

use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\PrivateFile;
use FreeSense\Fleet\{OverlayDevice, OverlayPlan};
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Firewall\Activation\PolicyActivation;
use FreeSense\Management\ServerCertificate;
use FreeSense\Management\TransportSockets;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\System\Native\{NetworkFacts,SystemInfo};
use FreeSense\System\PrivateServiceState;
use FreeSense\System\SupervisedDaemon;
use RuntimeException;

final readonly class ControllerTransport {
	private PrivateServiceState $state;
	private SupervisedDaemon $front;
	private SupervisedDaemon $backend;
	private TransportSockets $sockets;
	private string $configuration;

	public static function forStore(ConfigurationStore $store): self {
		return new self($store,getenv('FREESENSE_FLEET_RUN') ?: '/var/run/freesense-fleet-controller',dirname(__DIR__,4));
	}

	public static function observation(ConfigurationStore $store, ?ControllerEndpoint $ep):string {
		if (!is_dir(getenv('FREESENSE_FLEET_RUN') ?: '/var/run/freesense-fleet-controller')) return 'Stopped';
		if (PHP_OS!=='FreeBSD') return 'Unavailable';
		try {
			$service=self::forStore($store);
			if ($ep===null || !$service->ready($ep)) return 'Stopped';
			PolicyActivation::forStore($store)->withActive(function($doc,$active) use($ep):void {
				$current=ControllerEndpoint::read($doc);
				if ($current===null || $current!=$ep) throw new RuntimeException('Fleet listener configuration changed.');
				$ep->requirePermit($active,(new SnapshotCollector())->collect()->devices);
			});
			return 'Listening';
		} catch (\Throwable) { return 'Unavailable'; }
	}

	public function __construct(private ConfigurationStore $store, private string $run='/var/run/freesense-fleet-controller',
		string $prefix='/usr/local', ?string $nginx=null, private NetworkFacts $network=new SystemInfo()) {
		if (!is_dir($run) && @mkdir($run,0755) && !chmod($run,0755)) throw new RuntimeException('Cannot create controller transport state.');
		if (realpath($run)!==$run || !is_dir($run) || fileowner($run)!==0 || (fileperms($run)&07777)!==0755) throw new RuntimeException('Invalid Fleet transport directory.');
		$this->state=new PrivateServiceState($run.'/control');
		$this->sockets=new TransportSockets($run,$network);
		$this->configuration=$this->state->directory.'/nginx.conf';
		$nginx??=$prefix.'/sbin/nginx';
		$args=['-e','/dev/null','-c',$this->configuration];
		$this->front=new SupervisedDaemon(new PrivateServiceState($run.'/control/front'),$nginx,$args,processTitle:'nginx: master process '.$nginx.' '.implode(' ',$args));
		$this->backend=new SupervisedDaemon(new PrivateServiceState($run.'/control/backend'),realpath(PHP_BINARY),[$prefix.'/libexec/freesense-fleet-enrollment',$store->directory,$run]);
	}

	private static function armedFile(ConfigurationStore $store): string {
		return (new ControllerVault($store->directory))->directory . '/armed-controller';
	}

	public static function needsWatch(ConfigurationStore $store): bool {
		$run = getenv('FREESENSE_FLEET_RUN') ?: '/var/run/freesense-fleet-controller';
		return is_file(self::armedFile($store)) || is_file($run . '/control/active.json');
	}

	private static function binding(ControllerEndpoint $ep): string {
		return hash('sha256',json_encode([$ep->device,$ep->address,$ep->prefix,$ep->peers(),$ep->port,$ep->overlay,$ep->tunnelPort],JSON_THROW_ON_ERROR));
	}

	public static function isArmed(ConfigurationStore $store, ?ControllerEndpoint $endpoint): bool {
		$receipt = PrivateFile::read(self::armedFile($store),64);
		return $endpoint !== null && $receipt !== null && hash_equals($receipt,self::binding($endpoint));
	}

	/** Explicit operator apply is the only operation that arms a new desired binding. */
	public function start(ControllerEndpoint $endpoint, SavedCandidate $active): void {
		$this->state->exclusive(function () use ($endpoint,$active): void {
			try {
				$this->startOwned($endpoint,$active);
				PrivateFile::replace(self::armedFile($this->store),self::binding($endpoint));
			} catch (\Throwable $failure) {
				$this->stopOwned();
				throw $failure;
			}
		});
	}

	/** Cold boot and cron recover verified state only while both the operator receipt and current policy agree. */
	public function watch(): bool {
		return $this->store->withLockedDocument(function ($doc): bool {
			return $this->state->exclusive(function () use ($doc): bool {
				try {
					$ep = ControllerEndpoint::read($doc);
					if (!self::isArmed($this->store,$ep)) {
						$this->stopOwned();
						return false;
					}
					$active = PolicyActivation::forStore($this->store)->activeForLockedDocument($doc);
					$this->startOwned($ep,$active);
					return true;
				} catch (\Throwable $failure) {
					$this->stopOwned();
					throw $failure;
				}
			});
		});
	}

	private function startOwned(ControllerEndpoint $endpoint, SavedCandidate $active): void {
		$endpoint->requirePermit($active,(new SnapshotCollector())->collect()->devices);
		$vault=new ControllerVault($this->store->directory);
		new PrivateServiceState($vault->directory);
		$tls=ServerCertificate::forAddress($vault->directory.'/tls',$endpoint->address,true);
		$record=$this->runRecord();
		if ($record!==null && $record['authority']===$endpoint->authority() && $record['peer']===$endpoint->peer && $this->overlayMatches($endpoint,$record)
			&& $record['fingerprint']===$tls->fingerprint && $this->ready($endpoint)
			&& is_file($this->configuration) && file_get_contents($this->configuration)===ControllerHttp::nginx($endpoint,$tls,$this->run,$record['channel'])) {
			$this->reconcileOverlay($endpoint, $vault);
			return;
		}
		$this->stopOwned();
		$channel=bin2hex(random_bytes(32));
		PrivateFile::replace($this->configuration,ControllerHttp::nginx($endpoint,$tls,$this->run,$channel));
		PrivateFile::replace($this->state->directory.'/active.json',
			json_encode(['authority'=>$endpoint->authority(),'peer'=>$endpoint->peer,'overlay'=>$endpoint->overlay,'tunnelPort'=>$endpoint->tunnelPort,
				'channel'=>$channel,'fingerprint'=>$tls->fingerprint],
			JSON_THROW_ON_ERROR));
		$this->backend->start(fn(int $pid):bool=>$this->sockets->ready('enroll.sock',$pid,'www'));
		$this->front->start(fn(int $pid):bool=>$this->frontReady($pid,$endpoint));
		$this->reconcileOverlay($endpoint, $vault);
	}

	private function runRecord(): ?array {
		$path=$this->state->directory.'/active.json';
		if (!is_file($path)) return null;
		$s=lstat($path);
		if (!$s || $s['mode']!==0100600 || $s['uid']!==0 || $s['nlink']!==1 || $s['size']>8192) throw new RuntimeException('Invalid controller transport identity.');
		$r=json_decode(file_get_contents($path),true,4,JSON_THROW_ON_ERROR);
		if (!is_array($r) || !preg_match('/\A[a-f0-9]{64}\z/',$r['channel'] ?? '')
			|| !preg_match('/\A[a-f0-9]{64}\z/',$r['fingerprint'] ?? '')) throw new RuntimeException('Invalid private controller channel.');
		return $r;
	}

	private function frontReady(int $pid,ControllerEndpoint $ep):bool {
		try {
			$bound=[];
			foreach (['inet','inet6'] as $kind) {
				foreach ($this->network->sockets($kind) as $socket) {
					if ($socket['pid']!==$pid || $socket['listening']!==true || !str_starts_with($socket['proto'],'tcp')) continue;
					$address=$socket['local']['address'];
					$bound[]=[$socket['proto'],($address==='' ? '*' : ($kind==='inet6' ? "[$address]" : $address)).':'.$socket['local']['port']];
				}
			}
		} catch (RuntimeException) { return false; }
		return $bound===[['tcp4',$ep->authority()]];
	}

	private function ready(ControllerEndpoint $ep):bool {
		$front=$this->front->pid();$back=$this->backend->pid();
		return $front!==null && $back!==null && $this->sockets->ready('enroll.sock',$back,'www') && $this->frontReady($front,$ep);
	}

	private function overlayMatches(ControllerEndpoint $ep, array $record): bool {
		return $ep->overlay === ($record['overlay'] ?? false)
			&& $ep->tunnelPort === ($record['tunnelPort'] ?? OverlayPlan::DEFAULT_PORT);
	}

	public function permitsPolling(ControllerEndpoint $ep, \FreeSense\Firewall\Activation\SavedCandidate $active): bool {
		$record = $this->runRecord();
		if (!$ep->overlay || $record === null || !$this->overlayMatches($ep,$record) || $record['authority'] !== $ep->authority()
			|| $record['peer'] !== $ep->peer || !$this->ready($ep)) return false;
		$ep->requirePermit($active,(new SnapshotCollector())->collect()->devices);
		return true;
	}

	private function stopOwned():void {
		$this->front->stop();$this->backend->stop();
		$this->sockets->remove('enroll.sock','www');
		$path=$this->state->directory.'/active.json';
		if ($this->runRecord()!==null && !unlink($path)) throw new RuntimeException('Could not retire controller transport state.');
		self::stopOverlay();
	}

	private static function stopOverlay(): void {
		if (!PrivateServiceState::absent('/var/run/freesense-' . OverlayPlan::CONTROLLER)) {
			(new OverlayDevice(OverlayPlan::CONTROLLER))->stop();
		}
	}

	private function reconcileOverlay(ControllerEndpoint $endpoint, ControllerVault $vault): void {
		if (!$endpoint->overlay) {
			self::stopOverlay();
			return;
		}
		$vault->inspect(static function (array $db) use ($endpoint): void {
			if (!$db['nodes']) {
				self::stopOverlay();
				return;
			}
			(new OverlayDevice(OverlayPlan::CONTROLLER))->apply(OverlayPlan::controller($db, $endpoint->tunnelPort));
		});
	}

	public function stop(bool $disarm = true): void {
		$this->state->exclusive(function () use ($disarm): void {
			$path = self::armedFile($this->store);
			if ($disarm && PrivateFile::read($path,64) !== null) {
				// Commit the withdrawal to disk before unlinking so a power loss cannot restore approval.
				PrivateFile::replace($path,'');
				if (!unlink($path)) throw new RuntimeException('Cannot retire the withdrawn controller approval.');
			}
			$this->stopOwned();
		});
	}

	public function serve():void {
		$record=$this->runRecord() ?? throw new RuntimeException('No controller transport is armed.');
		$path=$this->run.'/enroll.sock';
		if (file_exists($path) || is_link($path)) throw new RuntimeException('Another controller socket exists.');
		$mask=umask(0077);
		try { $server=stream_socket_server('unix://'.$path); } finally { umask($mask); }
		if (!$server || !chgrp($path,'www') || !chmod($path,0660)) throw new RuntimeException('Cannot protect Fleet enrollment socket.');
		$vault=new ControllerVault($this->store->directory);
		$firewall=PolicyActivation::forStore($this->store);
		while (true) {
			$stream=@stream_socket_accept($server,-1);
			if ($stream===false) continue;
			try {
				ControllerHttp::serve($stream,$record['channel'],function($method,$route,$header,$body,$peer,$host) use($record,$firewall,$vault): array {
					if ($host!==$record['authority'] || !in_array($peer,explode(',', $record['peer']),true)) return [403,['error'=>['code'=>'forbidden']]];
					try {
						return $firewall->withActive(function($doc,$active) use($record,$vault,$method,$route,$header,$body,$peer): array {
							$ep=ControllerEndpoint::read($doc);
							if ($ep===null || $ep->authority()!==$record['authority'] || $ep->peer!==$record['peer'] || !in_array($peer,$ep->peers(),true)
								|| !$this->overlayMatches($ep,$record)) throw new RuntimeException('Fleet listener was withdrawn or changed.');
							$ep->requirePermit($active,(new SnapshotCollector())->collect()->devices);
							$result = (new EnrollmentServer($vault,$ep,$record['fingerprint']))->handle($method,$route,$header,$body,$peer,time());
							if ($route === '/fleet/join/complete' && $result[0] === 200) $this->reconcileOverlay($ep, $vault);
							return $result;
						});
					} catch (\Throwable) { return [503,['error'=>['code'=>'unavailable']]]; }
				});
			} finally { fclose($stream); }
		}
	}
}
