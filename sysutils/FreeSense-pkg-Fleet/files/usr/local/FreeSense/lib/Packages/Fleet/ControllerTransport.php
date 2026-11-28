<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Fleet;

use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\PrivateFile;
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

	public function start(ControllerEndpoint $endpoint, \FreeSense\Firewall\Activation\SavedCandidate $active): void {
		try { $endpoint->requirePermit($active,(new SnapshotCollector())->collect()->devices); }
		catch (\Throwable $error) { $this->stop(); throw $error; }
		$vault=new ControllerVault($this->store->directory);
		new PrivateServiceState($vault->directory);
		$tls=ServerCertificate::forAddress($vault->directory.'/tls',$endpoint->address,true);
		$this->state->exclusive(function() use($endpoint,$tls): void {
			try {
				$record=$this->runRecord();
				if ($record!==null && $record['authority']===$endpoint->authority() && $record['peer']===$endpoint->peer
					&& $record['fingerprint']===$tls->fingerprint && $this->ready($endpoint)
					&& is_file($this->configuration) && file_get_contents($this->configuration)===ControllerHttp::nginx($endpoint,$tls,$this->run,$record['channel'])) return;
				$this->stopOwned();
				$channel=bin2hex(random_bytes(32));
				PrivateFile::replace($this->configuration,ControllerHttp::nginx($endpoint,$tls,$this->run,$channel));
				PrivateFile::replace($this->state->directory.'/active.json',
					json_encode(['authority'=>$endpoint->authority(),'peer'=>$endpoint->peer,'channel'=>$channel,'fingerprint'=>$tls->fingerprint],
					JSON_THROW_ON_ERROR));
				$this->backend->start(fn(int $pid):bool=>$this->sockets->ready('enroll.sock',$pid,'www'));
				$this->front->start(fn(int $pid):bool=>$this->frontReady($pid,$endpoint));
			} catch (\Throwable $e) {
				$this->stopOwned();
				throw $e;
			}
		});
	}

	private function runRecord(): ?array {
		$path=$this->state->directory.'/active.json';
		if (!is_file($path)) return null;
		$s=lstat($path);
		if (!$s || $s['mode']!==0100600 || $s['uid']!==0 || $s['nlink']!==1 || $s['size']>1024) throw new RuntimeException('Invalid controller transport identity.');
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

	private function stopOwned():void {
		$this->front->stop();$this->backend->stop();
		$this->sockets->remove('enroll.sock','www');
		$path=$this->state->directory.'/active.json';
		if ($this->runRecord()!==null && !unlink($path)) throw new RuntimeException('Could not retire controller transport state.');
	}

	public function stop():void { $this->state->exclusive($this->stopOwned(...)); }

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
					if ($host!==$record['authority'] || $peer!==$record['peer']) return [403,['error'=>['code'=>'forbidden']]];
					try {
						return $firewall->withActive(function($doc,$active) use($record,$vault,$method,$route,$header,$body,$peer): array {
							$ep=ControllerEndpoint::read($doc);
							if ($ep===null || $ep->authority()!==$record['authority'] || $ep->peer!==$peer) throw new RuntimeException('Fleet listener was withdrawn.');
							$ep->requirePermit($active,(new SnapshotCollector())->collect()->devices);
							return (new EnrollmentServer($vault,$ep,$record['fingerprint']))->handle($method,$route,$header,$body,$peer,time());
						});
					} catch (\Throwable) { return [503,['error'=>['code'=>'unavailable']]]; }
				});
			} finally { fclose($stream); }
		}
	}
}
