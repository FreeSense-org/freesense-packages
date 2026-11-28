<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Bind;

use FreeSense\Config\PrivateFile;
use FreeSense\System\{PrivateServiceState,SupervisedDaemon};
use RuntimeException;

final readonly class BindRuntime {
	private const string RUN = '/var/run/freesense-bind';

	private static function intent(PrivateServiceState $state): ?array {
		$bytes = PrivateFile::read($state->directory . '/intent.json', 256);
		if ($bytes === null) {
			if (@lstat($state->directory . '/child.pid') !== false || @lstat($state->directory . '/child.pid.supervisor') !== false) {
				throw new RuntimeException('An unconfirmed process owns the BIND service directory.');
			}
			return null;
		}
		$value = json_decode($bytes, true, flags: JSON_THROW_ON_ERROR);
		if (!is_array($value) || array_keys($value) !== ['slot','digest'] || !in_array($value['slot'], ['a','b'], true)
			|| !is_string($value['digest']) || !preg_match('/\A[0-9a-f]{64}\z/', $value['digest'])) throw new RuntimeException('Invalid BIND process receipt.');
		return $value;
	}

	private static function generation(BindPolicy $policy, array $files): string {
		return hash('sha256', json_encode([$policy->listeners, $files], JSON_THROW_ON_ERROR));
	}

	private static function daemon(PrivateServiceState $state, BindWorkspace $slot): SupervisedDaemon {
		return new SupervisedDaemon($state, '/usr/local/sbin/named',
			['-g','-n','1','-u','bind','-t',$slot->root,'-c','/named.conf'], selfDropUser:'bind');
	}

	private static function retire(PrivateServiceState $state, BindWorkspace $slot): void {
		self::daemon($state,$slot)->stop();
		$slot->withdraw();
		if (!unlink($state->directory . '/intent.json')) throw new RuntimeException('Cannot retire the managed BIND process receipt.');
	}

	public function observed(?BindPolicy $approved): bool {
		if (@lstat(self::RUN) === false) return false;
		$state = new PrivateServiceState(self::RUN);
		return $state->exclusive(static function() use ($state,$approved): bool {
			$intent = self::intent($state);
			if ($intent === null) return false;
			$slot = new BindWorkspace($state->directory,$intent['slot']);
			$pid = self::daemon($state,$slot)->pid();
			if ($pid === null) return false;
			if (!$approved?->general['enabled']) throw new RuntimeException('A BIND process is running without approval.');
			$files = BindConfiguration::files($approved);
			if (!hash_equals($intent['digest'],self::generation($approved,$files)) || !$slot->intact($files) || !BindSockets::matches($approved,$pid)) {
				throw new RuntimeException('BIND no longer owns the complete approved configuration and listeners.');
			}
			return true;
		});
	}

	public function reconcile(?BindPolicy $target): void {
		if (!$target?->general['enabled'] && @lstat(self::RUN) === false) return;
		$state = new PrivateServiceState(self::RUN);
		$state->exclusive(static function() use ($target,$state): void {
			$intent = self::intent($state);
			$previous = $intent === null ? null : new BindWorkspace($state->directory,$intent['slot']);
			$pid = $previous === null ? null : self::daemon($state,$previous)->pid();
			if (!$target?->general['enabled']) {
				if ($previous !== null) self::retire($state,$previous);
				return;
			}
			BindSockets::matches($target,$pid,true);
			$files = BindConfiguration::files($target);
			$digest = self::generation($target,$files);
			if ($pid !== null && $digest === $intent['digest'] && $previous->intact($files) && BindSockets::matches($target,$pid)) return;
			$next = ['slot' => ($intent['slot'] ?? null) === 'a' ? 'b' : 'a', 'digest' => $digest];
			$slot = new BindWorkspace($state->directory,$next['slot']);
			$slot->prepare($files);
			if ($previous !== null) self::retire($state,$previous);
			PrivateFile::replace($state->directory . '/intent.json', json_encode($next,JSON_THROW_ON_ERROR) . "\n");
			self::daemon($state,$slot)->start(static fn(int $worker): bool => BindSockets::matches($target,$worker));
		});
	}
}
