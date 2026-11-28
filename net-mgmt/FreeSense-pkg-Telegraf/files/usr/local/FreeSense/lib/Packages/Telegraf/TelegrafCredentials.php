<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Telegraf;

use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\PrivateFile;
use FreeSense\System\PrivateServiceState;
use FreeSense\Validation\TextFormat;
use RuntimeException;

/** Immutable passwords, bound to a reviewed HTTPS destination and never included in public settings. */
final readonly class TelegrafCredentials {
	private string $directory;

	public function __construct(ConfigurationStore $store) {
		$this->directory = $store->directory.'/telegraf-credentials';
	}

	private function path(TelegrafPolicy $policy): string {
		$settings = $policy->record();
		if ($settings['output'] !== 'influxdb' || $settings['transport'] !== 'https' || $settings['username'] === ''
			|| !TextFormat::Identifier128->accepts($settings['credential'])) {
			throw new RuntimeException('Expected a credential for an authenticated HTTPS collector.');
		}
		return $this->directory.'/'.$settings['credential'].'.json';
	}

	private static function valid(#[\SensitiveParameter] mixed $value): bool {
		return is_string($value) && $value !== '' && strlen($value) <= 128 && TextFormat::PrintableLine->accepts($value);
	}

	/** Caller holds the configuration write lock and has validated the complete candidate. */
	public function install(TelegrafPolicy $policy, #[\SensitiveParameter] string $password): void {
		$path = $this->path($policy);
		if (!self::valid($password)) throw new RuntimeException('Invalid collector password.');
		new PrivateServiceState($this->directory);
		if (file_exists($path) || is_link($path)) throw new RuntimeException('The collector credential slot is unavailable.');
		PrivateFile::replace($path,json_encode(['audience'=>$policy->audience(),'password'=>$password],JSON_THROW_ON_ERROR));
	}

	public function password(TelegrafPolicy $policy): string {
		$path = $this->path($policy);
		PrivateServiceState::requireDirectory($this->directory);
		$value = PrivateFile::read($path,4096) ?? throw new RuntimeException('The approved collector password is missing.');
		$record = json_decode($value,true,8);
		if (!is_array($record) || array_keys($record) !== ['audience','password'] || $record['audience'] !== $policy->audience()
			|| !self::valid($record['password'])) throw new RuntimeException('The stored credential does not match this collector.');
		return $record['password'];
	}
}
