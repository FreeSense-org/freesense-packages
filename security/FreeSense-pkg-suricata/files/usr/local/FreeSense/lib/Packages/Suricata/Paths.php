<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Suricata;

/** Where the package keeps its files. A root other than `` (a test directory) moves every path below it. */
final readonly class Paths {
	public const string BINARY = '/usr/local/bin/suricata';
	public const string ENGINE_CONFIG = '/usr/local/etc/suricata';
	public const string HELPER = '/usr/local/sbin/freesense-pf-table';
	/** The directory below which the instance logs and every configured log path live. */
	public const string LOG_DIR = '/var/log/suricata';

	public function __construct(public string $root = '') {}

	public function db(): string { return $this->root . '/var/db/suricata'; }
	public function rules(): string { return $this->db() . '/rules'; }
	public function ruleStatus(): string { return $this->db() . '/rules_status.json'; }
	public function blocked(): string { return $this->db() . '/blocked.json'; }
	public function offsets(): string { return $this->db() . '/alert_offsets.json'; }
	public function instance(string $uuid): string { return $this->db() . '/instances/' . $uuid; }
	public function log(): string { return $this->root . self::LOG_DIR; }
	public function updateLog(): string { return $this->log() . '/suricata_rules_update.log'; }
	public function run(): string { return $this->root . '/var/run/freesense-suricata'; }
	public function state(string $uuid): string { return $this->run() . '/' . $uuid; }
	/** The record of who confirmed the raw pass-through text (see {@see Raw}); a private file outside the configuration. */
	public function rawTrust(): string { return $this->root . '/var/db/freesense-suricata/raw-trust.json'; }
	public function lock(): string { return $this->root . '/var/run/freesense-suricata.lock'; }

	/** The log directory of an interface instance, named after its device and instance number. */
	public function instanceLog(string $device, string $uuid): string {
		return $this->log() . '/suricata_' . $device . $uuid;
	}

	/** Where the engine's own rule files and reference files live when the rules directory has none. @return list<string> */
	public function engineDirs(): array {
		return [$this->root . '/usr/local/etc/suricata/rules', $this->root . '/usr/local/share/suricata/rules', $this->root . self::ENGINE_CONFIG];
	}
}
