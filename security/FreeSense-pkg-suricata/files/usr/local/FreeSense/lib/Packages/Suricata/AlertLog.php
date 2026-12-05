<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Suricata;

/** Reads the alerts of an interface instance from its EVE JSON file (`eve.json`, one JSON object per line). */
final class AlertLog {
	public const int TAIL_BYTES = 4194304;
	public const int MAX_LINE = 65536;

	/** One alert event as a flat row, or null for any other event. */
	public static function parse(string $line): ?array {
		if ($line === '' || strlen($line) > self::MAX_LINE || $line[0] !== '{') return null;
		$event = json_decode($line, true, 16);
		if (!is_array($event) || ($event['event_type'] ?? '') !== 'alert' || !is_array($event['alert'] ?? null)) return null;
		$a = $event['alert'];
		$ip = static fn(mixed $v): string => is_string($v) && filter_var($v, FILTER_VALIDATE_IP) !== false ? $v : '';
		$text = static fn(mixed $v, int $max): string => is_string($v) ? substr(preg_replace('/[\x00-\x1f\x7f]/', ' ', $v) ?? '', 0, $max) : '';
		$stamp = is_string($event['timestamp'] ?? null) ? strtotime($event['timestamp']) : false;
		return ['time' => $stamp === false ? 0 : $stamp, 'src' => $ip($event['src_ip'] ?? ''), 'sport' => (int)($event['src_port'] ?? 0), 'dst' => $ip($event['dest_ip'] ?? ''),
			'dport' => (int)($event['dest_port'] ?? 0), 'proto' => $text($event['proto'] ?? '', 16), 'gid' => (int)($a['gid'] ?? 1), 'sid' => (int)($a['signature_id'] ?? 0),
			'rev' => (int)($a['rev'] ?? 0), 'action' => ($a['action'] ?? '') === 'blocked' ? 'blocked' : 'allowed', 'msg' => $text($a['signature'] ?? '', 200),
			'category' => $text($a['category'] ?? '', 80), 'severity' => (int)($a['severity'] ?? 3)];
	}

	/** The newest alerts of a file, newest first. `$q` matches the message, an address, a port or the SID. @return list<array> */
	public static function tail(string $file, int $limit, string $q = '', int $skip = 0): array {
		$size = is_file($file) && !is_link($file) ? (int)filesize($file) : 0;
		if ($size === 0) return [];
		$handle = fopen($file, 'rb');
		if ($handle === false) return [];
		$start = max(0, $size - self::TAIL_BYTES);
		fseek($handle, $start);
		$bytes = (string)stream_get_contents($handle, self::TAIL_BYTES);
		fclose($handle);
		$lines = explode("\n", $bytes);
		if ($start > 0) array_shift($lines);
		$rows = [];
		$needle = strtolower($q);
		for ($i = count($lines) - 1; $i >= 0 && count($rows) < $skip + $limit; $i--) {
			$row = self::parse($lines[$i]);
			if ($row === null) continue;
			if ($needle !== '' && !str_contains(strtolower("{$row['msg']} {$row['src']} {$row['dst']} {$row['sport']} {$row['dport']} {$row['sid']} {$row['category']}"), $needle)) continue;
			$rows[] = $row;
		}
		return array_slice($rows, $skip);
	}

	/**
	 * The complete lines written since `$offset` (at most `$max` bytes); a file that shrank or changed (rotation) is read from the start.
	 * @return array{lines:list<string>,inode:int,offset:int}
	 */
	public static function since(string $file, int $inode, int $offset, int $max): array {
		clearstatcache(true, $file);
		if (!is_file($file) || is_link($file)) return ['lines' => [], 'inode' => 0, 'offset' => 0];
		$stat = stat($file);
		$now = (int)$stat['ino'];
		$size = (int)$stat['size'];
		if ($now !== $inode || $size < $offset) $offset = 0;
		if ($size === $offset) return ['lines' => [], 'inode' => $now, 'offset' => $offset];
		$handle = fopen($file, 'rb');
		if ($handle === false) return ['lines' => [], 'inode' => $now, 'offset' => $offset];
		fseek($handle, $offset);
		$bytes = (string)stream_get_contents($handle, $max);
		fclose($handle);
		$end = strrpos($bytes, "\n");
		if ($end === false) return ['lines' => [], 'inode' => $now, 'offset' => $offset + (strlen($bytes) >= $max ? strlen($bytes) : 0)];
		return ['lines' => explode("\n", substr($bytes, 0, $end)), 'inode' => $now, 'offset' => $offset + $end + 1];
	}
}
