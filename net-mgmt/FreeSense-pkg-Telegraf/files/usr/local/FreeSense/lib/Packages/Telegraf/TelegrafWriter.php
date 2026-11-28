<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Telegraf;

/** Deliver one Influx line-protocol batch to exactly one approved HTTP authority. */
final class TelegrafWriter {
	public const string DIRECTORY = '/var/run/freesense-telegraf';
	private const int MAX_BYTES = 4 * 1024 * 1024;

	public static function target(string $instance): string {
		if (!preg_match('/\A[0-9a-f]{32}\z/',$instance)) throw new \InvalidArgumentException('Invalid telemetry generation.');
		return self::DIRECTORY . '/target-' . $instance . '.conf';
	}

	public static function send(string $instance, mixed $input): bool {
		$file = self::target($instance);
		$batch = stream_get_contents($input,self::MAX_BYTES + 1);
		if ($batch === false || $batch === '' || strlen($batch) > self::MAX_BYTES) return false;
		$target = @fopen($file,'rb');
		if ($target === false) return false;
		try {
			if (!flock($target,LOCK_SH | LOCK_NB)) return false;
			$st = fstat($target);
			clearstatcache(true,$file);
			$path = @lstat($file);
			if (!$st || !$path || $st['dev'] !== $path['dev'] || $st['ino'] !== $path['ino'] || realpath($file) !== $file
				|| $st['uid'] !== 0 || $st['gid'] === 0 || $st['nlink'] !== 1 || ($st['mode'] & 0177777) !== 0100440 || $st['size'] > 2048) return false;
			return self::post($file,$batch,$target);
		} finally { fclose($target); }
	}

	/** An orphaned writer may still be finishing a bounded transfer after the collector exits. */
	public static function retire(string $file): void {
		$target = @fopen($file,'rb');
		if ($target === false) throw new \RuntimeException('Cannot open the approved telemetry recipient.');
		try {
			$deadline = hrtime(true) + 7_000_000_000;
			while (!flock($target,LOCK_EX | LOCK_NB)) {
				if (hrtime(true) >= $deadline) throw new \RuntimeException('An approved telemetry transfer is still in progress.');
				usleep(50000);
			}
			if (!unlink($file)) throw new \RuntimeException('Cannot retire the approved telemetry recipient.');
		} finally { fclose($target); }
	}

	private static function post(string $file, string $batch, mixed $target): bool {
		// curl reads the target and optional Basic credential only from the protected file.
		// It discards response bodies and never follows a Location, including on the same host.
		$command = ['/usr/local/bin/curl','--disable','--silent','--globoff','--no-location','--noproxy','*',
			'--connect-timeout','3','--max-time','5','--max-filesize','65536','--output','/dev/null','--write-out','%{response_code}',
			'--header','Content-Type: text/plain; charset=utf-8','--data-binary','@-','--config',$file];
		// Keep the generation lease in the network client even if Telegraf interrupts its PHP writer.
		$process = proc_open($command,[0=>['pipe','r'],1=>['pipe','w'],2=>['file','/dev/null','w'],3=>$target],$pipes,'/',
			['PATH'=>'/bin:/usr/bin','HOME'=>'/var/empty','LC_ALL'=>'C']);
		if (!is_resource($process)) return false;
		$length = strlen($batch);
		$sent = 0;
		while ($sent < $length) {
			$written = @fwrite($pipes[0],substr($batch,$sent));
			if ($written === false || $written === 0) break;
			$sent += $written;
		}
		fclose($pipes[0]);
		$status = stream_get_contents($pipes[1],4);
		fclose($pipes[1]);
		return proc_close($process) === 0 && $sent === $length && is_string($status) && preg_match('/\A2[0-9]{2}\z/',$status) === 1;
	}
}
