<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Suricata;

use Closure;
use RuntimeException;

/**
 * The block table of the package, changed only through `freesense-pf-table` (planning/package-pf-hook.md): this class never calls
 * pfctl. The registration declares the table `block` for the package `suricata`; the compiler blocks traffic from and to it once the
 * operator has enabled the hook.
 */
final class PfTable {
	public const string PACKAGE = 'suricata';
	public const string TABLE = 'block';

	/** @param ?Closure(list<string>,string):array{0:int,1:string} $run argv and standard input in, exit status and output out */
	public function __construct(private string $helper = Paths::HELPER, private ?Closure $run = null) {}

	/** @param list<string> $addresses @return array{count:int,killed:int} */
	public function add(array $addresses, bool $killStates): array {
		return $this->call('add', $addresses, $killStates ? ['--kill-states'] : []);
	}

	/** @param list<string> $addresses */
	public function delete(array $addresses): array {
		return $this->call('delete', $addresses);
	}

	public function flush(): array {
		return $this->call('flush', []);
	}

	/** @return list<string> the addresses now in the table */
	public function members(): array {
		$out = $this->exec([$this->helper, self::PACKAGE, self::TABLE, 'show'], '');
		$data = json_decode($out, true);
		if (!is_array($data) || !is_array($data['members'] ?? null)) throw new RuntimeException('The block table could not be read.');
		return array_values(array_filter($data['members'], 'is_string'));
	}

	private function call(string $verb, array $addresses, array $flags = []): array {
		if ($addresses === [] && in_array($verb, ['add', 'delete'], true)) return ['count' => 0, 'killed' => 0];
		$out = $this->exec([$this->helper, self::PACKAGE, self::TABLE, $verb, ...$flags], $addresses === [] ? '' : implode("\n", $addresses) . "\n");
		$data = json_decode($out, true);
		return ['count' => (int)($data['count'] ?? 0), 'killed' => (int)($data['killed'] ?? 0)];
	}

	private function exec(array $argv, string $stdin): string {
		[$status, $out] = ($this->run ?? self::spawn(...))($argv, $stdin);
		if ($status !== 0) throw new RuntimeException('The block table could not be changed.');
		return $out;
	}

	/** Run the helper without a shell: standard input from a pipe, output captured. */
	public static function spawn(array $argv, string $stdin): array {
		if (!is_executable($argv[0])) throw new RuntimeException('The block table helper is unavailable.');
		$process = proc_open($argv, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes, '/', ['PATH' => '/usr/bin:/bin:/usr/sbin:/sbin']);
		if ($process === false) throw new RuntimeException('The block table helper could not start.');
		fwrite($pipes[0], $stdin);
		fclose($pipes[0]);
		$out = stream_get_contents($pipes[1], 8388608) ?: '';
		fclose($pipes[1]);
		return [proc_close($process), $out];
	}
}
