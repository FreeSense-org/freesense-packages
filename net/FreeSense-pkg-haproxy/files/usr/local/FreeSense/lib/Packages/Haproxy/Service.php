<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Haproxy;

use Closure;
use DOMDocument;
use FreeSense\Config\PrivateFile;
use FreeSense\Http\Packages\PackageRefused;
use FreeSense\System\PrivateServiceState;
use FreeSense\System\SupervisedDaemon;
use RuntimeException;

/**
 * Turns the saved forms into the files haproxy reads and runs it: the configuration is written for a test directory and checked with
 * `haproxy -c`, only a configuration that passes replaces the running one, and HAProxy runs in the foreground under supervision.
 * Every external effect is a constructor argument, so tests use a temporary directory and recorded commands.
 */
final readonly class Service {
	private Closure $check;
	private Closure $process;
	private Closure $socket;
	private Closure $dns;

	/**
	 * @param ?Closure(string):array{0:int,1:string} $check runs `haproxy -c` on a configuration file: exit code and output
	 * @param ?Closure(string):mixed $process `pid` (?int), `stop` or `start` of the supervised HAProxy
	 * @param ?Closure(string):?string $socket sends a command to the control socket; null when HAProxy does not answer
	 * @param ?Closure(string,string):list<string> $dns
	 */
	public function __construct(private string $etc = Paths::ETC, private string $test = Paths::TEST, private string $serverState = Paths::SERVER_STATE,
		?Closure $check = null, ?Closure $process = null, ?Closure $socket = null, ?Closure $dns = null, private RawTrust $trust = new RawTrust()) {
		$this->check = $check ?? self::nativeCheck(...);
		$this->process = $process ?? $this->nativeProcess(...);
		$this->socket = $socket ?? self::nativeSocket(...);
		$this->dns = $dns ?? self::nativeDns(...);
	}

	/** @return array{global:array,frontends:list<array>,backends:list<array>,files:list<array>} the saved forms */
	public static function data(DOMDocument $doc): array {
		return ['global' => Store::read($doc, 'global'), 'frontends' => Store::read($doc, 'frontends'), 'backends' => Store::read($doc, 'backends'), 'files' => Store::read($doc, 'files')];
	}

	public static function enabled(DOMDocument $doc): bool {
		return isset(Store::read($doc, 'global')['enable']);
	}

	/** The files for `$directory`, without writing anything. */
	public function render(DOMDocument $doc, string $directory, ?Closure $dns = null): Rendered {
		$data = self::data($doc);
		return (new Renderer($data, Context::fromDocument($doc), Material::fromDocument($doc), $directory, $dns ?? $this->dns, rawConfirmed: $this->trust->trusted($data)))->render();
	}

	// -- files ----------------------------------------------------------------------------------------------------------------------------

	private static function removeTree(string $path): void {
		if (is_link($path) || is_file($path)) {
			@unlink($path);
			return;
		}
		foreach (is_dir($path) ? (scandir($path) ?: []) : [] as $name) {
			if ($name !== '.' && $name !== '..') {
				self::removeTree($path . '/' . $name);
			}
		}
		@rmdir($path);
	}

	private static function directory(string $path, int $mode): void {
		if (!is_dir($path) && !@mkdir($path, $mode, true) && !is_dir($path)) {
			throw new RuntimeException('Cannot create the HAProxy directories.');
		}
	}

	/** Write every file of a rendering below `$directory`, readable by root only. */
	private function writeTree(string $directory, Rendered $rendered): void {
		self::removeTree($directory);
		self::directory($directory, 0700);
		foreach ($rendered->files as $name => $content) {
			if (preg_match('~(?:\A|/)\.\.?(?:/|\z)~', $name) === 1 || str_contains($name, "\0")) {
				throw new RuntimeException('A generated HAProxy file name is not safe.');
			}
			self::directory(dirname($directory . '/' . $name), 0700);
			PrivateFile::replace($directory . '/' . $name, $content);
		}
	}

	// -- native effects ---------------------------------------------------------------------------------------------------------------------

	/** @return array{0:int,1:string} */
	private static function nativeCheck(string $config): array {
		if (!is_executable(Paths::BINARY)) {
			throw new PackageRefused('HAProxy is not installed.');
		}
		$process = proc_open([Paths::BINARY, '-c', '-q', '-f', $config], [0 => ['file', '/dev/null', 'r'], 1 => ['file', '/dev/null', 'w'], 2 => ['redirect', 1]], $pipes, '/',
			['PATH' => '/sbin:/bin:/usr/sbin:/usr/bin', 'LC_ALL' => 'C']);
		if ($process === false) {
			throw new RuntimeException('HAProxy could not be started to check the configuration.');
		}
		return [proc_close($process), ''];
	}

	private static function daemon(PrivateServiceState $state, string $config): SupervisedDaemon {
		return new SupervisedDaemon($state, Paths::BINARY, ['-db', '-f', $config]);
	}

	private function nativeProcess(string $verb): mixed {
		$config = $this->etc . '/haproxy.cfg';
		if ($verb === 'pid' || $verb === 'stop') {
			if (PrivateServiceState::absent(Paths::STATE)) {
				return null;
			}
			$state = new PrivateServiceState(Paths::STATE);
			return $state->exclusive(function () use ($verb, $state, $config): ?int {
				$daemon = self::daemon($state, $config);
				if ($verb === 'stop') {
					$daemon->stop(10);
					return null;
				}
				return $daemon->pid();
			});
		}
		self::directory(Paths::CHROOT, 0755);
		$state = new PrivateServiceState(Paths::STATE);
		$state->exclusive(function () use ($state, $config): void {
			$daemon = self::daemon($state, $config);
			$daemon->stop(10);
			$daemon->start(static fn(): bool => self::nativeSocket('show info') !== null);
		});
		return null;
	}

	private static function nativeSocket(string $command): ?string {
		if (!file_exists(Paths::SOCKET)) {
			return null;
		}
		$socket = @stream_socket_client('unix://' . Paths::SOCKET, $code, $message, 2);
		if ($socket === false) {
			return null;
		}
		stream_set_timeout($socket, 5);
		fwrite($socket, $command . "\n");
		$reply = (string)stream_get_contents($socket, 1048576);
		fclose($socket);
		return $reply;
	}

	/** @return list<string> */
	private static function nativeDns(string $host, string $type): array {
		$records = @dns_get_record($host, $type === 'AAAA' ? DNS_AAAA : DNS_A);
		return array_values(array_map(static fn(array $record): string => (string)($record['ip'] ?? $record['ipv6'] ?? ''), is_array($records) ? $records : []));
	}

	// -- operations -------------------------------------------------------------------------------------------------------------------------

	public function pid(): ?int {
		$pid = ($this->process)('pid');
		return is_int($pid) ? $pid : null;
	}

	public function command(string $command): ?string {
		return ($this->socket)($command);
	}

	/** A control socket command that must be one line of printable text without a newline. */
	public static function safeCommand(string $command): bool {
		return preg_match('/\A[ -~]{1,512}\z/', $command) === 1;
	}

	public function stop(): void {
		($this->process)('stop');
	}

	/** A same-filesystem rename marks an activation complete. An interrupted cleanup can be retried. */
	private function finishActivation(): void {
		$pending = $this->etc . '.rollback';
		$finished = $this->etc . '.finished';
		self::removeTree($finished);
		if (!rename($pending, $finished)) throw new RuntimeException('Cannot finish the HAProxy configuration change.');
		self::removeTree($finished);
	}

	private function recover(bool $restart): void {
		$pending = $this->etc . '.rollback';
		$record = PrivateFile::read($pending . '/activation.json', 2097152);
		if ($record === null) return;
		$old = json_decode($record, true, flags: JSON_THROW_ON_ERROR);
		if (is_dir($pending . '/files')) {
			self::removeTree($this->etc);
			if (!rename($pending . '/files', $this->etc)) throw new RuntimeException('Cannot restore the previous HAProxy configuration.');
		} elseif (!$old['installed']) {
			self::removeTree($this->etc);
		}
		if ($old['state'] !== null) {
			PrivateFile::replace($this->serverState, base64_decode($old['state'], true));
		} elseif (is_file($this->serverState) && !unlink($this->serverState)) {
			throw new RuntimeException('Cannot restore the previous HAProxy configuration.');
		}
		if ($restart && $old['running'] && $old['installed']) {
			($this->process)('start');
		} else {
			$this->stop();
		}
		$this->finishActivation();
	}

	/**
	 * Write the configuration, check it, and make the running HAProxy match it: stop it when it is off, otherwise restart it with the new
	 * files. The server states are saved first so that restarts keep disabled and drained servers, unless `$force` asks to forget them.
	 * Call with the configuration lock held.
	 *
	 * @return array{message:string,notice:?string}
	 */
	public function apply(DOMDocument $doc, bool $force = false): array {
		$enabled = self::enabled($doc);
		$this->recover($enabled);
		if (!$enabled) {
			$this->stop();
			return ['message' => 'HAProxy is switched off and stopped.', 'notice' => null];
		}
		self::directory(dirname($this->serverState), 0700);
		// The files must name their own final directory, so the check runs on a rendering made for the test directory.
		$addresses = [];
		$dns = function (string $host, string $type) use (&$addresses): array {
			return $addresses[$host][$type] ??= ($this->dns)($host, $type);
		};
		try {
			$this->writeTree($this->test, $this->render($doc, $this->test, $dns));
			[$code] = ($this->check)($this->test . '/haproxy.cfg');
		} finally {
			self::removeTree($this->test);
		}
		if ($code !== 0) {
			throw new PackageRefused('HAProxy rejected the configuration.');
		}
		$rendered = $this->render($doc, $this->etc, $dns);
		self::directory(dirname($this->etc), 0755);
		$candidate = $this->etc . '.candidate';
		$pending = $this->etc . '.rollback';
		try {
			$this->writeTree($candidate, $rendered);
			$running = $this->pid() !== null;
			$installed = is_dir($this->etc);
			$oldState = PrivateFile::read($this->serverState, 1048576);
			$states = $running && !$force ? ($this->socket)('show servers state') : null;
			self::directory($pending, 0700);
			PrivateServiceState::requireDirectory($pending);
			PrivateFile::replace($pending . '/activation.json', json_encode(['running' => $running, 'installed' => $installed,
				'state' => $oldState === null ? null : base64_encode($oldState)], JSON_THROW_ON_ERROR));
			if (($installed && !rename($this->etc, $pending . '/files')) || !rename($candidate, $this->etc)) {
				throw new RuntimeException('Cannot install the HAProxy configuration.');
			}
			if ($force && $oldState !== null) {
				if (!unlink($this->serverState)) throw new RuntimeException('Cannot install the HAProxy configuration.');
			} elseif ($states !== null && $states !== '') {
				PrivateFile::replace($this->serverState, $states);
			}
			$this->ocspUpdate($rendered, false);
			($this->process)('start');
			$this->finishActivation();
		} catch (\Throwable $error) {
			$this->recover(true);
			throw $error;
		} finally {
			self::removeTree($candidate);
		}
		return ['message' => 'HAProxy restarted with the saved configuration.', 'notice' => $rendered->transparent
			? 'Connections that use the client address need return-traffic rules in the firewall, which this release does not create.' : null];
	}

	/** Start at boot or after installation: the same as applying the saved settings. */
	public function start(DOMDocument $doc): void {
		if (self::enabled($doc)) {
			$this->apply($doc);
		}
	}

	// -- OCSP -------------------------------------------------------------------------------------------------------------------------------

	/**
	 * Fetch the OCSP response of every certificate of a frontend that asks for stapling and put it next to the certificate; when `$live`, also
	 * hand it to the running HAProxy.
	 *
	 * @return list<string> one line of result per certificate
	 */
	public function ocspUpdate(Rendered $rendered, bool $live, ?Closure $fetch = null): array {
		$fetch ??= static function (string $file, string $url): ?string {
			$openssl = '/usr/bin/openssl';
			$host = parse_url($url, PHP_URL_HOST);
			if (!is_executable($openssl) || !is_string($host)) {
				return null;
			}
			$process = proc_open([$openssl, 'ocsp', '-issuer', $file . '.issuer', '-verify_other', $file . '.issuer', '-cert', $file, '-url', $url, '-header', 'Host=' . $host,
				'-respout', $file . '.ocsp'], [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['redirect', 1]], $pipes, '/', ['PATH' => '/usr/bin:/bin']);
			if ($process === false) {
				return null;
			}
			stream_get_contents($pipes[1], 65536);
			fclose($pipes[1]);
			return proc_close($process) === 0 ? (string)file_get_contents($file . '.ocsp') : null;
		};
		$lines = [];
		foreach ($rendered->ocsp as $relative => $frontend) {
			$file = $this->etc . '/' . $relative;
			$url = is_file($file) ? Material::ocspUrl((string)file_get_contents($file)) : null;
			if ($url === null) {
				$lines[] = 'The certificate of frontend ' . $frontend . ' names no OCSP responder.';
				continue;
			}
			$response = $fetch($file, $url);
			if ($response === null || $response === '') {
				$lines[] = 'No OCSP response for frontend ' . $frontend . '.';
				continue;
			}
			if ($live) {
				$reply = ($this->socket)('set ssl ocsp-response ' . base64_encode($response));
				$lines[] = $reply !== null && str_contains($reply, 'OCSP Response updated') ? 'OCSP response updated for frontend ' . $frontend . '.' : 'HAProxy did not accept the OCSP response of frontend ' . $frontend . '.';
			} else {
				$lines[] = 'OCSP response stored for frontend ' . $frontend . '.';
			}
		}
		return $lines;
	}

	/** The hourly job: refresh the responses of the running configuration. */
	public function ocspRefresh(DOMDocument $doc): array {
		if (!self::enabled($doc) || $this->pid() === null) {
			return [];
		}
		return $this->ocspUpdate($this->render($doc, $this->etc), true);
	}

	// -- status -----------------------------------------------------------------------------------------------------------------------------

	/** @return array{state:string,running:bool} */
	public function status(DOMDocument $doc): array {
		try {
			$running = $this->pid() !== null;
		} catch (RuntimeException) {
			return ['state' => 'unavailable', 'running' => false];
		}
		return ['state' => $running ? 'running' : (self::enabled($doc) ? 'stopped' : 'disabled'), 'running' => $running];
	}
}
