<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\WebGateway;

use Closure;
use FreeSense\Config\PrivateFile;
use FreeSense\Http\Packages\{PackageRefused, RawGate};
use FreeSense\System\AtomicTextFile;
use FreeSense\System\CommandOutput;
use RuntimeException;

/**
 * Turns the settings into a running proxy, transactionally: the files are staged and parsed by Squid before any live file changes,
 * the previous files are kept, and a proxy that does not come up (or does not stay up) gets them back. Call with the System
 * configuration lock held. Every external effect is a constructor argument, so tests use a temporary tree and a recording process.
 */
final readonly class Service {
	public const string CONF_DIR = '/usr/local/etc/squid';
	public const string STATE_DIR = '/var/db/freesense-webgateway';
	public const string SQUID = '/usr/local/sbin/squid';
	public const int MAJOR = 7;
	private Closure $run;
	private ?Closure $antivirus;
	private ProxyProcess $process;
	private Feeds $feeds;
	private RawGate $gate;

	/**
	 * @param ?Closure(list<string>):array{0:int,1:string} $run runs an absolute command: exit code and output
	 * @param ?Closure(array,bool):void $antivirus starts or stops the local scanner for the settings (the companion package supplies it)
	 */
	public function __construct(private string $confDir = self::CONF_DIR, private string $stateDir = self::STATE_DIR, ?Closure $run = null,
		?ProxyProcess $process = null, ?Closure $antivirus = null, ?Feeds $feeds = null, private bool $native = PHP_OS === 'FreeBSD', private int $settle = 8, ?RawGate $gate = null) {
		$this->gate = $gate ?? Raw::gate();
		$this->run = $run ?? static function (array $argv): array {
			$result = CommandOutput::read($argv, 65536, ['PATH' => '/sbin:/bin:/usr/sbin:/usr/bin']);
			return [$result->exitCode, $result->stdout];
		};
		$this->process = $process ?? new SquidProcess();
		$this->antivirus = $antivirus;
		$this->feeds = $feeds ?? new Feeds($stateDir . '/feeds');
	}

	public function confFile(): string {
		return $this->confDir . '/freesense.conf';
	}

	public function fragments(): string {
		return $this->confDir . '/freesense.d';
	}

	public function feeds(): Feeds {
		return $this->feeds;
	}

	/** @return array{state:string,running:bool} */
	public function status(array $settings): array {
		if (!$this->native) {
			return ['state' => 'unavailable', 'running' => false];
		}
		try {
			$running = $this->process->running();
		} catch (RuntimeException) {
			return ['state' => 'unavailable', 'running' => false];
		}
		return ['state' => $running ? 'running' : ($settings['enable'] === 'on' ? 'stopped' : 'disabled'), 'running' => $running];
	}

	/** @return array{0:int,1:string} */
	private function exec(array $argv): array {
		return ($this->run)($argv);
	}

	public function version(): string {
		[$code, $output] = $this->exec([self::SQUID, '-v']);
		return $code === 0 && preg_match('/Squid Cache:\s*Version\s+([0-9.]+)/i', $output, $match) === 1 ? $match[1] : '';
	}

	private function requireSquid(): void {
		$version = $this->version();
		if ($version === '' || (int)$version !== self::MAJOR) {
			throw new PackageRefused('The Web Gateway needs Squid 7.x; no usable Squid was found.');
		}
	}

	private static function write(string $path, string $contents, int $mode): void {
		(new AtomicTextFile())->write($path, $contents, $mode);
	}

	private static function mode(string $name): int {
		return in_array($name, Renderer::PRIVATE_FILES, true) ? 0640 : 0644;
	}

	private function own(string $path, string $name): void {
		if (in_array($name, Renderer::PRIVATE_FILES, true)) {
			@chown($path, 'root');
			@chgrp($path, 'squid');
			@chmod($path, 0640);
		}
	}

	private function directories(): void {
		foreach ([$this->confDir, $this->fragments(), $this->stateDir] as $directory) {
			if (!is_dir($directory) && !@mkdir($directory, 0750, true) && !is_dir($directory)) {
				throw new PackageRefused('Unable to create a Web Gateway directory.');
			}
		}
		if ($this->native && $this->confDir === self::CONF_DIR) {
			foreach (['/var/log/squid', '/var/run/squid', '/var/squid', '/var/squid/cache'] as $directory) {
				if (!is_dir($directory) && !@mkdir($directory, 0750, true) && !is_dir($directory)) {
					throw new PackageRefused('Unable to create a Web Gateway directory.');
				}
				@chown($directory, 'squid');
				@chgrp($directory, 'squid');
			}
		}
	}

	private function remove(string $directory): void {
		foreach (glob($directory . '/{,.}*', GLOB_BRACE) ?: [] as $entry) {
			if (!in_array(basename($entry), ['.', '..'], true) && is_file($entry)) {
				@unlink($entry);
			}
		}
		@rmdir($directory);
	}

	/**
	 * Stage the files, let Squid parse them, then install them keeping the previous ones. Raw content is written only when confirmed
	 * (`$rawConfirmed` null asks the trust record; a save by a holder passes what it is about to record).
	 * @return array<string,string> the files installed (name => contents)
	 */
	public function prepare(array $settings, Context $context, ?bool $rawConfirmed = null): array {
		Editor::validate($settings, $context);
		$this->requireSquid();
		$this->directories();
		$this->restore();
		$renderer = new Renderer($settings, $context, $this->feeds->domains(), $rawConfirmed ?? $this->gate->trusted(Raw::items($settings)));
		$stage = $this->stateDir . '/stage.' . getmypid();
		if (!@mkdir($stage, 0700) && !is_dir($stage)) {
			throw new PackageRefused('Unable to create the transactional staging directory.');
		}
		try {
			foreach ($renderer->files($stage) as $name => $contents) {
				self::write($stage . '/' . $name, $contents, self::mode($name));
			}
			if ($renderer->inspects()) {
				$this->certificateDatabase();
			}
			[$code] = $this->exec([self::SQUID, '-k', 'parse', '-f', $stage . '/freesense.conf']);
			if ($code !== 0) {
				throw new PackageRefused('Squid rejected the staged configuration.');
			}
			$files = $renderer->files($this->fragments());
			$this->install($files);
			return $files;
		} finally {
			$this->remove($stage);
		}
	}

	private function certificateDatabase(): void {
		if (!$this->native) {
			return;
		}
		if (!is_dir(Renderer::SSL_DB)) {
			[$code] = $this->exec(['/usr/local/libexec/squid/security_file_certgen', '-c', '-s', Renderer::SSL_DB, '-M', '16MB']);
			if ($code !== 0) {
				throw new PackageRefused('Unable to initialize the Squid dynamic certificate database.');
			}
		}
		$this->exec(['/usr/sbin/chown', '-R', 'squid:squid', Renderer::SSL_DB]);
	}

	private function path(string $name): string {
		return $name === 'freesense.conf' ? $this->confFile() : $this->fragments() . '/' . $name;
	}

	/** Snapshot all managed paths, including absence, before changing any live file. */
	private function install(array $files): void {
		$generation = 'rollback-' . bin2hex(random_bytes(12));
		$directory = $this->stateDir . '/' . $generation;
		if (!mkdir($directory, 0700)) throw new RuntimeException('Unable to create the transactional staging directory.');
		$names = array_values(array_unique([...array_keys($files), ...Renderer::OPTIONAL_FILES]));
		try {
			foreach ($names as $name) {
				$path = $this->path($name);
				if (!is_file($path)) continue;
				$previous = file_get_contents($path);
				if ($previous === false) throw new RuntimeException('Cannot write a Web Gateway file.');
				PrivateFile::replace($directory . '/' . $name, $previous);
			}
			PrivateFile::replace($this->stateDir . '/rollback.json', json_encode([$generation, $names], JSON_THROW_ON_ERROR));
		} catch (\Throwable $error) {
			if (!is_file($this->stateDir . '/rollback.json')) $this->remove($directory);
			throw $error;
		}
		try {
			foreach ($names as $name) {
				$path = $this->path($name);
				if (isset($files[$name])) {
					self::write($path, $files[$name], self::mode($name));
					$this->own($path, $name);
				} elseif (is_file($path) && !unlink($path)) {
					throw new RuntimeException('Cannot write a Web Gateway file.');
				}
			}
			foreach ([$this->fragments(), $this->confDir] as $directory) {
				@chown($directory, 'root');
				@chgrp($directory, 'squid');
				@chmod($directory, 0750);
			}
		} catch (\Throwable $error) {
			$this->restore();
			throw $error;
		}
	}

	/** The journal stays live until every file is restored or the daemon accepts its new files. */
	private function finish(bool $restore): void {
		$journal = $this->stateDir . '/rollback.json';
		$encoded = PrivateFile::read($journal, 16384);
		if ($encoded === null) return;
		[$generation, $names] = json_decode($encoded, true, flags: JSON_THROW_ON_ERROR);
		if (!is_string($generation) || !preg_match('/\Arollback-[0-9a-f]{24}\z/', $generation) || !is_array($names)) {
			throw new RuntimeException('Cannot write a Web Gateway file.');
		}
		$directory = $this->stateDir . '/' . $generation;
		if (!is_dir($directory) || is_link($directory)) throw new RuntimeException('Cannot write a Web Gateway file.');
		foreach ($names as $name) {
			if (!is_string($name) || !preg_match('/\A[a-z0-9][a-z0-9.-]*\z/', $name)) throw new RuntimeException('Cannot write a Web Gateway file.');
			if (!$restore) continue;
			$path = $this->path($name);
			if (is_file($directory . '/' . $name)) {
				$contents = file_get_contents($directory . '/' . $name);
				if ($contents === false) throw new RuntimeException('Cannot write a Web Gateway file.');
				self::write($path, $contents, self::mode($name));
				$this->own($path, $name);
			} elseif (is_file($path) && !unlink($path)) {
				throw new RuntimeException('Cannot write a Web Gateway file.');
			}
		}
		if (!unlink($journal)) throw new RuntimeException('Cannot write a Web Gateway file.');
		$this->remove($directory);
	}

	public function restore(): void {
		$this->finish(true);
	}

	private function settles(): bool {
		for ($check = 0; $check < $this->settle; ++$check) {
			usleep(250000);
			if (!$this->process->running()) {
				return false;
			}
		}
		return true;
	}

	/** The first listener as `host:port`, the address the proxy must answer on before it counts as started. */
	private static function socket(array $settings, Context $context, string $directory): string {
		$listener = (new Renderer($settings, $context))->listeners($directory)[0] ?? 'http_port 127.0.0.1:' . (int)$settings['port'];
		return preg_split('/\s+/', $listener)[1];
	}

	private function scanner(array $settings, bool $enable): void {
		if ($this->antivirus !== null) {
			($this->antivirus)($settings, $enable);
		}
	}

	/**
	 * Install the settings and start, reload or stop the proxy.
	 * @return array{state:string,running:bool}
	 */
	public function apply(array $settings, Context $context, ?bool $rawConfirmed = null): array {
		if (!$this->native) {
			return $this->status($settings);
		}
		if ($settings['enable'] !== 'on') {
			// Turning the gateway off must work even when Squid is gone; the files are written again only when it can parse them.
			$this->process->stop();
			$this->scanner($settings, false);
			try {
				$this->prepare($settings, $context, $rawConfirmed);
				$this->finish(false);
			} catch (PackageRefused) {
				// Nothing runs, so a file that cannot be staged changes nothing.
			}
			return $this->status($settings);
		}
		// A configuration Squid refuses is not installed: the running proxy keeps its files, and the settings are not saved.
		$this->restore();
		$previousSocket = null;
		if ($this->process->running() && is_file($this->confFile())) {
			$previous = file_get_contents($this->confFile());
			if (is_string($previous) && preg_match('/^(?:http|https)_port[ \t]+([^\s]+)[ \t]/m', $previous, $match)) {
				$previousSocket = $match[1];
			}
		}
		$this->prepare($settings, $context, $rawConfirmed);
		$socket = self::socket($settings, $context, $this->fragments());
		try {
			if ($settings['cache_profile'] !== 'disabled' && $this->exec([self::SQUID, '-z', '-f', $this->confFile()])[0] !== 0) {
				throw new RuntimeException('Cannot write a Web Gateway file.');
			}
			$this->scanner($settings, $settings['local_av_enable'] === 'on');
			if ($this->process->running()) {
				try {
					$this->process->reload();
					if (!$this->settles()) {
						throw new RuntimeException('Squid stopped after the reload.');
					}
				} catch (RuntimeException) {
					$this->process->stop();
					$this->process->start($socket);
				}
			} else {
				$this->process->start($socket);
			}
			if (!$this->settles()) {
				throw new RuntimeException('Squid did not stay running.');
			}
		} catch (\Throwable) {
			$this->restore();
			try {
				$this->process->stop();
				if ($previousSocket !== null) $this->process->start($previousSocket);
			} catch (RuntimeException) {
				// The previous files are back; the operator sees the stopped state.
			}
			throw new PackageRefused('The Web Gateway did not start with these settings. The previous files were restored; check Diagnostics.');
		}
		$this->finish(false);
		return $this->status($settings);
	}

	public function stop(array $settings): array {
		if ($this->native) {
			$this->process->stop();
			$this->scanner($settings, false);
		}
		return $this->status($settings);
	}

	/** Remove what holds secrets before the package goes (parent proxy login, authority key, bind passwords). */
	public function retire(): void {
		$this->restore();
		foreach (glob($this->stateDir . '/rollback-*', GLOB_ONLYDIR) ?: [] as $generation) {
			if (preg_match('/\Arollback-[0-9a-f]{24}\z/', basename($generation)) && !is_link($generation)) $this->remove($generation);
		}
		foreach (['inspection-ca.key', 'local-users', 'radius.conf', 'ldap-bind-password'] as $secret) {
			@unlink($this->fragments() . '/' . $secret);
			@unlink($this->stateDir . '/previous/' . $secret);
		}
		@unlink($this->confFile());
		@unlink($this->stateDir . '/previous/freesense.conf');
	}

	/** Parse the live configuration with Squid without touching the service. @return array{ok:bool,output:string} */
	public function test(): array {
		if (!is_file($this->confFile())) {
			return ['ok' => false, 'output' => ''];
		}
		[$code] = $this->exec([self::SQUID, '-k', 'parse', '-f', $this->confFile()]);
		return ['ok' => $code === 0, 'output' => ''];
	}

	/** The helper programs Squid needs for the identity providers and inspection. @return array<string,bool> program name => installed */
	public static function helpers(): array {
		$base = '/usr/local/libexec/squid/';
		$names = ['security_file_certgen', 'basic_ncsa_auth', 'basic_ldap_auth', 'basic_radius_auth', 'negotiate_kerberos_auth'];
		return array_combine($names, array_map(static fn(string $name): bool => is_executable($base . $name), $names));
	}
}
