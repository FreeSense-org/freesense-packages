<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Frr;

use Closure;
use DOMDocument;
use DOMXPath;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\System\AtomicTextFile;
use FreeSense\System\CommandOutput;
use FreeSense\Config\PrivateFile;
use FreeSense\Http\Packages\RawGate;
use RuntimeException;

/**
 * Turns the saved forms into the files the FRR port reads and starts, reloads or stops its daemons.
 * Every external effect is a constructor argument: tests use a temporary directory and a recording runner.
 */
final readonly class Service {
	public const string ETC = '/usr/local/etc/frr';
	public const string WAITING = 'FRR applied the saved configuration without the raw configuration, which is waiting for confirmation.';
	public const string RC_CONF = '/usr/local/etc/rc.conf.d/frr';
	private Closure $run;

	/** @param ?Closure(list<string>): int $run runs an absolute command and returns its exit code */
	public function __construct(private string $etc = self::ETC, private string $rcConf = self::RC_CONF, ?Closure $run = null, private ?Closure $running = null,
		private string $rcScript = '/usr/local/etc/rc.d/frr', private string $setkey = '/sbin/setkey', private string $keyDirectory = '/var/db/freesense-frr', private ?RawGate $gate = null) {
		$this->run = $run ?? static function (array $argv): int {
			if (!is_executable($argv[0])) {
				throw new RuntimeException('A required FRR program is not installed.');
			}
			return CommandOutput::read($argv)->exitCode;
		};
	}

	/** @return array<string,array> form id => stored record or list */
	public static function data(DOMDocument $doc): array {
		$data = [];
		foreach (array_keys(Spec::forms()) as $id) {
			$data[$id] = Store::read($doc, $id);
		}
		return $data;
	}

	private static function renderer(DOMDocument $doc, bool $raw): Renderer {
		$path = new DOMXPath($doc);
		$text = static fn(string $query): string => trim((string)$path->evaluate('string(' . $query . ')'));
		$hostname = $text('/*/system/hostname') ?: 'freesense';
		$domain = $text('/*/system/domain');
		if (!Rules::printable($hostname) || !Rules::printable($domain)) {
			throw new RuntimeException('Invalid FRR host name.');
		}
		$devices = InterfaceBinding::diagnosticAssignments($doc);
		$addresses = [];
		foreach (array_keys($devices) as $role) {
			if (!preg_match('/\A[a-z][a-z0-9_]*\z/', $role)) {
				continue;
			}
			$address = $text('/*/interfaces/' . $role . '/ipaddr');
			$length = $text('/*/interfaces/' . $role . '/subnet');
			if (Rules::ipv4($address) && ctype_digit($length) && (int)$length <= 32) {
				$addresses[$role] = [$address, (int)$length];
			}
		}
		$gateways = [];
		foreach ($path->query('/*/gateways/gateway_item') ?: [] as $item) {
			$name = trim((string)$path->evaluate('string(name)', $item));
			$address = trim((string)$path->evaluate('string(gateway)', $item));
			if ($name !== '' && Rules::ip($address)) {
				$gateways[$name] = $address;
			}
		}
		$rawText = [];
		foreach (['zebra', 'bgpd', 'ospfd', 'ospf6d', 'ripd', 'bfdd'] as $daemon) {
			$rawText[$daemon] = $raw ? Store::rawDaemon($doc, $daemon) : '';
		}
		$context = Context::fromDocument($doc);
		$data = self::data($doc);
		if (!$raw) {
			$data['raw']['frr'] = '';
		}
		foreach (Spec::forms() as $id => $form) {
			$clean = static fn(array $record): array => Editor::normalize($form['fields'], $record, $context);
			$data[$id] = $form['kind'] === 'record' ? $clean($data[$id]) : array_map($clean, $data[$id]);
		}
		return new Renderer($data, $devices, $rawText, $domain === '' ? $hostname : $hostname . '.' . $domain, $addresses, $gateways);
	}

	/** Only the integrated configuration needs to be readable by the routing daemons. */
	private static function daemonConfig(string $path, string $content): void {
		(new AtomicTextFile())->write($path, $content, 0600);
		if (PHP_OS === 'FreeBSD' && (!chgrp($path, 'frr') || !chmod($path, 0640))) {
			throw new RuntimeException('Could not set FRR configuration permissions.');
		}
	}

	private function execute(array $argv): void {
		if (($this->run)($argv) !== 0) {
			throw new RuntimeException('An FRR service operation failed.');
		}
	}

	/** Whether the raw content of the document may be rendered: there is none, or a holder confirmed exactly this content on this appliance. */
	public static function rawTrusted(DOMDocument $doc, ?RawGate $gate = null): bool {
		return ($gate ?? Raw::gate())->trusted(Raw::items($doc));
	}

	/** @return array{conf:?string,rc:string,daemons:list<string>,md5:array,skipped:bool} what apply() writes, without writing it; unconfirmed raw content is left out */
	public static function plan(DOMDocument $doc, ?RawGate $gate = null): array {
		$trusted = self::rawTrusted($doc, $gate);
		$renderer = self::renderer($doc, $trusted);
		$daemons = $renderer->daemons();
		$rc = $daemons === [] ? '' : "frr_enable=\"YES\"\nfrr_vtysh_boot=\"YES\"\n";
		foreach ($renderer->modules() as $daemon => $flags) {
			$rc .= $daemon . '_flags="' . $flags . "\"\n";
		}
		return ['conf' => $renderer->render(), 'rc' => $daemons === [] ? '' : $rc . 'frr_daemons="' . implode(' ', $daemons) . "\"\n", 'daemons' => $daemons,
			'md5' => $daemons === [] ? ['', ''] : $renderer->tcpMd5(), 'skipped' => !$trusted];
	}

	/**
	 * Write the configuration and make the running daemons match it: stop when FRR is off, restart when the daemon set or its
	 * arguments changed, otherwise reload in place.
	 */
	public function apply(DOMDocument $doc, bool $forceRestart = false): string {
		$plan = self::plan($doc, $this->gate);
		if (!is_dir($this->etc) && !mkdir($this->etc, 0750, true)) {
			throw new RuntimeException('Cannot create the FRR configuration directory.');
		}
		$etc = lstat($this->etc);
		if ($etc === false || realpath($this->etc) !== $this->etc || $etc['uid'] !== 0 || ($etc['mode'] & 0022) !== 0) {
			throw new RuntimeException('Unsafe FRR configuration directory.');
		}
		if (PHP_OS === 'FreeBSD' && !chgrp($this->etc, 'frr')) {
			throw new RuntimeException('Could not set FRR configuration permissions.');
		}
		[$add, $delete] = $plan['md5'];
		if (!is_dir($this->keyDirectory) && !mkdir($this->keyDirectory, 0700, true)) {
			throw new RuntimeException('Cannot create the FRR key directory.');
		}
		$directory = lstat($this->keyDirectory);
		if ($directory === false || realpath($this->keyDirectory) !== $this->keyDirectory
			|| ($directory['mode'] & 0177777) !== 0040700 || $directory['uid'] !== 0) {
			throw new RuntimeException('Unsafe FRR key directory.');
		}
		$removeFile = $this->keyDirectory . '/delete.conf';
		$addFile = $this->keyDirectory . '/add.conf';
		if ((PrivateFile::read($removeFile, 4194304) ?? '') !== '') {
			$this->execute([$this->setkey, '-f', $removeFile]);
		}
		PrivateFile::replace($removeFile, $delete);
		if ($add !== '') {
			PrivateFile::replace($addFile, $add);
			try {
				$this->execute([$this->setkey, '-f', $addFile]);
			} finally {
				unlink($addFile);
			}
		}
		if ($plan['conf'] === null) {
			$this->execute([$this->rcScript, 'onestop']);
			foreach (['frr.conf', 'vtysh.conf'] as $file) {
				@unlink($this->etc . '/' . $file);
			}
			@unlink($this->rcConf);
			return 'FRR is switched off and stopped.';
		}
		self::daemonConfig($this->etc . '/frr.conf', $plan['conf']);
		self::daemonConfig($this->etc . '/vtysh.conf', "service integrated-vtysh-config\n");
		$previous = is_file($this->rcConf) ? (string)file_get_contents($this->rcConf) : '';
		$running = $this->running === null ? false : ($this->running)($plan['daemons']);
		if ($forceRestart || $previous !== $plan['rc'] || !$running) {
			if (!is_dir(dirname($this->rcConf)) && !mkdir(dirname($this->rcConf), 0755, true)) {
				throw new RuntimeException('Cannot create the rc configuration directory.');
			}
			(new AtomicTextFile())->write($this->rcConf, $plan['rc']);
			$this->execute([$this->rcScript, 'onerestart']);
			return $plan['skipped'] ? self::WAITING : 'FRR restarted with the saved configuration.';
		}
		$this->execute(['/usr/local/sbin/frr-reload']);
		return $plan['skipped'] ? self::WAITING : 'FRR reloaded the saved configuration.';
	}

	/** Stop the daemons and take the rc settings away (package removal). */
	public function stop(): void {
		$this->execute([$this->rcScript, 'onestop']);
	}
}
