<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Tailscale;

/** The fixed argument vectors of tailscaled and tailscale. Nothing here passes through a shell. */
final class TailscaleCommands {
	public const string DAEMON = '/usr/local/bin/tailscaled';
	public const string CLI = '/usr/local/bin/tailscale';
	public const string DIRECTORY = '/var/run/freesense-tailscale';
	public const string SOCKET = self::DIRECTORY . '/tailscaled.sock';
	public const string DEVICE = 'tailscale0';
	public const string GROUP = 'Tailscale';

	/** @return list<string> */
	public static function daemon(TailscalePolicy $policy): array {
		return ['--state=' . $policy->stateDir . '/tailscaled.state', '--socket=' . self::SOCKET, '--port=' . $policy->listenPort, '--tun=' . self::DEVICE];
	}

	/** @return list<string> the whole vector of `tailscale up`; the key is read from a private file, never from the command line */
	public static function up(TailscalePolicy $policy, ?string $keyFile): array {
		$flag = static fn(bool $value): string => $value ? 'true' : 'false';
		return [self::CLI, '--socket=' . self::SOCKET, 'up', '--login-server=' . $policy->loginServer, '--advertise-exit-node=' . $flag($policy->exitNode),
			'--accept-routes=' . $flag($policy->acceptRoutes), '--accept-dns=' . $flag($policy->acceptDns),
			'--advertise-routes=' . implode(',', array_column($policy->routes, 'route')), ...($keyFile === null ? [] : ['--auth-key=file:' . $keyFile])];
	}

	/** @return array<string,array{0:string,1:list<string>}> key => [title, argument vector] of the status page sections */
	public static function statusSections(): array {
		$cli = static fn(string ...$arguments): array => ['/usr/bin/timeout', '-k', '2', '20', self::CLI, '--socket=' . self::SOCKET, ...$arguments];
		return ['status' => ['Tailscale Status', $cli('status')], 'ip' => ['Tailscale IP', $cli('ip')],
			'interface' => ['Tailscale Interface', ['/sbin/ifconfig', self::DEVICE]], 'netcheck' => ['Tailscale Netcheck', $cli('netcheck')]];
	}
}
