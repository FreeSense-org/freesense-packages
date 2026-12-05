<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\WebGateway;

/** The proxy process as the service sees it: native on an appliance, recorded in tests. */
interface ProxyProcess {
	public function running(): bool;

	/** Start the proxy and return once it answers on `$socket` (`host:port`), or throw. */
	public function start(string $socket): void;

	public function stop(): void;

	/** Make a running proxy read its configuration again. */
	public function reload(): void;
}
