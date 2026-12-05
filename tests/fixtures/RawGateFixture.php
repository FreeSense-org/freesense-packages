<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* Shared helpers of the raw-field gate tests (RawGateTest and the per-package tests): identities with chosen grants, checks, scratch files. */
use FreeSense\Auth\ApiIdentity;

function rgCheck(bool $ok, string $reason): void {
	if (!$ok) {
		throw new RuntimeException($reason);
	}
}

function rgRefuse(callable $run, string $type, string $reason): void {
	try {
		$run();
	} catch (Throwable $error) {
		if ($error instanceof $type) {
			return;
		}
		throw $error;
	}
	throw new LogicException('Accepted: ' . $reason);
}

/** An authenticated identity with exactly these stored grants (a strong grant is held only when listed). */
function rgIdentity(array $grants, string $name = 'alice', bool $readonly = false): ApiIdentity {
	$class = new ReflectionClass(ApiIdentity::class);
	$identity = $class->newInstanceWithoutConstructor();
	$class->getConstructor()->invoke($identity, $grants, [], $readonly, 'binding', $name, $name, true, false, null, false, true);
	return $identity;
}

/** A fresh scratch directory, removed by rgClean(). */
function rgScratch(): string {
	$dir = sys_get_temp_dir() . '/rg-' . bin2hex(random_bytes(6));
	mkdir($dir, 0700, true);
	return $dir;
}

function rgClean(string $dir): void {
	foreach (glob($dir . '/{,.}*', GLOB_BRACE) ?: [] as $path) {
		if (basename($path) !== '.' && basename($path) !== '..') {
			is_dir($path) && !is_link($path) ? rgClean($path) : unlink($path);
		}
	}
	if (is_dir($dir)) {
		rmdir($dir);
	}
}
