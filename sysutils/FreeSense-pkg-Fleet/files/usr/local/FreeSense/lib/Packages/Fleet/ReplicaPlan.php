<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Fleet;

/** Pure: which copies a firewall should hold and what to change to get there. */
final class ReplicaPlan {
	public static function configId(string $archive): string {
		return 'cfg.' . $archive;
	}

	/**
	 * @param array<string,string> $blobs archive id => sha256 of the sealed file
	 * @param ?array{id:string,sha256:string} $self newest controller backup
	 * @return array<string,string> item id => sha256
	 */
	public static function wanted(array $blobs, ?array $self, ?string $envelopeSha): array {
		$wanted = [];
		foreach ($blobs as $archive => $sha) $wanted[self::configId((string)$archive)] = $sha;
		if ($self !== null) $wanted[$self['id']] = $self['sha256'];
		if ($envelopeSha !== null) $wanted['ctl.recovery'] = $envelopeSha;
		return $wanted;
	}

	/**
	 * Only identifiers that Fleet writes are ever removed from a firewall.
	 * @param array<string,string> $wanted
	 * @param array<string,string> $held
	 * @return array{0:list<string>,1:list<string>} items to send and items to remove
	 */
	public static function steps(array $wanted, array $held): array {
		$send = [];
		foreach ($wanted as $id => $sha) if (!isset($held[$id]) || !hash_equals($sha, (string)$held[$id])) $send[] = $id;
		$remove = [];
		foreach ($held as $id => $sha) if (!isset($wanted[$id]) && preg_match('/\A(?:cfg|ctl)\./', (string)$id)) $remove[] = (string)$id;
		return [$send, $remove];
	}
}
