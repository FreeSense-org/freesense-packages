<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Fleet;

use FreeSense\Fleet\FactorySeed;
use FreeSense\Validation\InvalidField;
use RuntimeException;

/** The web join flow: turn a pasted invitation into the staged Factory seed that NodeEnrollment consumes. */
final class NodeJoin {
	private const array TRANSPORTS = ['tunnel' => 'Fleet tunnel', 'tailscale' => 'Tailscale', 'direct' => 'Direct'];

	/** Check a pasted invitation without touching the controller or the disk. */
	public static function check(#[\SensitiveParameter] string $invitation, #[\SensitiveParameter] string $key = ''): array {
		$read = self::read($invitation);
		$seed = FactorySeed::parse(json_encode(self::record($read['link']), JSON_THROW_ON_ERROR), time());
		$typed = trim($key) !== '' ? $key : $read['key'];
		return ['controller' => 'https://' . $seed->authority, 'transport' => $seed->transport, 'transportLabel' => self::TRANSPORTS[$seed->transport],
			'fingerprint' => $seed->fingerprint, 'keyInInvitation' => $read['key'] !== null, 'keyValid' => $typed !== null && FactorySeed::keyData($typed) !== null];
	}

	/** @return array{0:string,1:string} the seed JSON to stage and the join key to type */
	public static function seed(#[\SensitiveParameter] string $invitation, #[\SensitiveParameter] string $key = ''): array {
		$read = self::read($invitation);
		$typed = trim($key) !== '' ? trim($key) : $read['key'];
		if ($typed === null) throw new InvalidField('join_key', 'Enter the join key.');
		if (FactorySeed::keyData($typed) === null) throw new InvalidField('join_key', 'The join key is not valid. Check it for typing mistakes.');
		$json = json_encode(self::record($read['link']), JSON_THROW_ON_ERROR);
		FactorySeed::parse($json, time());
		return [$json, $typed];
	}

	private static function read(#[\SensitiveParameter] string $invitation): array {
		return FactorySeed::invitation($invitation) ?? throw new InvalidField('invitation', 'This is not a Fleet invitation. Paste the link and key the controller showed.');
	}

	/** An invitation always starts an attended join: the key is typed, never stored in the seed. */
	private static function record(#[\SensitiveParameter] string $link): array {
		return ['version' => 1, 'mode' => 'attended', 'link' => $link];
	}

	/** Stage the seed for NodeEnrollment::request() and report the one it replaced so a failed attempt can restore it. */
	public static function stage(NodeFiles $files, #[\SensitiveParameter] string $json): ?string {
		if ($files->read($files->pending) !== null) throw new RuntimeException('A Fleet enrollment is already pending. Resume or cancel it.');
		$previous = $files->read($files->seed);
		$files->stage($json);
		return $previous;
	}

	public static function unstage(NodeFiles $files, #[\SensitiveParameter] ?string $previous): void {
		if ($previous === null) $files->remove($files->seed);
		else $files->stage($previous);
	}
}
