<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\WebGateway;

use FreeSense\Http\Packages\RawGate;

/**
 * The raw-text field of the Web Gateway: the expert directives reach squid.conf as written. Setting them needs the strong grant
 * {@see Raw::GRANT}, and the renderer writes them only while a holder has confirmed exactly this content ({@see RawGate}). The protected
 * directive list of {@see Rules::protectedDirective()} stays in force for every caller as a second line of defence.
 * Every other free-text field is checked by type (domain, network, URL, schedule, one-line text) or written to a list file, not to squid.conf.
 */
final class Raw {
	public const string GRANT = 'page-services-webgateway-advanced';
	public const array FIELDS = ['custom_options'];
	public const string NOTICE = 'The expert directives are stored but not written to Squid until a user with the Web Gateway advanced privilege confirms them.';

	public static function gate(?string $path = null): RawGate {
		return $path === null ? RawGate::forPackage(self::GRANT, 'webgateway') : new RawGate(self::GRANT, $path);
	}

	/** @param array<string,mixed> $settings @return list<string> */
	public static function items(array $settings): array {
		return RawGate::scalarItems($settings, self::FIELDS, 'settings');
	}

	/** Whether a page edits a raw field. */
	public static function onPage(string $page): bool {
		return array_intersect(self::FIELDS, array_keys(Spec::pageFields($page))) !== [];
	}
}
