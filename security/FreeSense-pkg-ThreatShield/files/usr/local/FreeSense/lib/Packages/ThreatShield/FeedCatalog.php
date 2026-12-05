<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\ThreatShield;

/** Curated DNS block and allow lists. A preset is switched on by the protection levels it names; an empty level list is an optional add-on. */
final class FeedCatalog {
	public const array LEVELS = ['light' => 'Light', 'normal' => 'Normal', 'aggressive' => 'Aggressive'];
	public const array LEVEL_HELP = [
		'light' => 'Ads and phishing with very few false positives.',
		'normal' => 'Ads, trackers and phishing. Recommended for most networks.',
		'aggressive' => 'Adds threat intelligence and DoH/VPN bypass domains; may block a few legitimate sites.',
	];
	public const array INTERVALS = ['6hours' => 6, '12hours' => 12, 'daily' => 24, 'weekly' => 168];

	/** @return array<string,array{name:string,url:string,kind:string,category:string,levels:list<string>}> */
	public static function presets(): array {
		$hagezi = 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/';
		$ads = 'Ads & tracking';
		return [
			'adguard_dns' => ['name' => 'AdGuard DNS filter', 'url' => 'https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt',
				'kind' => 'block', 'category' => $ads, 'levels' => ['light', 'normal']],
			'hagezi_light' => ['name' => 'HaGeZi Light', 'url' => $hagezi . 'light.txt', 'kind' => 'block', 'category' => $ads, 'levels' => ['light']],
			'hagezi_multi' => ['name' => 'HaGeZi Multi Normal', 'url' => $hagezi . 'multi.txt', 'kind' => 'block', 'category' => $ads, 'levels' => ['normal']],
			'hagezi_pro' => ['name' => 'HaGeZi Pro', 'url' => $hagezi . 'pro.txt', 'kind' => 'block', 'category' => $ads, 'levels' => []],
			'hagezi_proplus' => ['name' => 'HaGeZi Pro++', 'url' => $hagezi . 'pro.plus.txt', 'kind' => 'block', 'category' => $ads, 'levels' => ['aggressive']],
			'oisd_small' => ['name' => 'OISD Small', 'url' => 'https://small.oisd.nl', 'kind' => 'block', 'category' => $ads, 'levels' => []],
			'oisd_big' => ['name' => 'OISD Big', 'url' => 'https://big.oisd.nl', 'kind' => 'block', 'category' => $ads, 'levels' => ['aggressive']],
			'phishing_army' => ['name' => 'Phishing Army extended', 'url' => 'https://phishing.army/download/phishing_army_blocklist_extended.txt',
				'kind' => 'block', 'category' => 'Phishing & malware', 'levels' => ['light', 'normal', 'aggressive']],
			'hagezi_tif' => ['name' => 'HaGeZi Threat Intelligence (medium)', 'url' => $hagezi . 'tif.medium.txt',
				'kind' => 'block', 'category' => 'Phishing & malware', 'levels' => ['aggressive']],
			'hagezi_bypass' => ['name' => 'HaGeZi DoH, VPN and proxy bypass', 'url' => $hagezi . 'doh-vpn-proxy-bypass.txt',
				'kind' => 'block', 'category' => 'Anti-bypass', 'levels' => ['aggressive']],
			'stevenblack' => ['name' => 'Steven Black unified hosts', 'url' => 'https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts',
				'kind' => 'block', 'category' => 'Ads & malware', 'levels' => []],
			'hagezi_referral' => ['name' => 'HaGeZi referral allowlist', 'url' => $hagezi . 'whitelist-referral.txt',
				'kind' => 'allow', 'category' => 'Fewer false positives', 'levels' => ['normal', 'aggressive']],
		];
	}

	/** A stored list record from a preset. */
	public static function record(string $preset, bool $enabled): ?array {
		$entry = self::presets()[$preset] ?? null;
		return $entry === null ? null : ['id' => self::identifier($entry['url']), 'name' => $entry['name'], 'url' => $entry['url'], 'enabled' => $enabled,
			'category' => $entry['category'], 'kind' => $entry['kind'], 'preset' => $preset];
	}

	/** The stable list identifier of an address: eight hex digits. */
	public static function identifier(string $url): string {
		return substr(md5($url), 0, 8);
	}

	/** Lists for a protection level: presets of that level on, other presets off, custom lists untouched. */
	public static function applyLevel(array $feeds, string $level): array {
		$presets = self::presets();
		$out = $present = [];
		foreach ($feeds as $feed) {
			$preset = $feed['preset'] ?? '';
			if ($preset !== '' && isset($presets[$preset])) {
				$feed['enabled'] = in_array($level, $presets[$preset]['levels'], true);
				$present[$preset] = true;
			}
			$out[] = $feed;
		}
		foreach ($presets as $name => $entry) {
			if (!isset($present[$name]) && in_array($level, $entry['levels'], true)) $out[] = self::record($name, true);
		}
		return $out;
	}

	public static function defaults(): array {
		$feeds = [];
		foreach (self::presets() as $name => $entry) {
			if (in_array('normal', $entry['levels'], true)) $feeds[] = self::record($name, true);
		}
		return $feeds;
	}
}
