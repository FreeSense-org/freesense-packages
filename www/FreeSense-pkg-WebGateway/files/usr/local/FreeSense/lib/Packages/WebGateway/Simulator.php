<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\WebGateway;

/** "Simulate a decision" of the Policies page: the saved allow, block, feed and TLS lists applied to one destination, nothing sent. */
final class Simulator {
	/**
	 * @param list<string> $feedDomains the compiled threat feed
	 * @return array{host:string,action:string,rule:string,rule_kind:string,tls:string,policy:string}
	 */
	public static function decide(array $settings, array $feedDomains, string $host): array {
		$host = strtolower(rtrim(trim($host), '.'));
		$action = $settings['policy_mode'] === 'allowlist' ? 'block' : 'allow';
		$rule = '';
		$kind = 'default';
		foreach (Rules::lines($settings['blocked_domains']) as $domain) {
			if (Rules::matches($host, $domain)) {
				[$action, $rule, $kind] = ['block', $domain, 'blocked'];
				break;
			}
		}
		foreach ($feedDomains as $domain) {
			if (Rules::matches($host, $domain)) {
				[$action, $rule, $kind] = ['block', $domain, 'feed'];
				break;
			}
		}
		foreach (Rules::lines($settings['allowed_domains']) as $domain) {
			if (Rules::matches($host, $domain)) {
				[$action, $rule, $kind] = ['allow', $domain, 'allowed'];
				break;
			}
		}
		$tls = match ($settings['tls_mode']) { 'full' => 'inspect', 'selective' => 'splice', default => 'tunnel' };
		foreach (Rules::lines($settings['inspect_domains']) as $domain) {
			if (Rules::matches($host, $domain)) {
				$tls = 'inspect';
			}
		}
		foreach ([...Rules::lines($settings['splice_domains']), ...Renderer::SPLICE] as $domain) {
			if (Rules::matches($host, $domain)) {
				$tls = $settings['tls_mode'] === 'tunnel' ? 'tunnel' : 'splice';
			}
		}
		return ['host' => $host, 'action' => $action, 'rule' => $rule, 'rule_kind' => $kind, 'tls' => $tls, 'policy' => $settings['policy_mode']];
	}
}
