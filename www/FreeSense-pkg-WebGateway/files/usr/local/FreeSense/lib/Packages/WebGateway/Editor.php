<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\WebGateway;

use FreeSense\Network\IpLiteral;
use FreeSense\Validation\InvalidField;

/**
 * Turns a submitted page into the stored settings and checks the whole configuration, as the pinned package did on every save:
 * a page can be refused for a problem another page left behind, and the first problem names its field.
 */
final class Editor {
	/**
	 * @param array<string,mixed> $current the stored settings
	 * @param array<string,mixed> $input the fields the page submitted (the revision is already checked)
	 * @return array<string,mixed> the new settings
	 */
	public static function apply(array $current, string $page, array $input, Context $context): array {
		$fields = Spec::pageFields($page);
		$clear = ($input['upstream_password_clear'] ?? false) === true;
		unset($input['upstream_password_clear']);
		if (array_diff_key($input, $fields) !== []) {
			throw new \InvalidArgumentException('Unexpected Web Gateway settings.');
		}
		$settings = $current;
		foreach ($fields as $name => $field) {
			if (!array_key_exists($name, $input) || ($field['type'] === 's' && $input[$name] === '')) {
				continue;
			}
			$settings[$name] = self::normalize($name, $field, $input[$name]);
		}
		if ($page === 'cache' && $clear) {
			$settings['upstream_password'] = '';
		}
		self::validate($settings, $context);
		return $settings;
	}

	private static function normalize(string $name, array $field, mixed $value): mixed {
		switch ($field['type']) {
			case 'b':
				return $value === true || $value === 'on' ? 'on' : '';
			case 'n':
				$text = is_int($value) ? (string)$value : (is_string($value) ? trim($value) : '');
				if (preg_match('/\A[0-9]{1,10}\z/', $text) !== 1 || (int)$text < $field['min'] || (int)$text > $field['max']) {
					throw new InvalidField($name, 'Enter a whole number within the allowed range.');
				}
				return (string)(int)$text;
			case 'e':
				if (!is_string($value) || !in_array($value, $field['choices'], true)) {
					throw new InvalidField($name, 'Select a listed value.');
				}
				return $value;
			case 'l':
				if (!is_array($value) || !array_is_list($value) || array_any($value, static fn(mixed $item): bool => !is_string($item))) {
					throw new InvalidField($name, 'Select from the listed values.');
				}
				return array_values(array_unique(array_filter(array_map('trim', $value), static fn(string $item): bool => $item !== '')));
			case 'x':
				return self::text($name, $field, $value);
			default:
				if (!is_string($value) || strlen($value) > ($field['max'] ?? 256) || preg_match('/[\x00-\x1f\x7f]/', $value) === 1) {
					throw new InvalidField($name, 'Enter a single line of text.');
				}
				return $field['type'] === 's' ? $value : trim($value);
		}
	}

	private static function text(string $name, array $field, mixed $value): string {
		if (!is_string($value) || strlen($value) > $field['max'] || str_contains($value, "\0")) {
			throw new InvalidField($name, 'The text is too long or not text.');
		}
		return match ($field['rule']) {
			'domains' => Rules::normalizeDomains($value, $name),
			'networks' => Rules::normalizeNetworks($value, $name),
			default => str_replace("\r\n", "\n", trim($value)),
		};
	}

	/** The cross-field rules of the whole configuration. */
	public static function validate(array $settings, Context $context): void {
		foreach (Spec::fields() as $name => $field) {
			self::normalize($name, $field, $settings[$name]);
		}
		$modes = $settings['listener_modes'];
		$interfaces = $settings['interfaces'];
		if ($settings['enable'] === 'on' && ($interfaces === [] || $modes === [])) {
			throw new InvalidField('interfaces', 'Select at least one client interface and listener mode before enabling the Web Gateway.');
		}
		foreach ($interfaces as $role) {
			if (!isset($context->roles[$role])) {
				throw new InvalidField('interfaces', 'Unknown or unsafe listener interface: ' . $role);
			}
		}
		foreach ($modes as $mode) {
			if (!in_array($mode, Spec::MODES, true)) {
				throw new InvalidField('listener_modes', 'Unknown listener mode.');
			}
		}
		$port = (int)$settings['port'];
		if (in_array($port, [Spec::HTTP_INTERCEPT, Spec::HTTPS_INTERCEPT], true)) {
			throw new InvalidField('port', 'The ports 3129 and 3130 belong to the transparent listeners.');
		}
		$inspection = in_array($settings['tls_mode'], ['selective', 'full'], true);
		if ($inspection && $settings['tls_ack'] !== 'on') {
			throw new InvalidField('tls_ack', 'Acknowledge the legal and operational impact before enabling TLS inspection.');
		}
		if ($inspection && $context->ca($settings['caref']) === null) {
			throw new InvalidField('caref', 'TLS inspection requires an internal certificate authority with its private key.');
		}
		if (in_array('intercept_https', $modes, true) && !$inspection) {
			throw new InvalidField('listener_modes', 'Transparent HTTPS interception requires Selective or Full inspection. Tunnel-only HTTPS remains available through the explicit proxy.');
		}
		if ($settings['auth_mode'] !== 'none' && !in_array('explicit', $modes, true)) {
			throw new InvalidField('auth_mode', 'Proxy authentication requires an explicit listener. Transparent listeners cannot authenticate browsers reliably.');
		}
		if (in_array($settings['auth_mode'], ['ldap', 'radius'], true) && ($context->serverTypes()[$settings['auth_server']] ?? null) !== $settings['auth_mode']) {
			throw new InvalidField('auth_server', 'Select a matching FreeSense authentication server.');
		}
		if ($settings['auth_mode'] === 'kerberos' && ($settings['kerberos_principal'] === '' || $settings['kerberos_keytab'] === '')) {
			throw new InvalidField('kerberos_principal', 'Kerberos authentication requires a service principal and keytab path.');
		}
		if ($settings['auth_mode'] === 'kerberos' && !str_starts_with($settings['kerberos_keytab'], '/')) {
			throw new InvalidField('kerberos_keytab', 'Enter an absolute path.');
		}
		if (preg_match('/["\\\\]/', $settings['auth_realm']) === 1) {
			throw new InvalidField('auth_realm', 'The realm cannot contain quotes or backslashes.');
		}
		if ($settings['icap_enable'] === 'on' && $settings['icap_req_url'] === '' && $settings['icap_resp_url'] === '') {
			throw new InvalidField('icap_req_url', 'Configure at least one ICAP request or response service URL.');
		}
		foreach (['icap_req_url', 'icap_resp_url'] as $name) {
			if ($settings[$name] !== '' && !Rules::validIcapUrl($settings[$name])) {
				throw new InvalidField($name, 'ICAP URLs must be complete icap:// or icaps:// URLs without embedded credentials, query parameters, or whitespace.');
			}
		}
		if ($settings['local_av_enable'] === 'on' && !$context->companion) {
			throw new InvalidField('local_av_enable', 'Install the Web Gateway Local Antivirus companion before enabling local scanning.');
		}
		if ($settings['upstream_enable'] === 'on' && !Rules::host($settings['upstream_host'])) {
			throw new InvalidField('upstream_host', 'The upstream proxy host must be a hostname or IP address.');
		}
		if ($settings['feeds_enable'] === 'on') {
			$urls = Rules::lines($settings['feed_urls']);
			if ($urls === []) {
				throw new InvalidField('feed_urls', 'Enable scheduled feed updates only after configuring at least one HTTPS feed URL.');
			}
		}
		foreach (Rules::lines($settings['feed_urls']) as $url) {
			if (!Rules::validFeedUrl($url)) {
				throw new InvalidField('feed_urls', 'Feed URLs must use HTTPS without embedded credentials: ' . $url);
			}
		}
		foreach (Rules::lines($settings['schedules']) as $schedule) {
			if (!Rules::validSchedule($schedule)) {
				throw new InvalidField('schedules', 'Invalid blocked schedule definition: ' . $schedule);
			}
		}
		if (Rules::protectedDirective($settings['custom_options'])) {
			throw new InvalidField('custom_options', 'Custom options contain a protected directive. FreeSense manages listeners, includes, helper programs, runtime identity, PID handling, and terminal access policy.');
		}
		foreach (Rules::lines($settings['additional_client_networks']) as $network) {
			if (IpLiteral::parse($network) === null) {
				throw new InvalidField('additional_client_networks', 'Invalid additional client address or network: ' . $network);
			}
		}
	}
}
