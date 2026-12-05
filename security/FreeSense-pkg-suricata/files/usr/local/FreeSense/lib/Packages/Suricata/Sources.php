<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Suricata;

/** The rule sources the global settings switch on: where each archive comes from and how its files are named on the firewall. */
final class Sources {
	/** Obsolete rule categories hidden by "Hide deprecated rule categories". */
	public const array DEPRECATED = ['snort_attack-responses.rules', 'snort_backdoor.rules', 'snort_bad-traffic.rules', 'snort_botnet-cnc.rules', 'snort_chat.rules',
		'snort_ddos.rules', 'snort_dns.rules', 'snort_dos.rules', 'snort_experimental.rules', 'snort_exploit.rules', 'snort_finger.rules', 'snort_ftp.rules',
		'snort_icmp-info.rules', 'snort_icmp.rules', 'snort_imap.rules', 'snort_info.rules', 'snort_misc.rules', 'snort_multimedia.rules', 'snort_mysql.rules',
		'snort_nntp.rules', 'snort_oracle.rules', 'snort_other-ids.rules', 'snort_p2p.rules', 'snort_phishing-spam.rules', 'snort_policy.rules', 'snort_pop2.rules',
		'snort_pop3.rules', 'snort_rpc.rules', 'snort_rservices.rules', 'snort_scada.rules', 'snort_scan.rules', 'snort_shellcode.rules', 'snort_smtp.rules',
		'snort_snmp.rules', 'snort_specific-threats.rules', 'snort_spyware-put.rules', 'snort_telnet.rules', 'snort_tftp.rules', 'snort_virus.rules', 'snort_voip.rules',
		'snort_web-activex.rules', 'snort_web-attacks.rules', 'snort_web-cgi.rules', 'snort_web-client.rules', 'snort_web-coldfusion.rules', 'snort_web-frontpage.rules',
		'snort_web-iis.rules', 'snort_web-misc.rules', 'snort_web-php.rules', 'emerging-rbn-malvertisers.rules', 'emerging-rbn.rules', 'etpro-rbn-malvertisers.rules',
		'etpro-rbn.rules'];
	/** Suricata's own event rules: shipped with the engine, always available. */
	public const array DEFAULT_RULES = ['app-layer-events.rules', 'decoder-events.rules', 'dhcp-events.rules', 'dnp3-events.rules', 'dns-events.rules', 'files.rules',
		'ftp-events.rules', 'http-events.rules', 'http2-events.rules', 'ipsec-events.rules', 'kerberos-events.rules', 'modbus-events.rules', 'mqtt-events.rules',
		'nfs-events.rules', 'ntp-events.rules', 'quic-events.rules', 'rfb-events.rules', 'smb-events.rules', 'smtp-events.rules', 'ssh-events.rules',
		'stream-events.rules', 'tls-events.rules'];

	/**
	 * The enabled sources in update order: id, label, archive URL, md5 URL (null: none), file prefix and kind (`archive` or `rules`).
	 * @param string $version the Suricata version the rule sets are chosen for (`8.0.1`)
	 * @return list<array{id:string,label:string,url:string,md5:?string,prefix:string,kind:string}>
	 */
	public static function enabled(array $g, string $version): array {
		$sources = [];
		$add = static function (string $id, string $label, string $url, bool $md5, string $prefix, string $kind = 'archive') use (&$sources): void {
			$sources[] = ['id' => $id, 'label' => $label, 'url' => $url, 'md5' => $md5 ? $url . '.md5' : null, 'prefix' => $prefix, 'kind' => $kind];
		};
		if ($g['enable_etopen_rules']) {
			$add('etopen', 'Emerging Threats Open', $g['enable_etopen_custom_url'] ? $g['etopen_custom_rule_url'] : "https://rules.emergingthreats.net/open/suricata-$version/emerging.rules.tar.gz",
				true, 'emerging-');
		}
		if ($g['enable_etpro_rules']) {
			$add('etpro', 'Emerging Threats Pro', $g['enable_etpro_custom_url'] ? $g['etpro_custom_rule_url'] : "https://rules.emergingthreatspro.com/{$g['etprocode']}/suricata-$version/etpro.rules.tar.gz",
				true, 'etpro-');
		}
		if ($g['enable_vrt_rules']) {
			$custom = $g['enable_snort_custom_url'];
			$add('snort', 'Snort Subscriber', $custom ? $g['snort_custom_url'] : "https://www.snort.org/rules/{$g['snort_rules_file']}?oinkcode={$g['oinkcode']}", false, 'snort_');
			$sources[array_key_last($sources)]['md5'] = $custom ? $g['snort_custom_url'] . '.md5' : "https://www.snort.org/rules/{$g['snort_rules_file']}.md5?oinkcode={$g['oinkcode']}";
		}
		if ($g['snortcommunityrules']) {
			$add('gplv2', 'Snort GPLv2 Community', $g['enable_gplv2_custom_url'] ? $g['gplv2_custom_url'] : 'https://www.snort.org/downloads/community/community-rules.tar.gz', true, 'GPLv2_');
		}
		if ($g['enable_feodo_botnet_c2_rules']) {
			$add('feodo', 'Feodo Tracker', 'https://feodotracker.abuse.ch/downloads/feodotracker.tar.gz', true, '');
		}
		if ($g['enable_abuse_ssl_blacklist_rules']) {
			$add('sslbl', 'abuse.ch SSL Blacklist', 'https://sslbl.abuse.ch/blacklist/sslblacklist_tls_cert.tar.gz', true, '');
		}
		if ($g['enable_extra_rules']) {
			foreach ($g['extra_rules'] as $rule) {
				$add('extra-' . $rule['name'], 'Extra rules ' . $rule['name'], $rule['url'], $rule['md5'], 'extrarule-' . $rule['name'] . '-', str_ends_with($rule['url'], '.rules') ? 'rules' : 'archive');
			}
		}
		return $sources;
	}

	/** The rule file prefixes of the sources that are switched off, so their category files can be dropped from the interfaces. @return list<string> */
	public static function disabledPrefixes(array $g): array {
		$off = [];
		if (!$g['enable_vrt_rules']) $off[] = 'snort_';
		if (!$g['snortcommunityrules']) $off[] = 'GPLv2_';
		if (!$g['enable_etopen_rules']) $off[] = 'emerging-';
		if (!$g['enable_etpro_rules']) $off[] = 'etpro-';
		if (!$g['enable_feodo_botnet_c2_rules']) $off[] = 'feodotracker';
		if (!$g['enable_abuse_ssl_blacklist_rules']) $off[] = 'sslblacklist_tls_cert';
		$names = $g['enable_extra_rules'] ? array_column($g['extra_rules'], 'name') : [];
		if ($names === []) $off[] = 'extrarule-';
		return $off;
	}

	/** Whether a category file belongs to a switched-off source. */
	public static function disabled(array $g, string $file): bool {
		foreach (self::disabledPrefixes($g) as $prefix) {
			if (str_starts_with($file, $prefix)) return true;
		}
		if (str_starts_with($file, 'extrarule-')) {
			return !array_any($g['enable_extra_rules'] ? $g['extra_rules'] : [], static fn(array $r): bool => str_starts_with($file, 'extrarule-' . $r['name'] . '-'));
		}
		return false;
	}
}
