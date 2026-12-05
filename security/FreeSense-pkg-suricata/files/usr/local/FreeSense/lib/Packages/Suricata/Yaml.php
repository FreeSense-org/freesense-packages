<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Suricata;

/**
 * The `suricata.yaml` of one interface instance, built from the saved settings (Spec names) as data and written by one small
 * dumper: no setting is pasted into text, so a value cannot add keys of its own. Only the pass-through lines are taken as written
 * (each one is checked by Config) and only while `$ctx['passthru']` says a holder of the advanced privilege confirmed them ({@see Raw}); by default they are left out.
 */
final class Yaml {
	/** @param array $row the interface record @param array $global the global settings @param array{dir:string,logDir:string,device:string,home:list<string>,external:?list<string>,rulesFile:string,configDir:string,passthru?:bool} $ctx */
	public static function render(array $row, array $global, array $ctx): string {
		$bool = static fn(string $key): bool => (bool)$row[$key];
		$home = '[' . implode(',', $ctx['home'] === [] ? ['192.168.0.0/16', '10.0.0.0/8', '172.16.0.0/12'] : $ctx['home']) . ']';
		$external = $ctx['external'] === null ? '!$HOME_NET' : '[' . implode(',', $ctx['external']) . ']';
		$eve = self::eve($row);
		$outputs = [
			['fast' => ['enabled' => false, 'filename' => 'fast.log', 'append' => true]],
			['eve-log' => ['enabled' => $bool('enable_eve_log')] + $eve],
			['http-log' => ['enabled' => $bool('enable_http_log'), 'filename' => 'http.log', 'append' => $bool('append_http_log'), 'extended' => $bool('http_log_extended'),
				'filetype' => $row['http_log_filetype']] + ($row['http_log_filetype'] === 'regular' || $row['http_log_socket'] === '' ? [] : ['filename' => $row['http_log_socket']])],
			['tls-log' => ['enabled' => $bool('enable_tls_log'), 'filename' => 'tls.log', 'append' => $bool('append_tls_log'), 'extended' => $bool('tls_log_extended'),
				'session-resumption' => $bool('tls_session_resumption'), 'filetype' => $row['tls_log_filetype']]],
			['tls-store' => ['enabled' => $bool('enable_tls_store'), 'certs-log-dir' => 'certs']],
			['pcap-log' => ['enabled' => $bool('enable_pcap_log'), 'filename' => 'log.pcap', 'limit' => $row['max_pcap_log_size'] . 'mb', 'max-files' => $row['max_pcap_log_files'],
				'compression' => 'none', 'mode' => 'normal', 'use-stream-depth' => $bool('pcap_use_stream_depth'), 'honor-pass-rules' => $bool('pcap_honor_pass_rules'),
				'conditional' => $row['pcap_log_conditional'], 'dir' => $ctx['logDir'] . '/pcap']],
			['file-store' => ['version' => 2, 'enabled' => $bool('enable_file_store'), 'dir' => $row['file_store_logdir'] !== '' ? $row['file_store_logdir'] : $ctx['logDir'] . '/filestore',
				'force-magic' => false, 'force-hash' => []]],
			['stats' => ['enabled' => $bool('enable_stats_log'), 'filename' => 'stats.log', 'append' => $bool('append_stats_log'), 'totals' => true, 'threads' => false]],
			['syslog' => ['enabled' => $bool('alertsystemlog'), 'facility' => $row['alertsystemlog_facility'], 'level' => ucfirst($row['alertsystemlog_priority'])]],
		];
		if ($bool('enable_telegraf_stats') && $row['suricata_telegraf_unix_socket_name'] !== '') {
			$outputs[] = ['eve-log' => ['enabled' => true, 'filetype' => 'unix_stream', 'filename' => $row['suricata_telegraf_unix_socket_name'], 'types' => [['stats' => ['totals' => true, 'threads' => false, 'deltas' => false]]]]];
		}
		$logging = ['default-log-level' => $bool('enable_verbose_logging') ? 'info' : 'notice', 'outputs' => [
			['console' => ['enabled' => true]],
			['file' => ['enabled' => true, 'level' => $bool('enable_verbose_logging') ? 'info' : 'notice', 'filename' => 'suricata.log']],
			['syslog' => ['enabled' => (bool)$global['log_to_systemlog'], 'facility' => $global['log_to_systemlog_facility'], 'format' => '[%i] <%d> -- ']],
		]];
		$protocols = [];
		foreach (['bittorrent' => 'bittorrent-dht', 'dcerpc' => 'dcerpc', 'dhcp' => 'dhcp', 'enip' => 'enip', 'ftp' => 'ftp', 'http2' => 'http2', 'ikev2' => 'ike', 'imap' => 'imap',
			'krb5' => 'krb5', 'mqtt' => 'mqtt', 'msn' => 'msn', 'nfs' => 'nfs', 'ntp' => 'ntp', 'pgsql' => 'pgsql', 'quic' => 'quic', 'rfb' => 'rfb', 'rdp' => 'rdp', 'sip' => 'sip',
			'smb' => 'smb', 'snmp' => 'snmp', 'ssh' => 'ssh', 'telnet' => 'telnet', 'tftp' => 'tftp'] as $key => $name) {
			$protocols[$name] = ['enabled' => $row["{$key}_parser"]];
		}
		$protocols['tls'] = ['enabled' => $row['tls_parser'], 'detection-ports' => ['dp' => $row['tls_detect_ports']], 'encryption-handling' => $row['tls_encrypt_handling'],
			'ja3-fingerprints' => $row['tls_ja3_fingerprint']];
		$protocols['http'] = ['enabled' => $row['http_parser'], 'memcap' => $row['http_parser_memcap'], 'libhtp' => ['default-config' => ['personality' => 'IDS', 'request-body-limit' => 100 * 1024, 'response-body-limit' => 100 * 1024]]];
		$protocols['smtp'] = ['enabled' => $row['smtp_parser'], 'raw-extraction' => false,
			'mime' => ['decode-mime' => $bool('smtp_parser_decode_mime'), 'decode-base64' => $bool('smtp_parser_decode_base64'), 'decode-quoted-printable' => $bool('smtp_parser_decode_quoted_printable'),
				'header-value-depth' => 2000, 'extract-urls' => $bool('smtp_parser_extract_urls'), 'body-md5' => $bool('smtp_parser_compute_body_md5')],
			'inspected-tracker' => ['content-limit' => 100000, 'content-inspect-min-size' => 32768, 'content-inspect-window' => 4096]];
		$protocols['dns'] = ['global-memcap' => $row['dns_global_memcap'], 'state-memcap' => $row['dns_state_memcap'], 'request-flood' => $row['dns_request_flood_limit'],
			'tcp' => ['enabled' => $row['dns_parser_tcp'], 'detection-ports' => ['dp' => $row['dns_parser_tcp_ports']]],
			'udp' => ['enabled' => $row['dns_parser_udp'], 'detection-ports' => ['dp' => $row['dns_parser_udp_ports']]]];
		$protocols['ftp'] = ['enabled' => $row['ftp_parser'], 'memcap' => 67108864];
		$protocols['ftp-data'] = ['enabled' => $bool('ftp_data_parser')];
		$protocols['asn1'] = ['max-frames' => $row['asn1_max_frames']];
		ksort($protocols);
		$conf = [
			'vars' => ['address-groups' => ['HOME_NET' => $home, 'EXTERNAL_NET' => $external, 'HTTP_SERVERS' => '$HOME_NET', 'SMTP_SERVERS' => '$HOME_NET', 'SQL_SERVERS' => '$HOME_NET',
				'DNS_SERVERS' => '$HOME_NET', 'TELNET_SERVERS' => '$HOME_NET', 'AIM_SERVERS' => '$EXTERNAL_NET', 'DC_SERVERS' => '$HOME_NET', 'DNP3_SERVER' => '$HOME_NET',
				'DNP3_CLIENT' => '$HOME_NET', 'MODBUS_CLIENT' => '$HOME_NET', 'MODBUS_SERVER' => '$HOME_NET', 'ENIP_CLIENT' => '$HOME_NET', 'ENIP_SERVER' => '$HOME_NET'],
				'port-groups' => ['HTTP_PORTS' => '80', 'SHELLCODE_PORTS' => '!80', 'ORACLE_PORTS' => '1521', 'SSH_PORTS' => '22', 'DNP3_PORTS' => '20000', 'MODBUS_PORTS' => '502',
				'FILE_DATA_PORTS' => '[$HTTP_PORTS,110,143]', 'FTP_PORTS' => '21', 'GENEVE_PORTS' => '6081', 'VXLAN_PORTS' => '4789', 'TEREDO_PORTS' => '3544']],
			'default-log-dir' => $ctx['logDir'],
			'stats' => ['enabled' => $bool('enable_stats_collection') || $bool('enable_stats_log') || $bool('enable_telegraf_stats'), 'interval' => $row['stats_upd_interval']],
			'outputs' => $outputs,
			'logging' => $logging,
			'pcap' => [['interface' => $ctx['device'], 'checksum-checks' => 'auto', 'promisc' => $bool('intf_promisc_mode'), 'snaplen' => $row['intf_snaplen']]],
			'pcap-file' => ['checksum-checks' => 'auto'],
			'app-layer' => ['error-policy' => $row['app_layer_error_policy'], 'protocols' => $protocols],
			'runmode' => $row['runmode'],
			'autofp-scheduler' => $row['autofp_scheduler'],
			'max-pending-packets' => $row['max_pending_packets'],
			'default-packet-size' => $row['intf_snaplen'],
			'unix-command' => ['enabled' => false],
			'host-mode' => 'auto',
			'detect' => ['profile' => $row['detect_eng_profile'], 'sgh-mpm-context' => $row['sgh_mpm_context'], 'inspection-recursion-limit' => $row['inspect_recursion_limit'],
				'delayed-detect' => $bool('delayed_detect')],
			'mpm-algo' => $row['mpm_algo'],
			'spm-algo' => $row['spm_algo'],
			'defrag' => ['memcap' => $row['frag_memcap'], 'memcap-policy' => $row['defrag_memcap_policy'], 'hash-size' => $row['frag_hash_size'], 'trackers' => $row['ip_max_trackers'],
				'max-frags' => $row['ip_max_frags'], 'prealloc' => true, 'timeout' => $row['ip_frag_timeout']],
			'flow' => ['memcap' => $row['flow_memcap'], 'memcap-policy' => $row['flow_memcap_policy'], 'hash-size' => $row['flow_hash_size'], 'prealloc' => $row['flow_prealloc'],
				'emergency-recovery' => $row['flow_emerg_recovery'], 'prune-flows' => $row['flow_prune']],
			'flow-timeouts' => self::timeouts($row),
			'stream' => ['memcap' => $row['stream_memcap'], 'memcap-policy' => $row['stream_memcap_policy'], 'checksum-validation' => $bool('stream_checksum_validation'),
				'prealloc-sessions' => $row['stream_prealloc_sessions'], 'midstream' => $bool('enable_midstream_sessions'), 'midstream-policy' => $row['midstream_policy'],
				'async-oneside' => $bool('enable_async_sessions'), 'max-synack-queued' => $row['max_synack_queued'], 'bypass' => $bool('stream_bypass'),
				'drop-invalid' => $bool('stream_drop_invalid'),
				'reassembly' => ['memcap' => $row['reassembly_memcap'], 'memcap-policy' => $row['reassembly_memcap_policy'], 'depth' => $row['reassembly_depth'],
					'toserver-chunk-size' => $row['reassembly_to_server_chunk'], 'toclient-chunk-size' => $row['reassembly_to_client_chunk'], 'randomize-chunk-size' => true]],
			'host-os-policy' => ['bsd' => ['0.0.0.0/0']],
			'default-rule-path' => dirname($ctx['rulesFile']),
			'rule-files' => [basename($ctx['rulesFile'])],
			'classification-file' => $ctx['configDir'] . '/classification.config',
			'reference-config-file' => $ctx['configDir'] . '/reference.config',
			'threshold-file' => $ctx['dir'] . '/threshold.config',
		];
		return "%YAML 1.1\n---\n" . self::dump($conf, 0) . ($row['configpassthru'] === '' || !($ctx['passthru'] ?? false) ? '' : "\n# Advanced pass-through\n" . implode("\n", Text::lines($row['configpassthru'])) . "\n");
	}

	/** The `eve-log` body: output, alert, drop and anomaly settings and the logged protocols. */
	private static function eve(array $r): array {
		$types = [];
		if ($r['eve_log_alerts']) {
			$alert = ['payload' => in_array($r['eve_log_alerts_payload'], ['on', 'only-base64'], true), 'payload-printable' => in_array($r['eve_log_alerts_payload'], ['on', 'only-printable'], true),
				'packet' => $r['eve_log_alerts_packet'], 'metadata' => $r['eve_log_alerts_metadata'], 'http-body' => $r['eve_log_alerts_http'], 'http-body-printable' => $r['eve_log_alerts_http'],
				'tagged-packets' => $r['eve_log_alerts_tagged'], 'verdict' => $r['eve_log_alerts_verdict']];
			if ($r['eve_log_alerts_xff']) {
				$alert['xff'] = ['enabled' => true, 'mode' => $r['eve_log_alerts_xff_mode'], 'deployment' => $r['eve_log_alerts_xff_deployment'], 'header' => $r['eve_log_alerts_xff_header']];
			}
			$types[] = ['alert' => $alert];
		}
		if ($r['eve_log_drops']) {
			$types[] = ['drop' => ['alerts' => $r['eve_log_alert_drops'], 'flows' => $r['eve_log_drops_flows'], 'verdict' => $r['eve_log_drops_verdict']]];
		}
		if ($r['eve_log_anomaly']) {
			$types[] = ['anomaly' => ['enabled' => true, 'types' => ['decode' => $r['eve_log_anomaly_type_decode'], 'stream' => $r['eve_log_anomaly_type_stream'],
				'applayer' => $r['eve_log_anomaly_type_applayer']], 'packethdr' => $r['eve_log_anomaly_packethdr']]];
		}
		foreach (['http' => ['http_extended' => 'extended', 'headers' => 'custom'], 'tls' => [], 'smtp' => [], 'dhcp' => [], 'dns' => [], 'ftp' => [], 'bittorrent' => [], 'http2' => [],
			'ikev2' => [], 'krb5' => [], 'nfs' => [], 'pgsql' => [], 'quic' => [], 'rdp' => [], 'rfb' => [], 'sip' => [], 'smb' => [], 'tftp' => [], 'mqtt' => [], 'snmp' => [], 'ssh' => [],
			'flow' => [], 'netflow' => []] as $name => $unused) {
			if (!$r["eve_log_$name"]) continue;
			$entry = new \stdClass();
			if ($name === 'http') {
				$entry = ['extended' => $r['eve_log_http_extended'], 'custom' => $r['eve_log_http_extended_headers']];
			} elseif ($name === 'tls') {
				$entry = ['extended' => $r['eve_log_tls_extended'], 'custom' => $r['eve_log_tls_extended_fields']];
			} elseif ($name === 'smtp') {
				$entry = ['extended' => $r['eve_log_smtp_extended'], 'custom' => $r['eve_log_smtp_extended_fields']];
			} elseif ($name === 'dhcp') {
				$entry = ['extended' => $r['eve_log_dhcp_extended']];
			}
			$types[] = [$name => $entry];
		}
		if ($r['eve_log_files']) {
			$types[] = ['files' => ['force-magic' => $r['eve_log_files_magic'], 'force-hash' => $r['eve_log_files_hash'] === 'none' ? [] : [$r['eve_log_files_hash']]]];
		}
		if ($r['eve_log_stats']) {
			$types[] = ['stats' => ['totals' => $r['eve_log_stats_totals'], 'threads' => $r['eve_log_stats_threads'], 'deltas' => $r['eve_log_stats_deltas']]];
		}
		$output = ['filetype' => $r['eve_output_type']];
		if ($r['eve_output_type'] === 'regular') {
			$output['filename'] = 'eve.json';
		} elseif ($r['eve_output_type'] === 'syslog') {
			$output += ['identity' => 'suricata', 'facility' => $r['eve_systemlog_facility'], 'level' => ucfirst($r['eve_systemlog_priority'])];
		} elseif ($r['eve_output_type'] === 'redis') {
			$output['redis'] = ['server' => $r['eve_redis_server'], 'port' => $r['eve_redis_port'], 'mode' => $r['eve_redis_mode'], 'key' => $r['eve_redis_key']];
		} else {
			$output['filename'] = $r['eve_output_socket'];
		}
		return $output + ['ethernet' => $r['eve_log_ethernet'], 'types' => $types];
	}

	private static function timeouts(array $r): array {
		$result = [];
		foreach (['tcp' => ['new', 'established', 'closed', 'emergency-new', 'emergency-established', 'emergency-closed'], 'udp' => ['new', 'established', 'emergency-new', 'emergency-established'],
			'icmp' => ['new', 'established', 'emergency-new', 'emergency-established']] as $proto => $names) {
			foreach ($names as $name) {
				$result[$proto][$name] = $r["flow_{$proto}_" . str_replace(['emergency-', '-'], ['emerg_', '_'], $name) . '_timeout'] ?? 0;
			}
		}
		$result['default'] = ['new' => 30, 'established' => 300, 'emergency-new' => 10, 'emergency-established' => 100];
		return $result;
	}

	private static function scalar(mixed $value): string {
		if (is_bool($value)) return $value ? 'yes' : 'no';
		if (is_int($value)) return (string)$value;
		return json_encode((string)$value, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
	}

	private static function key(string $key): string {
		return preg_match('/\A[A-Za-z0-9_.-]+\z/D', $key) === 1 ? $key : self::scalar($key);
	}

	/** Dump nested arrays as YAML: associative arrays are maps, lists are sequences, an empty array is `[]`. */
	public static function dump(array $value, int $indent): string {
		$pad = str_repeat('  ', $indent);
		$out = '';
		if (array_is_list($value)) {
			foreach ($value as $item) {
				if (!is_array($item)) {
					$out .= $pad . '- ' . self::scalar($item) . "\n";
				} elseif ($item === []) {
					$out .= $pad . "- []\n";
				} elseif (array_is_list($item)) {
					$out .= $pad . "-\n" . self::dump($item, $indent + 1);
				} else {
					$block = self::dump($item, $indent + 1);
					$out .= $pad . '- ' . ltrim($block);
				}
			}
			return $out;
		}
		foreach ($value as $key => $item) {
			$name = self::key((string)$key);
			if ($item instanceof \stdClass) {
				$out .= "$pad$name: {}\n";
			} elseif (!is_array($item)) {
				$out .= "$pad$name: " . self::scalar($item) . "\n";
			} elseif ($item === []) {
				$out .= "$pad$name: []\n";
			} else {
				$out .= "$pad$name:\n" . self::dump($item, $indent + 1);
			}
		}
		return $out;
	}
}
