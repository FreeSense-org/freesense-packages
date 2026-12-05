<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Suricata;

/**
 * The settings of the Suricata package by their Development 1.2 element names: type, default, bounds and the text the pages show.
 * One catalogue drives validation, the saved defaults, the registration fields (tests/SuricataTest.php compares them) and the YAML.
 * A field is `[type, default, label, help, ...bounds]`; types: `bool`, `int` (min, max), `enum` (choices), `text` (max bytes), `multi` (enum list).
 */
final class Spec {
	public const array FACILITIES = ['auth', 'authpriv', 'daemon', 'kern', 'security', 'syslog', 'user', 'local0', 'local1', 'local2', 'local3', 'local4', 'local5', 'local6', 'local7'];
	public const array POLICIES = ['drop-flow', 'pass-flow', 'bypass', 'drop-packet', 'pass-packet', 'reject', 'ignore'];
	public const array PACKET_POLICIES = ['bypass', 'drop-packet', 'pass-packet', 'reject', 'ignore'];
	public const array PARSER = ['yes', 'no', 'detection-only'];
	public const array HTTP_HEADERS = ['accept', 'accept-charset', 'accept-datetime', 'accept-encoding', 'accept-language', 'accept-range', 'age', 'allow', 'authorization',
		'cache-control', 'connection', 'content-encoding', 'content-language', 'content-length', 'content-location', 'content-md5', 'content-range', 'content-type', 'cookie',
		'date', 'dnt', 'etags', 'from', 'last-modified', 'link', 'location', 'max-forwards', 'origin', 'pragma', 'proxy-authenticate', 'proxy-authorization', 'range',
		'referrer', 'refresh', 'retry-after', 'server', 'set-cookie', 'te', 'trailer', 'transfer-encoding', 'upgrade', 'vary', 'via', 'warning', 'www-authenticate',
		'x-authenticated-user', 'x-flash-version', 'x-forwarded-proto', 'x-requested-with'];
	public const array SMTP_FIELDS = ['bcc', 'content-md5', 'date', 'importance', 'in-reply-to', 'message-id', 'organization', 'priority', 'received', 'references',
		'reply-to', 'subject', 'to', 'x-mailer', 'x-originating-ip', 'relays'];
	public const array TLS_FIELDS = ['subject', 'issuer', 'session_resumed', 'serial', 'fingerprint', 'sni', 'version', 'not_before', 'not_after', 'certificate', 'chain', 'ja3', 'ja3s'];
	public const array UPDATE_INTERVALS = ['never_up', '6h_up', '12h_up', '1d_up', '4d_up', '7d_up', '28d_up'];
	public const array BLOCK_AGES = ['never_b', '15m_b', '30m_b', '1h_b', '3h_b', '6h_b', '12h_b', '1d_b', '4d_b', '7d_b', '28d_b'];
	/** Seconds of each age choice; 0 never expires. */
	public const array AGE_SECONDS = ['never_b' => 0, '15m_b' => 900, '30m_b' => 1800, '1h_b' => 3600, '3h_b' => 10800, '6h_b' => 21600, '12h_b' => 43200,
		'1d_b' => 86400, '4d_b' => 345600, '7d_b' => 604800, '28d_b' => 2419200];
	public const array INTERVAL_SECONDS = ['6h_up' => 21600, '12h_up' => 43200, '1d_up' => 86400, '4d_up' => 345600, '7d_up' => 604800, '28d_up' => 2419200];

	private static function b(bool $d, string $label, string $help = ''): array { return ['bool', $d, $label, $help]; }
	private static function i(int $d, string $label, int $min, int $max, string $help = ''): array { return ['int', $d, $label, $help, $min, $max]; }
	private static function e(string $d, string $label, array $choices, string $help = ''): array { return ['enum', $d, $label, $help, $choices]; }
	private static function t(string $d, string $label, int $max, string $help = ''): array { return ['text', $d, $label, $help, $max]; }
	private static function m(array $d, string $label, array $choices, string $help = ''): array { return ['multi', $d, $label, $help, $choices]; }

	/** The global settings (Advanced and Maintenance pages). @return array<string,array> */
	public static function global(): array {
		$logs = [['alert', 'Alerts'], ['block', 'Blocked hosts'], ['eve', 'EVE JSON'], ['http', 'HTTP'], ['tls', 'TLS'], ['stats', 'Statistics'], ['sid_changes', 'SID changes']];
		$fields = [
			'enable_etopen_rules' => self::b(true, 'Install ETOpen Emerging Threats rules'),
			'enable_etpro_rules' => self::b(false, 'Install ETPro Emerging Threats rules'),
			'etprocode' => self::t('', 'ET Pro subscription code', 128),
			'enable_vrt_rules' => self::b(false, 'Install Snort rules'),
			'snort_rules_file' => self::t('', 'Snort rules file name', 128),
			'oinkcode' => self::t('', 'Snort Oinkmaster code', 128),
			'snortcommunityrules' => self::b(false, 'Install Snort GPLv2 Community rules'),
			'enable_feodo_botnet_c2_rules' => self::b(false, 'Install Feodo Tracker Suricata Botnet C2 IP rules'),
			'enable_abuse_ssl_blacklist_rules' => self::b(false, 'Install ABUSE.ch SSL Blacklist rules'),
			'enable_etopen_custom_url' => self::b(false, 'Enable ETOpen Custom Download URL'),
			'etopen_custom_rule_url' => self::t('', 'ET Open URL', 512),
			'enable_etpro_custom_url' => self::b(false, 'Enable ETPro Custom Download URL'),
			'etpro_custom_rule_url' => self::t('', 'ET Pro URL', 512),
			'enable_snort_custom_url' => self::b(false, 'Enable Snort Custom Download URL'),
			'snort_custom_url' => self::t('', 'Snort URL', 512),
			'enable_gplv2_custom_url' => self::b(false, 'Enable Snort GPLv2 Custom Download URL'),
			'gplv2_custom_url' => self::t('', 'GPLv2 URL', 512),
			'hide_deprecated_rules' => self::b(false, 'Hide deprecated rule categories'),
			'enable_extra_rules' => self::b(false, 'Download extra rule files'),
			'autoruleupdate' => self::e('12h_up', 'Update interval', self::UPDATE_INTERVALS),
			'autoruleupdatetime' => self::t('00:30', 'Start time', 5),
			'live_swap_updates' => self::b(true, 'Live rule swap'),
			'autogeoipupdate' => self::b(false, 'GeoLite2 updates'),
			'maxmind_geoipdb_uid' => self::t('', 'MaxMind account ID', 32),
			'maxmind_geoipdb_key' => self::t('', 'MaxMind license key', 128),
			'rm_blocked' => self::e('1h_b', 'Remove blocked hosts after', self::BLOCK_AGES),
			'log_to_systemlog' => self::b(false, 'Log to system log'),
			'log_to_systemlog_facility' => self::e('local1', 'Log facility', self::FACILITIES),
			'log_to_systemlog_priority' => self::e('notice', 'Log priority', ['debug', 'config', 'perf', 'error', 'warning', 'notice', 'info']),
			'update_notify' => self::b(false, 'Notify about updates'),
			'rule_categories_notify' => self::b(false, 'Notify about new rule categories'),
			'forcekeepsettings' => self::b(false, 'Keep settings when the package is removed'),
			'clearblocks' => self::b(true, 'Clear blocked hosts when the package is removed'),
			'enable_log_mgmt' => self::b(true, 'Log management'),
			'suricataloglimit' => self::b(true, 'Log directory size limit'),
			'suricataloglimitsize' => self::i(20, 'Log size limit (percent of the free log space)', 1, 90),
		];
		foreach ($logs as [$key, $label]) {
			$fields["{$key}_log_limit_size"] = self::i(500, "$label log size limit (MB)", 0, 100000);
			$fields["{$key}_log_retention"] = self::i(168, "$label log retention (hours)", 0, 87600);
		}
		$fields['file_store_retention'] = self::i(168, 'File store retention (hours)', 0, 87600);
		$fields['pkt_capture_file_retention'] = self::i(168, 'Packet capture retention (hours)', 0, 87600);
		$fields['tls_certs_store_retention'] = self::i(168, 'Stored TLS certificate retention (hours)', 0, 87600);
		return $fields;
	}

	/** The per-interface settings, in page order. @return array<string,array> */
	public static function interface(): array {
		$f = [
			'enable' => self::b(true, 'Enable'),
			'descr' => self::t('', 'Description', 64),
			'homelistname' => self::t('default', 'Home net', 64),
			'externallistname' => self::t('default', 'External net', 64),
			'suppresslistname' => self::t('default', 'Alert suppression and filtering', 64),
			'blockoffenders' => self::b(false, 'Block offenders'),
			'blockoffenderskill' => self::b(true, 'Kill states'),
			'blockoffendersip' => self::e('both', 'Which IP to block', ['src', 'dst', 'both']),
			'block_drops_only' => self::b(false, 'Block on DROP only'),
			'passlistname' => self::t('default', 'Pass list', 64),
			'passlist_debug_log' => self::b(false, 'Pass list debug log'),
			'alertsystemlog' => self::b(false, 'Send alerts to system log'),
			'alertsystemlog_facility' => self::e('local1', 'Log facility', self::FACILITIES),
			'alertsystemlog_priority' => self::e('notice', 'Log priority', ['emergency', 'critical', 'alert', 'error', 'warning', 'notice', 'info', 'debug']),
			'enable_verbose_logging' => self::b(false, 'Verbose logging'),
			'enable_eve_log' => self::b(true, 'EVE JSON log'),
			'eve_output_type' => self::e('regular', 'EVE output type', ['regular', 'syslog', 'redis', 'unix_dgram', 'unix_stream']),
			'eve_output_socket' => self::t('', 'EVE output socket name', 256),
			'eve_systemlog_facility' => self::e('local1', 'EVE syslog facility', self::FACILITIES),
			'eve_systemlog_priority' => self::e('notice', 'EVE syslog priority', ['emerg', 'crit', 'alert', 'err', 'warning', 'notice', 'info']),
			'eve_redis_server' => self::t('127.0.0.1', 'Redis server', 64),
			'eve_redis_port' => self::i(6379, 'Redis port', 1, 65535),
			'eve_redis_mode' => self::e('list', 'EVE Redis mode', ['list', 'rpush', 'channel']),
			'eve_redis_key' => self::t('suricata', 'EVE Redis key', 64),
			'eve_log_alerts_xff' => self::b(false, 'HTTP X-Forwarded-For'),
			'eve_log_ethernet' => self::b(false, 'Ethernet header'),
			'eve_log_alerts_xff_mode' => self::e('extra-data', 'XFF mode', ['extra-data', 'overwrite']),
			'eve_log_alerts_xff_deployment' => self::e('reverse', 'XFF deployment', ['reverse', 'forward']),
			'eve_log_alerts_xff_header' => self::t('X-Forwarded-For', 'XFF header', 64),
			'eve_log_alerts' => self::b(true, 'Log alerts'),
			'eve_log_alerts_payload' => self::e('on', 'Alert payload format', ['off', 'only-base64', 'only-printable', 'on']),
			'eve_log_alerts_packet' => self::b(true, 'Alert packet dump'),
			'eve_log_alerts_http' => self::b(true, 'Alert HTTP data'),
			'eve_log_alerts_metadata' => self::b(true, 'Alert app-layer metadata'),
			'eve_log_alerts_verdict' => self::b(false, 'Alert engine verdict'),
			'eve_log_alerts_tagged' => self::b(false, 'Alert tagged packets'),
			'eve_log_drops' => self::b(true, 'Log drops'),
			'eve_log_alert_drops' => self::b(true, 'Alerts that caused drops'),
			'eve_log_drops_verdict' => self::b(false, 'Drop engine verdict'),
			'eve_log_drops_flows' => self::e('all', 'Drop log flows', ['all', 'start']),
			'eve_log_anomaly' => self::b(false, 'Log anomalies'),
			'eve_log_anomaly_type_decode' => self::b(false, 'Decode anomalies'),
			'eve_log_anomaly_type_stream' => self::b(false, 'Stream anomalies'),
			'eve_log_anomaly_type_applayer' => self::b(true, 'App-layer anomalies'),
			'eve_log_anomaly_packethdr' => self::b(false, 'Anomaly packet header'),
		];
		foreach (['bittorrent' => ['BitTorrent', false], 'dns' => ['DNS', true], 'ftp' => ['FTP', true], 'http' => ['HTTP', true], 'http2' => ['HTTP2', true],
			'ikev2' => ['IKE', true], 'krb5' => ['Kerberos traffic', true], 'nfs' => ['NFS', true], 'pgsql' => ['PostgreSQL traffic', false], 'quic' => ['QUICv1', true],
			'rdp' => ['RDP', false], 'rfb' => ['RFB', true], 'sip' => ['SIP', false], 'smb' => ['SMB', true], 'smtp' => ['SMTP', true], 'tftp' => ['TFTP', true],
			'dhcp' => ['DHCP messages', true], 'drop' => ['Dropped traffic', true], 'flow' => ['Flows', false], 'mqtt' => ['MQTT', true],
			'netflow' => ['Net flows', false], 'stats' => ['Performance statistics', false], 'snmp' => ['SNMP', true], 'ssh' => ['SSH handshakes', true],
			'tls' => ['TLS handshakes', true], 'files' => ['Tracked files', true]] as $name => [$label, $on]) {
			$f["eve_log_$name"] = self::b($on, $label);
		}
		$f += [
			'eve_log_http_extended' => self::b(false, 'Extended HTTP info'),
			'eve_log_tls_extended' => self::b(false, 'Extended TLS info'),
			'eve_log_dhcp_extended' => self::b(false, 'Extended DHCP info'),
			'eve_log_smtp_extended' => self::b(false, 'Extended SMTP info'),
			'eve_log_http_extended_headers' => self::m(self::HTTP_HEADERS, 'Extended HTTP headers', self::HTTP_HEADERS),
			'eve_log_smtp_extended_fields' => self::m(['received', 'x-mailer', 'x-originating-ip', 'relays', 'reply-to', 'bcc'], 'Extended SMTP fields', self::SMTP_FIELDS),
			'eve_log_tls_extended_fields' => self::m(self::TLS_FIELDS, 'Extended TLS fields', self::TLS_FIELDS),
			'eve_log_files_magic' => self::b(false, 'Tracked files magic'),
			'eve_log_files_hash' => self::e('none', 'Tracked files checksum', ['none', 'md5', 'sha1', 'sha256']),
			'eve_log_stats_totals' => self::b(true, 'Stats totals'),
			'eve_log_stats_deltas' => self::b(false, 'Stats deltas'),
			'eve_log_stats_threads' => self::b(false, 'Stats per thread'),
			'enable_http_log' => self::b(true, 'HTTP log'),
			'http_log_filetype' => self::e('regular', 'HTTP log file type', ['regular', 'unix_dgram', 'unix_stream']),
			'http_log_socket' => self::t('', 'HTTP log socket name', 256),
			'append_http_log' => self::b(true, 'Append HTTP log'),
			'http_log_extended' => self::b(true, 'Extended HTTP log info'),
			'enable_tls_log' => self::b(false, 'TLS log'),
			'tls_log_filetype' => self::e('regular', 'TLS log file type', ['regular', 'unix_dgram', 'unix_stream']),
			'tls_log_socket' => self::t('', 'TLS log socket name', 256),
			'append_tls_log' => self::b(true, 'Append TLS log'),
			'tls_session_resumption' => self::b(false, 'TLS session resumption'),
			'enable_tls_store' => self::b(false, 'TLS store'),
			'tls_log_extended' => self::b(true, 'Extended TLS log info'),
			'enable_file_store' => self::b(false, 'File store'),
			'file_store_logdir' => self::t('', 'File store directory', 256),
			'enable_pcap_log' => self::b(false, 'Packet log'),
			'pcap_log_conditional' => self::e('alerts', 'Packet capture', ['alerts', 'all', 'tag']),
			'pcap_use_stream_depth' => self::b(false, 'Use stream depth'),
			'pcap_honor_pass_rules' => self::b(false, 'Honor pass rules'),
			'max_pcap_log_size' => self::i(32, 'Max packet log file size (MB)', 1, 4096),
			'max_pcap_log_files' => self::i(100, 'Max packet log files', 1, 10000),
			'enable_stats_collection' => self::b(false, 'Stats collection'),
			'stats_upd_interval' => self::i(10, 'Statistics update interval (seconds)', 1, 3600),
			'enable_stats_log' => self::b(false, 'Stats log'),
			'append_stats_log' => self::b(false, 'Append stats log'),
			'enable_telegraf_stats' => self::b(false, 'Telegraf stats'),
			'suricata_telegraf_unix_socket_name' => self::t('', 'Telegraf UNIX socket', 256),
			'runmode' => self::e('autofp', 'Run mode', ['autofp', 'workers', 'single']),
			'autofp_scheduler' => self::e('hash', 'AutoFP scheduler', ['hash', 'ippair']),
			'max_pending_packets' => self::i(1024, 'Max pending packets', 1, 65000),
			'detect_eng_profile' => self::e('medium', 'Detect-engine profile', ['low', 'medium', 'high']),
			'mpm_algo' => self::e('auto', 'Multi-pattern matcher', ['auto', 'ac', 'ac-bs', 'ac-ks', 'hs']),
			'spm_algo' => self::e('auto', 'Single-pattern matcher', ['auto', 'bm', 'hs']),
			'sgh_mpm_context' => self::e('auto', 'Signature group MPM context', ['auto', 'full', 'single']),
			'inspect_recursion_limit' => self::i(3000, 'Inspection recursion limit', 0, 1000000),
			'delayed_detect' => self::b(false, 'Delayed detect'),
			'intf_promisc_mode' => self::b(true, 'Promiscuous mode'),
			'intf_snaplen' => self::i(1518, 'PCAP snaplen', 68, 65535),
			// Flow and defragmentation
			'defrag_memcap_policy' => self::e('ignore', 'Defrag memcap policy', self::PACKET_POLICIES),
			'ip_max_frags' => self::i(65535, 'Max fragments', 1, 100000000),
			'ip_frag_timeout' => self::i(60, 'Fragment timeout (seconds)', 1, 3600),
			'frag_memcap' => self::i(33554432, 'Defrag memory cap (bytes)', 1024, 68719476736),
			'ip_max_trackers' => self::i(65535, 'Max defrag trackers', 1, 100000000),
			'frag_hash_size' => self::i(65536, 'Defrag hash size', 1, 100000000),
			'flow_memcap' => self::i(134217728, 'Flow memory cap (bytes)', 1024, 68719476736),
			'flow_memcap_policy' => self::e('ignore', 'Flow memcap policy', self::PACKET_POLICIES),
			'flow_prealloc' => self::i(10000, 'Flows preallocated', 1, 100000000),
			'flow_hash_size' => self::i(65536, 'Flow hash size', 1, 100000000),
			'flow_emerg_recovery' => self::i(30, 'Emergency recovery (percent)', 1, 100),
			'flow_prune' => self::i(5, 'Flows pruned per pass', 1, 100000),
		];
		foreach (['tcp' => [60, 3600, 120, 10, 300, 20], 'udp' => [30, 300, 0, 10, 100, 0], 'icmp' => [30, 300, 0, 10, 100, 0]] as $proto => [$new, $est, $closed, $enew, $eest, $eclosed]) {
			$p = strtoupper($proto);
			$f["flow_{$proto}_new_timeout"] = self::i($new, "$p new timeout (seconds)", 1, 86400);
			$f["flow_{$proto}_established_timeout"] = self::i($est, "$p established timeout (seconds)", 1, 864000);
			if ($closed > 0) $f["flow_{$proto}_closed_timeout"] = self::i($closed, "$p closed timeout (seconds)", 1, 86400);
			$f["flow_{$proto}_emerg_new_timeout"] = self::i($enew, "$p emergency new timeout (seconds)", 1, 86400);
			$f["flow_{$proto}_emerg_established_timeout"] = self::i($eest, "$p emergency established timeout (seconds)", 1, 864000);
			if ($eclosed > 0) $f["flow_{$proto}_emerg_closed_timeout"] = self::i($eclosed, "$p emergency closed timeout (seconds)", 1, 86400);
		}
		$f += [
			'stream_prealloc_sessions' => self::i(32768, 'Preallocated sessions', 1, 100000000),
			'stream_memcap' => self::i(268435456, 'Stream memory cap (bytes)', 1024, 68719476736),
			'stream_memcap_policy' => self::e('ignore', 'Stream memcap policy', self::POLICIES),
			'reassembly_memcap' => self::i(134217728, 'Reassembly memory cap (bytes)', 1024, 68719476736),
			'reassembly_memcap_policy' => self::e('ignore', 'Reassembly memcap policy', self::POLICIES),
			'reassembly_depth' => self::i(1048576, 'Reassembly depth (bytes)', 0, 4294967295),
			'reassembly_to_server_chunk' => self::i(2560, 'Reassembly chunk size to server', 1, 1048576),
			'reassembly_to_client_chunk' => self::i(2560, 'Reassembly chunk size to client', 1, 1048576),
			'enable_midstream_sessions' => self::b(false, 'Midstream sessions'),
			'midstream_policy' => self::e('ignore', 'Midstream policy', self::POLICIES),
			'enable_async_sessions' => self::b(false, 'Asynchronous sessions'),
			'max_synack_queued' => self::i(5, 'Max queued SYN/ACK packets', 1, 255),
			'stream_bypass' => self::b(false, 'Stream bypass'),
			'stream_drop_invalid' => self::b(false, 'Drop invalid stream packets'),
			'stream_checksum_validation' => self::b(true, 'Checksum validation'),
			// Application layer
			'app_layer_error_policy' => self::e('ignore', 'Parser exception policy', self::POLICIES),
			'asn1_max_frames' => self::i(256, 'ASN.1 max frames', 1, 65535),
			'dns_global_memcap' => self::i(16777216, 'DNS global memory cap (bytes)', 1024, 68719476736),
			'dns_state_memcap' => self::i(524288, 'DNS state memory cap (bytes)', 1024, 68719476736),
			'dns_request_flood_limit' => self::i(500, 'DNS request flood limit', 0, 1000000),
			'dns_parser_udp' => self::e('yes', 'DNS UDP parser', self::PARSER),
			'dns_parser_udp_ports' => self::t('53', 'DNS UDP ports', 128),
			'dns_parser_tcp' => self::e('yes', 'DNS TCP parser', self::PARSER),
			'dns_parser_tcp_ports' => self::t('53', 'DNS TCP ports', 128),
			'ftp_data_parser' => self::b(true, 'FTP data parser'),
			'http_parser_memcap' => self::i(67108864, 'HTTP memory cap (bytes)', 1024, 68719476736),
			'smtp_parser_decode_mime' => self::b(false, 'SMTP: decode MIME'),
			'smtp_parser_decode_base64' => self::b(true, 'SMTP: decode Base64'),
			'smtp_parser_decode_quoted_printable' => self::b(true, 'SMTP: decode quoted-printable'),
			'smtp_parser_extract_urls' => self::b(true, 'SMTP: extract URLs'),
			'smtp_parser_compute_body_md5' => self::b(false, 'SMTP: compute body MD5'),
			'tls_detect_ports' => self::t('443', 'TLS detection ports', 128),
			'tls_encrypt_handling' => self::e('default', 'TLS encrypted traffic handling', ['default', 'bypass', 'full']),
			'tls_ja3_fingerprint' => self::e('auto', 'JA3 fingerprints', ['auto', 'on', 'off']),
		];
		foreach (['bittorrent' => 'yes', 'dcerpc' => 'yes', 'dhcp' => 'yes', 'enip' => 'yes', 'ftp' => 'yes', 'http' => 'yes', 'http2' => 'yes', 'ikev2' => 'yes',
			'imap' => 'detection-only', 'krb5' => 'yes', 'mqtt' => 'yes', 'msn' => 'detection-only', 'nfs' => 'yes', 'ntp' => 'yes', 'pgsql' => 'no', 'quic' => 'yes',
			'rfb' => 'yes', 'rdp' => 'yes', 'sip' => 'yes', 'smb' => 'yes', 'smtp' => 'yes', 'snmp' => 'yes', 'ssh' => 'yes', 'telnet' => 'yes', 'tftp' => 'yes',
			'tls' => 'yes'] as $name => $d) {
			$f["{$name}_parser"] = self::e($d, strtoupper($name) . ' parser', self::PARSER);
		}
		$f['configpassthru'] = self::t('', 'Advanced configuration pass-through', 8192);
		return $f;
	}

	/** Page sections of the interface editor: id => [title, field names]. Every interface setting appears once. @return array<string,array{0:string,1:list<string>}> */
	public static function sections(): array {
		$fields = array_keys(self::interface());
		$take = static fn(callable $in): array => array_values(array_filter($fields, $in));
		$pre = static fn(string ...$prefixes): callable => static fn(string $n): bool => array_any($prefixes, static fn(string $p): bool => str_starts_with($n, $p));
		$sections = [
			'general' => ['General', ['enable', 'descr']],
			'networks' => ['Networks and lists', ['homelistname', 'externallistname', 'suppresslistname']],
			'blocking' => ['Blocking', ['blockoffenders', 'blockoffenderskill', 'blockoffendersip', 'block_drops_only', 'passlistname', 'passlist_debug_log']],
			'logging' => ['Alert logging', ['alertsystemlog', 'alertsystemlog_facility', 'alertsystemlog_priority', 'enable_verbose_logging']],
			'eve' => ['EVE JSON output', $take($pre('enable_eve_log', 'eve_'))],
			'applogs' => ['HTTP and TLS logs', $take($pre('enable_http_log', 'http_log_', 'append_http', 'enable_tls_log', 'tls_log_', 'append_tls', 'tls_session', 'enable_tls_store'))],
			'capture' => ['File store and packet capture', $take($pre('enable_file_store', 'file_store_', 'enable_pcap', 'pcap_', 'max_pcap'))],
			'stats' => ['Statistics', $take($pre('enable_stats', 'stats_upd', 'append_stats', 'enable_telegraf', 'suricata_telegraf'))],
			'performance' => ['Performance and detection engine', ['runmode', 'autofp_scheduler', 'max_pending_packets', 'detect_eng_profile', 'mpm_algo', 'spm_algo',
				'sgh_mpm_context', 'inspect_recursion_limit', 'delayed_detect', 'intf_promisc_mode', 'intf_snaplen']],
			'flow' => ['Flow and defragmentation', $take($pre('defrag_', 'ip_', 'frag_', 'flow_'))],
			'stream' => ['Stream engine', $take($pre('stream_', 'reassembly_', 'enable_midstream', 'midstream_', 'enable_async', 'max_synack'))],
			'apps' => ['Application layer', $take($pre('app_layer', 'asn1_', 'dns_', 'ftp_data', 'http_parser_memcap', 'smtp_parser_', 'tls_detect', 'tls_encrypt', 'tls_ja3'))],
			'parsers' => ['Protocol parsers', $take(static fn(string $n): bool => str_ends_with($n, '_parser') && $n !== 'ftp_data_parser')],
			'advanced' => ['Advanced configuration pass-through', ['configpassthru']],
		];
		$left = array_values(array_diff($fields, array_merge(...array_column($sections, 1))));
		if ($left !== []) {
			$sections['advanced'][1] = [...$left, ...$sections['advanced'][1]];
		}
		return $sections;
	}

	/** The global settings that belong to the Maintenance (log management) page; every other global setting is on the Advanced page. @return list<string> */
	public static function maintenanceKeys(): array {
		return array_values(array_filter(array_keys(self::global()), static fn(string $k): bool => in_array($k, ['enable_log_mgmt', 'suricataloglimit', 'suricataloglimitsize', 'file_store_retention',
			'pkt_capture_file_retention', 'tls_certs_store_retention'], true) || preg_match('/_log_(limit_size|retention)\z/', $k) === 1));
	}

	/** @return list<string> */
	public static function advancedKeys(): array {
		return array_values(array_diff(array_keys(self::global()), self::maintenanceKeys()));
	}

	public static function interfaceDefaults(): array {
		return array_map(static fn(array $f): mixed => $f[1], self::interface());
	}

	public static function globalDefaults(): array {
		return array_map(static fn(array $f): mixed => $f[1], self::global());
	}

	/** Check one value against its definition; returns the error text or null. */
	public static function problem(array $def, mixed $value): ?string {
		return match ($def[0]) {
			'bool' => is_bool($value) ? null : 'Invalid switch.',
			'int' => is_int($value) && $value >= $def[4] && $value <= $def[5] ? null : "Enter a number from {$def[4]} to {$def[5]}.",
			'enum' => is_string($value) && in_array($value, $def[4], true) ? null : 'Choose one of the listed values.',
			'text' => is_string($value) && strlen($value) <= $def[4] && preg_match('/\A[^\x00-\x08\x0b\x0c\x0e-\x1f\x7f]*\z/u', $value) === 1 ? null : 'Enter plain text.',
			'multi' => is_array($value) && array_is_list($value) && array_diff($value, $def[4]) === [] && count($value) === count(array_unique($value)) ? null : 'Choose from the listed values.',
			default => 'Invalid value.',
		};
	}
}
