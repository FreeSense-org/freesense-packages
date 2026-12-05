<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Frr;

/**
 * The FRR forms in one place: stored element names and defaults of the pinned Development 1.2 package, field types, labels and
 * the page layout. The manifests, validation, storage, rendering and the browser page all read this table.
 *
 * Field types: b checkbox (stored `on`), t text, n numeric text, e choice, r reference to a named object, x text area (stored base64),
 * rows repeated records (stored as `row` elements).
 */
final class Spec {
	private static function b(string $label): array { return ['type' => 'b', 'label' => $label]; }
	private static function t(string $label, string $rule = '', int $max = 128): array { return ['type' => 't', 'label' => $label, 'rule' => $rule, 'max' => $max]; }
	private static function n(string $label, int $min = 0, int $top = 4294967295): array { return ['type' => 'n', 'label' => $label, 'min' => $min, 'top' => $top]; }
	private static function e(string $label, array $choices, ?string $default = null): array {
		return ['type' => 'e', 'label' => $label, 'choices' => $choices, 'default' => $default ?? (string)array_key_first($choices)];
	}
	private static function r(string $label, string $kind): array { return ['type' => 'r', 'label' => $label, 'kind' => $kind]; }
	private static function x(string $label): array { return ['type' => 'x', 'label' => $label]; }
	private static function rows(string $label, array $fields): array { return ['type' => 'rows', 'label' => $label, 'fields' => $fields]; }

	private static function action(): array { return self::e('Action', ['deny' => 'Deny', 'permit' => 'Permit'], 'deny'); }
	private static function metrics(): array {
		$values = array_map('strval', range(0, 16));
		return self::e('Metric', ['' => ''] + array_combine($values, $values), '');
	}

	/** The `redistribute<source>` group shared by RIP, OSPF and OSPF6: checkbox, metric, metric type, route map and distribute list. */
	private static function redistribution(array $sources, string $daemon): array {
		$fields = [];
		foreach ($sources as $key => $label) {
			$fields["redistribute$key"] = self::b($label);
			if ($daemon === 'rip') {
				$fields["redistribute{$key}_metric"] = self::metrics();
			} elseif ($daemon === 'ospf') {
				$fields["redistribute{$key}_metric"] = self::n('Metric', 0, 16777214);
				$fields["redistribute{$key}_metrictype"] = self::n('Metric Type', 1, 2);
			}
			$fields["redistribute{$key}_routemap"] = self::r('Route Map', 'routemap');
			if ($daemon !== 'ospf6') {
				$fields["redistribute{$key}_distlist"] = self::r('Distribute List', 'acl');
			}
		}
		return $fields;
	}

	private static function areaType(bool $nssa = true): array {
		$choices = ['none' => 'Normal (default)', 'stub' => 'Stub Area (stub)', 'nosum' => 'Totally Stub (stub no-summary)'];
		return $nssa ? $choices + ['nssa' => 'Not so Stub Area (nssa)', 'nssanosum' => 'Not so Totally Stub Area (nssa no-summary)'] : $choices;
	}

	private static function areaFilters(): array {
		return ['exportlist' => self::r('Export List', 'acl'), 'importlist' => self::r('Import List', 'acl'),
			'filterlist_out' => self::r('Filter List (Out)', 'prefix'), 'filterlist_in' => self::r('Filter List (In)', 'prefix')];
	}

	/** @return array<string,array<string,mixed>> */
	public static function forms(): array {
		static $forms = null;
		return $forms ??= self::build();
	}

	/** @return list<string> */
	public static function pages(): array {
		return ['frr', 'frr-bgp', 'frr-ospf', 'frr-ospf6', 'frr-rip', 'frr-bfd'];
	}

	/** @return array<string,array<string,mixed>> the forms of one page in tab order */
	public static function pageForms(string $page): array {
		return array_filter(self::forms(), static fn(array $form): bool => $form['page'] === $page);
	}

	private static function build(): array {
		$families = ['no' => 'No', 'ipv4' => 'IPv4', 'ipv6' => 'IPv6', 'yes' => 'IPv4+IPv6'];
		$forms = [];
		$forms['global'] = ['page' => 'frr', 'tab' => 'Global Settings', 'title' => 'Global Settings', 'section' => 'frr', 'kind' => 'record',
			'fields' => [
				'enable' => self::b('Enable'), 'routerid' => self::t('Default Router ID', 'ip'), 'password' => self::t('Master Password', 'password', 64),
				'passwordencrypt' => self::b('Encrypt Password'), 'ignoreipsecrestart' => self::b('Ignore IPsec Restart'),
				'carpstatusvid' => self::r('CARP Status IP', 'carp'),
				'logging' => self::b('Syslog Logging'), 'pkgloglevel' => self::e('Package Logging Level', ['none' => 'None', 'info' => 'Info (verbose)'], 'none'),
				'enablesnmpagentx' => self::b('Enable SNMP AgentX'),
				'row' => self::rows('Routes', ['acceptfilter' => self::b('Do Not Accept'), 'nullroute' => self::b('Null Route'),
					'routevalue' => self::t('Subnet', 'netany'), 'routetarget' => self::r('Static Route Target', 'routetarget')]),
				'nht' => self::e('Resolve via default route', ['none' => 'None', 'ipv4' => 'IPv4', 'ipv6' => 'IPv6', 'both' => 'IPv4 + IPv6'], 'none'),
			],
			'sections' => [['Global Settings', ['enable', 'routerid', 'password', 'passwordencrypt', 'ignoreipsecrestart', 'carpstatusvid']],
				['Logging', ['logging', 'pkgloglevel']], ['Modules', ['enablesnmpagentx']], ['Route Handling', ['row']],
				['Next hop Tracking', ['nht']]]];
		$forms['acls'] = ['page' => 'frr', 'tab' => 'Access Lists', 'title' => 'Access Lists', 'section' => 'frrglobalacls', 'kind' => 'list', 'item' => 'access list',
			'columns' => ['iptype' => 'IP Type', 'name' => 'Name', 'descr' => 'Description'], 'key' => 'name',
			'fields' => ['type' => self::e('Type', ['standard' => 'Standard', 'extended' => 'Extended', 'zebra' => 'Zebra'], 'zebra'),
				'iptype' => self::e('IP Type', ['IPv4' => 'IPv4', 'IPv6' => 'IPv6'], 'IPv4'),
				'name' => self::t('Name', 'word', 64), 'descr' => self::t('Description', '', 100),
				'row' => self::rows('Access List Entries', ['seq' => self::n('Sequence', 1, 4294967295), 'action' => self::action(),
					'source' => self::t('Source Network', 'netany'), 'sourceany' => self::b('Source Any'),
					'destination' => self::t('Destination Network', 'netany'), 'destinationany' => self::b('Destination Any'),
					'exactmatch' => self::b('Exact')])],
			'sections' => [['Access List', ['type', 'iptype', 'name', 'descr']], ['Access List Entries', ['row']]]];
		$forms['prefixes'] = ['page' => 'frr', 'tab' => 'Prefix Lists', 'title' => 'Prefix Lists', 'section' => 'frrglobalprefixes', 'kind' => 'list', 'item' => 'prefix list',
			'columns' => ['iptype' => 'IP Type', 'name' => 'Name', 'descr' => 'Description'], 'key' => 'name',
			'fields' => ['iptype' => self::e('IP Type', ['IPv4' => 'IPv4', 'IPv6' => 'IPv6'], 'IPv4'),
				'name' => self::t('Name', 'word', 64), 'descr' => self::t('Description', '', 80),
				'row' => self::rows('Prefix List Entries', ['seq' => self::n('Sequence', 1, 4294967295), 'action' => self::action(),
					'source' => self::t('Network', 'netany'), 'any' => self::b('Any'), 'ge' => self::n('Minimum Prefix', 0, 128), 'le' => self::n('Maximum Prefix', 0, 128)])],
			'sections' => [['Prefix List', ['iptype', 'name', 'descr']], ['Prefix List Entries', ['row']]]];
		$sourceProtocols = ['none' => 'None', 'bgp' => 'BGP', 'connected' => 'Connected', 'isis' => 'IS-IS', 'kernel' => 'Kernel', 'ospf' => 'OSPF',
			'ospf6' => 'OSPFv3', 'rip' => 'RIP', 'ripng' => 'RIPng', 'static' => 'Static', 'system' => 'System'];
		$forms['routemaps'] = ['page' => 'frr', 'tab' => 'Route Maps', 'title' => 'Route Maps', 'section' => 'frrglobalroutemaps', 'kind' => 'list', 'item' => 'route map entry',
			'columns' => ['name' => 'Name', 'descr' => 'Description', 'action' => 'Permit/Deny', 'seq' => 'Sequence'], 'key' => 'name+seq',
			'fields' => [
				'name' => self::t('Name', 'word', 64), 'descr' => self::t('Description', '', 80), 'action' => self::action(), 'seq' => self::n('Sequence', 1, 65535),
				'call' => self::r('Call Route Map', 'routemap'), 'exitaction' => self::r('Exit Action', 'exitaction'),
				'acl_match' => self::r('Match ACL', 'acl'), 'prefix_match' => self::r('Match Prefix List', 'prefix'),
				'nexthop_action' => self::e('Next Hop Action', ['none' => 'None', 'match-peer' => 'Match peer', 'match-acl' => 'Match ACL', 'match-pl' => 'Match prefix list', 'set' => 'Set'], 'none'),
				'nexthop_peer' => self::r('Peer', 'nexthop'), 'nexthop_acl' => self::r('ACL', 'acl'), 'nexthop_pl' => self::r('Prefix List', 'prefix'),
				'metric_action' => self::e('Metric Action', ['none' => 'None', 'match' => 'Match', 'set' => 'Set', 'settype1' => 'Set (type 1)', 'settype2' => 'Set (type 2)'], 'none'),
				'metric_value' => self::n('Metric Value', 0, 4294967295), 'weight' => self::n('Weight', 0, 4294967295),
				'localpref_action' => self::e('Local Pref Action', ['none' => 'None', 'match' => 'Match', 'set' => 'Set'], 'none'),
				'localpref_value' => self::n('Local Preference', 0, 4294967295),
				'aspath_action' => self::e('AS Path Action', ['none' => 'None', 'match' => 'Match', 'setexclude' => 'Set exclude', 'setprepend' => 'Set prepend', 'setprependlast' => 'Set prepend last AS'], 'none'),
				'aspath_match' => self::r('Match AS Path', 'aspath'), 'aspath_value' => self::t('Set AS List', 'aslist', 128),
				'community_action' => self::e('Community Action', ['none' => 'None', 'match' => 'Match', 'matchexact' => 'Match exact', 'set' => 'Set'], 'none'),
				'community_match' => self::r('Match Community', 'community'), 'community_set' => self::t('Set Community', 'communities', 128), 'community_additive' => self::b('Additive'),
				'origin_action' => self::e('Origin Action', ['none' => 'None', 'match' => 'Match', 'set' => 'Set'], 'none'),
				'origin_value' => self::e('Origin Name', ['none' => 'None', 'egp' => 'EGP', 'igp' => 'IGP', 'incomplete' => 'Incomplete'], 'none'),
				'source_proto' => self::e('Match Source Protocol', $sourceProtocols, 'none'),
				'tag_action' => self::e('Tag Action', ['none' => 'None', 'match' => 'Match', 'set' => 'Set'], 'none'), 'tag_value' => self::n('Tag Value', 1, 4294967295),
				'rpki_state' => self::e('Validate BGP Updates', ['none' => 'None', 'notfound' => 'Not found', 'invalid' => 'Invalid', 'valid' => 'Valid'], 'none')],
			'sections' => [['Route Map Entry', ['name', 'descr', 'action', 'seq']], ['Logic Control', ['call', 'exitaction']], ['Access Lists', ['acl_match']],
				['Prefix Lists', ['prefix_match']], ['Next Hop', ['nexthop_action', 'nexthop_peer', 'nexthop_acl', 'nexthop_pl']],
				['Metric', ['metric_action', 'metric_value']], ['Weight', ['weight']], ['Local Preference', ['localpref_action', 'localpref_value']],
				['BGP AS Paths', ['aspath_action', 'aspath_match', 'aspath_value']],
				['BGP Communities', ['community_action', 'community_match', 'community_set', 'community_additive']], ['Origin', ['origin_action', 'origin_value']],
				['Source Protocol', ['source_proto']], ['Tags', ['tag_action', 'tag_value']], ['RPKI', ['rpki_state']]]];
		$forms['raw'] = ['page' => 'frr', 'tab' => 'Raw Config', 'title' => 'Raw Config', 'section' => 'frrglobalraw', 'kind' => 'record',
			'fields' => [
				'row' => self::rows('TCP MD5 Peers', ['tcpsigsrc' => self::t('Local Source Address', 'ip'), 'tcpsigdst' => self::t('Remote Peer Address', 'ip'),
					'tcpsigpw' => self::t('MD5 Password', 'password', 80), 'tcpsigbidir' => self::b('Bidirectional SA')]),
				'frr' => self::x('SAVED frr.conf')],
			'sections' => [['Manual TCP MD5 Peers', ['row']], ['RAW Configuration Files', ['frr']]]];

		$forms['bgp'] = ['page' => 'frr-bgp', 'tab' => 'BGP', 'title' => 'BGP', 'section' => 'frrbgp', 'kind' => 'record',
			'fields' => [
				'enable' => self::b('Enable'), 'adjacencylog' => self::b('Log Adjacency Changes'), 'asnum' => self::t('Local AS', 'asn', 16),
				'routerid' => self::t('Router ID', 'ipv4', 15),
				'timers_keepalive' => self::n('Timers', 0, 65535), 'timers_holdtime' => self::n('Hold Time', 0, 65535),
				'timers_updatedelay' => self::n('Update Delay', 0, 3600), 'timers_peerwait' => self::n('Peer Wait', 1, 3600),
				'nodefipv4unicast' => self::b('Disable Default IPv4 Unicast'),
				'enablesnmpagentx' => self::b('Enable SNMP AgentX'), 'enablerpki' => self::b('Enable BGP RPKI'),
				'shutdown' => self::b('Global Neighbor Shutdown'), 'shutdownmessage' => self::t('Message', 'printable', 128),
				'grglobaldisable' => self::b('Disable BGP Graceful Restart'), 'disablepreservefwstate' => self::b('Preserve FW State'),
				'grstalepathtime' => self::n('Timers', 1, 4095), 'grrestarttimetime' => self::n('Restart Time', 1, 4095),
				'grselectdefertime' => self::n('Select Defer Time', 0, 3600), 'grribstaletime' => self::n('RIB Stale Time', 1, 3600),
				'gsenable' => self::b('Enable BGP Graceful Shutdown'),
				'redistributeconnected' => self::e('Redistribute Local', $families, 'no'), 'redistributestatic' => self::e('Redistribute Static', $families, 'no'),
				'redistributekernel' => self::e('Redistribute Kernel', $families, 'no'), 'redistributeospf' => self::e('Redistribute OSPF', $families, 'no'),
				'redistributeospf6' => self::e('Redistribute OSPFv3', $families, 'no'), 'redistributerip' => self::e('Redistribute RIP', $families, 'no'),
				'rpkipollingperiod' => self::n('Timers', 1, 86400), 'rpkiexpireinterval' => self::n('Expire Interval', 600, 172800),
				'rpkiretryinterval' => self::n('Retry Interval', 1, 7200),
				'row' => self::rows('Networks to Distribute', ['distributeroutevalue' => self::t('Subnet to Route', 'netany'), 'distributeroutemap' => self::r('Route Map', 'routemap')])],
			'sections' => [['BGP Router Options', ['enable', 'adjacencylog', 'asnum', 'routerid', 'timers_keepalive', 'timers_holdtime', 'timers_updatedelay', 'timers_peerwait', 'nodefipv4unicast']],
				['Modules', ['enablesnmpagentx', 'enablerpki']], ['Global Neighbor Shutdown', ['shutdown', 'shutdownmessage']],
				['Graceful Restart/Shutdown', ['grglobaldisable', 'disablepreservefwstate', 'grstalepathtime', 'grrestarttimetime', 'grselectdefertime', 'grribstaletime', 'gsenable']],
				['Route Redistribution', ['redistributeconnected', 'redistributestatic', 'redistributekernel', 'redistributeospf', 'redistributeospf6', 'redistributerip']],
				['RPKI Timers', ['rpkipollingperiod', 'rpkiexpireinterval', 'rpkiretryinterval']], ['Network Distribution', ['row']]]];
		$forms['bgpAdvanced'] = ['page' => 'frr-bgp', 'tab' => 'Advanced', 'title' => 'Advanced', 'section' => 'frrbgpadvanced', 'kind' => 'record',
			'fields' => [
				'default_localpref' => self::n('Default Local Preference'), 'tablemap' => self::r('Table Map', 'routemap'),
				'timers_coalesce' => self::n('Coalesce Timer', 1), 'timers_routemapdelay' => self::n('Route Map Delay', 0, 600),
				'dampening_halflife' => self::n('Dampening', 1, 45), 'dampening_reuse' => self::n('Reuse Route', 1, 20000),
				'dampening_suppress' => self::n('Suppress Route', 1, 20000), 'dampening_suppressduration' => self::n('Suppress Duration', 1, 255),
				'fastexternalfailover' => self::b('Disable Fast External Failover'), 'networkimportcheck' => self::b('Network Import Check'),
				'rejcectassetasconfedset' => self::b('Reject AS_SET/AS_CONFED_SET Routes'),
				'routereflectorallowoutboundpolicy' => self::b('Route Reflector Outbound'), 'routereflectorclusterid' => self::t('Cluster ID', 'cluster', 15),
				'routereflectorclienttoclient' => self::b('Disable Client-To-Client'),
				'row' => self::rows('Aggregate Addresses', ['aggregateaddr' => self::t('Aggregate Address', 'netany'), 'aggregateasset' => self::b('Generate AS Set'), 'aggregatesummaryonly' => self::b('Summary Only')]),
				'meddeterministic' => self::b('Deterministic MED'), 'medalwayscompare' => self::b('Always Compare MED'), 'maxmedadmin' => self::b('Max MED'),
				'maxmedadminvalue' => self::n('Definite Max MED', 0, 4294967294), 'maxmedstartup' => self::n('Startup Max MED Time', 5, 86400),
				'maxmedstartupvalue' => self::n('Startup Max Med Value', 0, 4294967294),
				'confedas' => self::t('AS Confederation', 'asn', 16), 'confedpeers' => self::t('Confederation Peers', 'aslist', 128),
				'distanceadmin' => self::n('Administrative Distance', 1, 255), 'distanceadminprefix' => self::t('IP Source Prefix', 'netany'),
				'distanceadminacl' => self::r('Admin Distance ACL', 'acl'), 'bgpdistanceext' => self::n('BGP Distance', 1, 255),
				'bgpdistanceint' => self::n('Internal BGP Distance', 1, 255), 'bgpdistancelocal' => self::n('Local BGP Distance', 1, 255),
				'bgpbestpathasconfed' => self::b('Compare Path with Confederation'), 'bgpbestpathasignore' => self::b('Ignore AS Path'),
				'bgpbestpathasmulti' => self::b('Multipath Relax'), 'bgpbestpathasmultigenasset' => self::b('Generate an AS_SET'),
				'bgpbestpathcomparerouterid' => self::b('Compare Router ID'), 'bgpbestpathmedconfed' => self::b('MED Confederation'),
				'bgpbestpathmedmissing' => self::b('Missing MED'),
				'disableebgpconnectedroutecheck' => self::b('eBGP Nexthop Connected'), 'enforcefirstas' => self::b('Enforce First AS'),
				'disableebgprequirepolicy' => self::b('Disable eBGP Require Policy'),
				'subgrouppktqueuemax' => self::n('Subgroup Packet Queue', 20, 100), 'writequanta' => self::n('Write Quanta', 1, 10000)],
			'defaults' => ['enforcefirstas' => 'on'],
			'sections' => [['Advanced Options', ['default_localpref', 'tablemap']],
				['Advanced Timers', ['timers_coalesce', 'timers_routemapdelay', 'dampening_halflife', 'dampening_reuse', 'dampening_suppress', 'dampening_suppressduration']],
				['Advanced Routing Behavior', ['fastexternalfailover', 'networkimportcheck', 'rejcectassetasconfedset']],
				['Route Reflecting', ['routereflectorallowoutboundpolicy', 'routereflectorclusterid', 'routereflectorclienttoclient']],
				['Aggregate Behavior', ['row']],
				['Multi-Exit Discriminator', ['meddeterministic', 'medalwayscompare', 'maxmedadmin', 'maxmedadminvalue', 'maxmedstartup', 'maxmedstartupvalue']],
				['Confederation', ['confedas', 'confedpeers']],
				['Distance', ['distanceadmin', 'distanceadminprefix', 'distanceadminacl', 'bgpdistanceext', 'bgpdistanceint', 'bgpdistancelocal']],
				['Best Path Selection', ['bgpbestpathasconfed', 'bgpbestpathasignore', 'bgpbestpathasmulti', 'bgpbestpathasmultigenasset', 'bgpbestpathcomparerouterid', 'bgpbestpathmedconfed', 'bgpbestpathmedmissing']],
				['eBGP', ['disableebgpconnectedroutecheck', 'enforcefirstas', 'disableebgprequirepolicy']],
				['Networking Behavior', ['subgrouppktqueuemax', 'writequanta']]]];
		$allowAs = ['disabled' => 'Disabled'] + array_combine(array_map('strval', range(1, 10)), array_map('strval', range(1, 10))) + ['origin' => 'Origin'];
		$forms['bgpNeighbors'] = ['page' => 'frr-bgp', 'tab' => 'Neighbors', 'title' => 'Neighbors', 'section' => 'frrbgpneighbors', 'kind' => 'list', 'item' => 'neighbor',
			'columns' => ['peer' => 'Neighbor Name/Addr', 'descr' => 'Description', 'asnum' => 'Remote AS', 'shutdown' => 'Shutdown'], 'key' => 'peer',
			'fields' => [
				'peer' => self::t('Name/Address', 'peer', 64), 'descr' => self::t('Description', '', 80), 'peergroup' => self::r('Peer Group', 'neighborgroup'),
				'password' => self::t('Password', 'password', 80),
				'password_type' => self::e('Password Type', ['none' => 'None', 'both' => 'FRR and setkey', 'both-bidir' => 'FRR and setkey (bidirectional)', 'frr' => 'FRR only',
					'setkey' => 'setkey only', 'setkey-bidir' => 'setkey only (bidirectional)'], 'none'),
				'shutdown' => self::b('Shutdown'), 'shutdownmessage' => self::t('Shutdown Message', 'printable', 128), 'shutdownautortt' => self::n('Auto-Shutdown', 1, 65535),
				'shutdownautokeepalive' => self::n('Auto-Shutdown Keepalive Count', 1, 65535),
				'asnum' => self::t('Remote AS', 'asnpeer', 16), 'updatesource_type' => self::e('Update Source Type', ['ipv4' => 'IPv4', 'ipv6' => 'IPv6'], 'ipv4'),
				'updatesource' => self::r('Update Source', 'interface'), 'bothaf' => self::b('Address Family'),
				'defaultoriginate' => self::e('Default Originate', $families, 'no'), 'defaultoriginateroutemap' => self::r('Default Originate Route Map', 'routemap'),
				'sendcommunity' => self::e('Send Community', ['disabled' => 'Disabled', 'enabled' => 'Enabled', 'standard' => 'Standard', 'extended' => 'Extended', 'both' => 'Both'], 'disabled'),
				'nexthopself' => self::e('Next Hop Self', ['disabled' => 'Disabled', 'enabled' => 'Enabled', 'force' => 'Force'], 'disabled'),
				'softreconfigurationinbound' => self::b('Inbound Soft Reconfiguration'),
				'timers_keepalive' => self::n('Timers', 0, 65535), 'timers_holdtime' => self::n('Hold Time', 0, 65535), 'timers_connect' => self::n('Connect Timer', 1, 65535),
				'distribute_in' => self::r('Distribute List Filter (in)', 'acl'), 'distribute_out' => self::r('Distribute List Filter (out)', 'acl'),
				'prefixfilter_in' => self::r('Prefix List Filter (in)', 'prefix'), 'prefixfilter_out' => self::r('Prefix List Filter (out)', 'prefix'),
				'aspathfilter_in' => self::r('AS Path Filter (in)', 'aspath'), 'aspathfilter_out' => self::r('AS Path Filter (out)', 'aspath'),
				'routemap_in' => self::r('Route Map Filter (in)', 'routemap'), 'routemap_out' => self::r('Route Map Filter (out)', 'routemap'),
				'unsuppressmap' => self::r('Unsuppress Route Map', 'routemap'),
				'bfdenable' => self::b('BFD'), 'bfd_check_control_plane_failure' => self::b('BFD Check Control Plane Failure'), 'bfd_peer' => self::r('BFD Peer', 'bfdpeer'),
				'grmode' => self::e('Graceful Restart Mode', ['default' => 'Default', 'restart' => 'Restart', 'helper' => 'Helper', 'disable' => 'Disable'], 'default'),
				'weight' => self::n('Weight', 0, 65535), 'passive' => self::b('Passive'), 'addpathtxallpaths' => self::b('Path Advertise'),
				'addpathtxbestpathperas' => self::b('Path Transmit'), 'advertisementinterval' => self::n('Advertisement Interval', 0, 600),
				'allowasin' => self::e('Allow AS Inbound', $allowAs, 'disabled'), 'asoverride' => self::b('AS Override'),
				'attributeunchanged' => self::b('Attribute Unchanged'), 'attributeunchanged_aspath' => self::b('AS Path'), 'attributeunchanged_med' => self::b('Med'),
				'attributeunchanged_nexthop' => self::b('Next Hop'),
				'capability' => self::b('Advertise Capability'), 'capability_nexthop' => self::b('Advertise Capability Nexthop'),
				'capability_orf' => self::e('Advertise ORF Capability', ['disabled' => 'Disabled', 'send' => 'Send', 'receive' => 'Receive', 'both' => 'Both'], 'disabled'),
				'dontcapabilitynegotiate' => self::b('Disable Capability Negotiation'), 'overridecapability' => self::b('Override Capability Negotiation'),
				'ttlsecurityhops' => self::n('TTL Security Hops', 1, 254), 'disableconnectedcheck' => self::b('Disable Connected Check'),
				'ebgpmultihop' => self::n('EBGP Multi-Hop', 0, 255), 'enforcemultihop' => self::b('Enforce EBGP Multi-Hop'),
				'localas_num' => self::t('Local AS', 'asn', 16), 'localas_noprepend' => self::b('No Prepend'), 'localas_replaceas' => self::b('Replace AS'),
				'maximumprefix_num' => self::n('Maximum Prefix', 1), 'maximumprefix_threshold' => self::n('Warning Threshold', 1, 100),
				'maximumprefix_warnonly' => self::b('Warn Only'), 'maximumprefix_restart' => self::n('Restart Interval', 1, 65535),
				'maximumprefixout_num' => self::n('Maximum Prefix Out', 1),
				'removeprivateas' => self::b('Remove Private AS'), 'removeprivateas_all' => self::b('Apply to All'), 'removeprivateas_replace' => self::b('Replace AS'),
				'routeclient_reflector' => self::b('Route Reflector Client'), 'routeclient_server' => self::b('Route Server Client'), 'solo' => self::b('Solo Peer')],
			'sections' => [['Neighbor', ['peer', 'descr', 'peergroup', 'password', 'password_type']],
				['Shutdown', ['shutdown', 'shutdownmessage', 'shutdownautortt', 'shutdownautokeepalive']],
				['Basic Options', ['asnum', 'updatesource_type', 'updatesource', 'bothaf', 'defaultoriginate', 'defaultoriginateroutemap', 'sendcommunity', 'nexthopself',
					'softreconfigurationinbound', 'timers_keepalive', 'timers_holdtime', 'timers_connect']],
				['Peer Filtering', ['distribute_in', 'distribute_out', 'prefixfilter_in', 'prefixfilter_out', 'aspathfilter_in', 'aspathfilter_out', 'routemap_in', 'routemap_out', 'unsuppressmap']],
				['BFD', ['bfdenable', 'bfd_check_control_plane_failure', 'bfd_peer']], ['Graceful Restart', ['grmode']],
				['Advanced Options', ['weight', 'passive', 'addpathtxallpaths', 'addpathtxbestpathperas', 'advertisementinterval', 'allowasin', 'asoverride', 'attributeunchanged',
					'attributeunchanged_aspath', 'attributeunchanged_med', 'attributeunchanged_nexthop', 'capability', 'capability_nexthop', 'capability_orf',
					'dontcapabilitynegotiate', 'overridecapability', 'ttlsecurityhops', 'disableconnectedcheck', 'ebgpmultihop', 'enforcemultihop', 'localas_num',
					'localas_noprepend', 'localas_replaceas', 'maximumprefix_num', 'maximumprefix_threshold', 'maximumprefix_warnonly', 'maximumprefix_restart',
					'maximumprefixout_num', 'removeprivateas', 'removeprivateas_all', 'removeprivateas_replace', 'routeclient_reflector', 'routeclient_server', 'solo']]]];
		$forms['bgpAspaths'] = ['page' => 'frr-bgp', 'tab' => 'AS Paths', 'title' => 'AS Paths', 'section' => 'frrbgpaspaths', 'kind' => 'list', 'item' => 'AS path',
			'columns' => ['name' => 'Name', 'descr' => 'Description'], 'key' => 'name',
			'fields' => ['name' => self::t('Name', 'word', 64), 'descr' => self::t('Description', '', 80),
				'row' => self::rows('AS Path Entries', ['seq' => self::n('Sequence', 1, 4294967295), 'action' => self::action(), 'regex' => self::t('Regular Expression', 'regex', 128)])],
			'sections' => [['AS Path', ['name', 'descr']], ['AS Path Entries', ['row']]]];
		$forms['bgpCommunities'] = ['page' => 'frr-bgp', 'tab' => 'Communities', 'title' => 'Communities', 'section' => 'frrbgpcommunities', 'kind' => 'list', 'item' => 'community list',
			'columns' => ['name' => 'Name', 'descr' => 'Description'], 'key' => 'name',
			'fields' => ['name' => self::t('Name', 'word', 64), 'descr' => self::t('Description', '', 80),
				'listtype' => self::e('Community List Type', ['standard' => 'Standard', 'expanded' => 'Expanded'], 'standard'),
				'row' => self::rows('Community List Entries', ['seq' => self::n('Sequence', 1, 4294967295), 'action' => self::action(), 'community' => self::t('Community', 'communityentry', 128)])],
			'sections' => [['Community List', ['name', 'descr', 'listtype']], ['Community List Entries', ['row']]]];
		$forms['bgpRpki'] = ['page' => 'frr-bgp', 'tab' => 'RPKI Cache Servers', 'title' => 'RPKI Cache Servers', 'section' => 'frrbgprpkicacheservers', 'kind' => 'list',
			'item' => 'cache server', 'columns' => ['cacheserver' => 'Cache Server Address', 'port' => 'Port', 'preference' => 'Preference'], 'key' => 'cacheserver',
			'fields' => ['cacheserver' => self::t('Address', 'host', 253), 'port' => self::n('Port', 1, 65535), 'preference' => self::n('Preference', 1, 255),
				'username' => self::t('Username', 'word', 64), 'privkeypath' => self::t('Private Key Path', 'path', 255), 'pubkeypath' => self::t('Public Key Path', 'path', 255)],
			'sections' => [['RPKI Cache Server', ['cacheserver', 'port', 'preference', 'username', 'privkeypath', 'pubkeypath']]]];

		$forms['ospf'] = ['page' => 'frr-ospf', 'tab' => 'OSPF', 'title' => 'OSPF', 'section' => 'frrospfd', 'kind' => 'record',
			'fields' => [
				'enable' => self::b('Enable'), 'adjacencylog' => self::b('Log Adjacency Changes'), 'routerid' => self::t('Router ID', 'ipv4', 15),
				'spfholdtime' => self::n('SPF Hold Time', 0, 600000), 'spfdelay' => self::n('SPF Delay', 0, 600000), 'enablesnmpagentx' => self::b('Enable SNMP AgentX'),
				'defaultarea' => self::t('Default Area', 'area', 15), 'defaultareatype' => self::e('Default Area Type', self::areaType(), 'none'),
				'row' => self::rows('OSPF Networks', ['routevalue' => self::t('OSPF Subnet', 'net4'), 'routearea' => self::t('Area ID', 'area', 15)]),
			] + self::redistribution(['connectedsubnets' => 'Connected Networks', 'kernel' => 'FreeSense Kernel Routes', 'bgp' => 'BGP Routes', 'rip' => 'RIP Routes',
				'static' => 'FRR Static Routes'], 'ospf') + [
				'redistributedefaultroute' => self::b('Redistribute Default'), 'redistributedefaultroute_always' => self::b('Always Redistribute'),
				'redistributedefaultroute_metric' => self::n('Default Metric', 0, 16777214), 'redistributedefaultroute_metrictype' => self::n('Default Metric Type', 1, 2),
				'redistributedefaultroute_routemap' => self::r('Route Map', 'routemap'),
				'rfc1583' => self::b('RFC 1583 Compatibility'), 'opaquelsa' => self::b('Opaque LSA'), 'referencebandwidth' => self::n('Reference Bandwidth', 1, 4294967),
				'max_metric_administrative' => self::b('Max Metric'), 'max_metric_startup' => self::n('Startup Seconds', 5, 86400),
				'max_metric_shutdown' => self::n('Shutdown Seconds', 5, 100), 'writemultiplier' => self::n('Write Multiplier', 1, 100),
				'abrtype' => self::e('ABR type', ['cisco' => 'Cisco', 'ibm' => 'IBM', 'shortcut' => 'Shortcut', 'standard' => 'Standard'], 'cisco')],
			'sections' => [['OSPF', ['enable', 'adjacencylog', 'routerid', 'spfholdtime', 'spfdelay']], ['Modules', ['enablesnmpagentx']],
				['Default Area', ['defaultarea', 'defaultareatype']], ['OSPF Networks', ['row']],
				['Route Redistribution', ['redistributeconnectedsubnets', 'redistributeconnectedsubnets_metric', 'redistributeconnectedsubnets_metrictype', 'redistributeconnectedsubnets_routemap', 'redistributeconnectedsubnets_distlist',
					'redistributekernel', 'redistributekernel_metric', 'redistributekernel_metrictype', 'redistributekernel_routemap', 'redistributekernel_distlist',
					'redistributebgp', 'redistributebgp_metric', 'redistributebgp_metrictype', 'redistributebgp_routemap', 'redistributebgp_distlist',
					'redistributerip', 'redistributerip_metric', 'redistributerip_metrictype', 'redistributerip_routemap', 'redistributerip_distlist',
					'redistributestatic', 'redistributestatic_metric', 'redistributestatic_metrictype', 'redistributestatic_routemap', 'redistributestatic_distlist']],
				['Default Route Redistribution', ['redistributedefaultroute', 'redistributedefaultroute_always', 'redistributedefaultroute_metric', 'redistributedefaultroute_metrictype', 'redistributedefaultroute_routemap']],
				['Advanced', ['rfc1583', 'opaquelsa', 'referencebandwidth', 'max_metric_administrative', 'max_metric_startup', 'max_metric_shutdown', 'writemultiplier', 'abrtype']]]];
		$forms['ospfAreas'] = ['page' => 'frr-ospf', 'tab' => 'Areas', 'title' => 'Areas', 'section' => 'frrospfdareas', 'kind' => 'list', 'item' => 'area',
			'columns' => ['area' => 'Area', 'descr' => 'Description', 'type' => 'Type', 'authtype' => 'Authentication'], 'key' => 'area',
			'fields' => ['area' => self::t('Area', 'area', 15), 'descr' => self::t('Description', '', 80), 'type' => self::e('Area Type', self::areaType(), 'none'),
				'defaultcost' => self::n('Default Route Cost', 0, 16777215), 'shortcut' => self::e('ABR Shortcut', ['default' => 'Default', 'enable' => 'Enable', 'disable' => 'Disable'], 'default'),
				'authtype' => self::e('Authentication Type', ['' => 'None', 'digest' => 'Message digest', 'simple' => 'Simple'], ''),
				'row' => self::rows('Summary Range', ['rangeprefix' => self::t('Summary Prefix', 'net4'), 'rangenotadvertise' => self::b('Do Not Advertise'),
					'rangecost' => self::n('Cost (0-16777215)', 0, 16777215), 'subprefix' => self::t('Substitute Prefix', 'net4')])] + self::areaFilters(),
			'sections' => [['Area Options', ['area', 'descr', 'type', 'defaultcost', 'shortcut']], ['Authentication', ['authtype']], ['Route Summarization', ['row']],
				['ABR Summary Route Filtering', ['exportlist', 'importlist', 'filterlist_out', 'filterlist_in']]]];
		$forms['ospfInterfaces'] = ['page' => 'frr-ospf', 'tab' => 'Interfaces', 'title' => 'Interfaces', 'section' => 'frrospfdinterfaces', 'kind' => 'list', 'item' => 'interface',
			'columns' => ['interface' => 'Interface', 'descr' => 'Description', 'metric' => 'Metric', 'interfacearea' => 'Area', 'authtype' => 'Authentication'], 'key' => 'interface',
			'fields' => ['interface' => self::r('Interface', 'interface'), 'descr' => self::t('Description', '', 80),
				'networktype' => self::e('Network Type', ['' => 'Default', 'broadcast' => 'Broadcast', 'non-broadcast' => 'Non-broadcast', 'point-to-multipoint' => 'Point-to-multipoint', 'point-to-point' => 'Point-to-point'], ''),
				'passive' => self::b('Interface is Passive'), 'mtuignore' => self::b('Ignore MTU'),
				'metric' => self::n('Metric', 1, 65535), 'interfacearea' => self::t('Area', 'area', 15), 'acceptfilter' => self::b('Accept Filter'),
				'authtype' => self::e('Authentication Type', ['' => 'None', 'digest' => 'Message digest', 'simple' => 'Simple', 'null' => 'Null'], ''), 'password' => self::t('Password', 'password', 16),
				'routerpriorityelections' => self::n('Router Priority', 0, 255), 'retransmitinterval' => self::n('Retransmit Interval', 3, 65535),
				'hellointervalinseconds' => self::n('Hello Interval', 1, 65535), 'deadtimer' => self::n('Dead Interval', 1, 65535), 'minimalhello' => self::n('Minimal Hello', 1, 10),
				'bfdenable' => self::b('BFD Enable')],
			'sections' => [['Interface Options', ['interface', 'descr', 'networktype', 'passive', 'mtuignore']], ['OSPF Interface Handling', ['metric', 'interfacearea', 'acceptfilter']],
				['Authentication', ['authtype', 'password']], ['Advanced', ['routerpriorityelections', 'retransmitinterval', 'hellointervalinseconds', 'deadtimer', 'minimalhello']],
				['BFD', ['bfdenable']]]];
		$forms['ospfNeighbors'] = ['page' => 'frr-ospf', 'tab' => 'Neighbors', 'title' => 'Neighbors', 'section' => 'frrospfdneighbors', 'kind' => 'list', 'item' => 'neighbor',
			'columns' => ['neighbor' => 'Neighbor', 'descr' => 'Description', 'priority' => 'Priority', 'pollinginterval' => 'Polling Interval'], 'key' => 'neighbor',
			'fields' => ['neighbor' => self::t('OSPF Neighbor IPv4 Address', 'ipv4', 15), 'descr' => self::t('Description', '', 80),
				'priority' => self::n('Neighbor Priority', 0, 255), 'pollinginterval' => self::n('Dead Neighbor Polling interval', 1, 65535)],
			'sections' => [['OSPF Neighbors', ['neighbor', 'descr', 'priority', 'pollinginterval']]]];

		$forms['ospf6'] = ['page' => 'frr-ospf6', 'tab' => 'OSPF6', 'title' => 'OSPF6', 'section' => 'frrospf6d', 'kind' => 'record',
			'fields' => [
				'enable' => self::b('Enable'), 'adjacencylog' => self::b('Log Adjacency Changes'), 'routerid' => self::t('Router ID', 'ipv4', 15),
				'updatefib' => self::e('Disable FIB updates (Routing table)', ['none' => 'None', 'stub' => 'Stub router'], 'none'),
				'spfholdtime' => self::n('SPF Hold Time', 0, 600000), 'spfdelay' => self::n('SPF Delay', 0, 600000), 'enablesnmpagentx' => self::b('Enable SNMP AgentX'),
				'defaultarea' => self::t('Default Area', 'area', 15), 'defaultareatype' => self::e('Default Area Type', self::areaType(false), 'none'),
				'row' => self::rows('Distribute Ranges', ['routevalue' => self::t('Subnet to Route', 'net6'), 'routearea' => self::t('Area ID', 'area', 15), 'routecost' => self::n('Cost', 0, 16777215)]),
			] + self::redistribution(['connectedsubnets' => 'Connected Networks', 'kernel' => 'FreeSense Kernel Routes', 'bgp' => 'BGP Routes', 'static' => 'FRR Static Routes'], 'ospf6') + self::areaFilters() + [
				'referencebandwidth' => self::n('Reference Bandwidth', 1, 4294967), 'distance' => self::n('Distance', 1, 255), 'distance_external' => self::n('External Distance', 1, 255),
				'distance_interarea' => self::n('Inter-area Distance', 1, 255), 'distance_intraarea' => self::n('Intra-area Distance', 1, 255)],
			'sections' => [['OSPF6', ['enable', 'adjacencylog', 'routerid', 'updatefib', 'spfholdtime', 'spfdelay']], ['Modules', ['enablesnmpagentx']],
				['Default Area', ['defaultarea', 'defaultareatype']], ['Route Distribution', ['row']],
				['Route Redistribution', ['redistributeconnectedsubnets', 'redistributeconnectedsubnets_routemap', 'redistributekernel', 'redistributekernel_routemap',
					'redistributebgp', 'redistributebgp_routemap', 'redistributestatic', 'redistributestatic_routemap']],
				['Route Filtering', ['exportlist', 'importlist', 'filterlist_out', 'filterlist_in']],
				['Advanced', ['referencebandwidth', 'distance', 'distance_external', 'distance_interarea', 'distance_intraarea']]]];
		$forms['ospf6Areas'] = ['page' => 'frr-ospf6', 'tab' => 'Areas', 'title' => 'Areas', 'section' => 'frrospfd6areas', 'kind' => 'list', 'item' => 'area',
			'columns' => ['area' => 'Area', 'descr' => 'Description', 'type' => 'Type'], 'key' => 'area',
			'fields' => ['area' => self::t('Area', 'area', 15), 'descr' => self::t('Description', '', 80), 'type' => self::e('Area Type', self::areaType(false), 'none'),
				'row' => self::rows('Ranges', ['rangeprefix' => self::t('Prefix', 'net6'), 'rangenotadvertise' => self::b('Do Not Advertise'), 'rangecost' => self::n('Cost (0-16777215)', 0, 16777215)])]
				+ self::areaFilters(),
			'sections' => [['Area Options', ['area', 'descr', 'type']], ['Range Overrides', ['row']], ['ABR Summary Route Filtering', ['exportlist', 'importlist', 'filterlist_out', 'filterlist_in']]]];
		$forms['ospf6Interfaces'] = ['page' => 'frr-ospf6', 'tab' => 'Interfaces', 'title' => 'Interfaces', 'section' => 'frrospf6dinterfaces', 'kind' => 'list', 'item' => 'interface',
			'columns' => ['interface' => 'Interface', 'descr' => 'Description', 'metric' => 'Metric', 'interfacearea' => 'Area'], 'key' => 'interface',
			'fields' => ['interface' => self::r('Interface', 'interface'), 'descr' => self::t('Description', '', 80),
				'networktype' => self::e('Network Type', ['' => 'Default', 'broadcast' => 'Broadcast', 'point-to-point' => 'Point-to-point'], ''),
				'passive' => self::b('Interface is Passive'), 'mtuignore' => self::b('Ignore MTU'),
				'interfacearea' => self::t('Area', 'area', 15), 'instanceid' => self::n('Instance ID', 0, 255), 'metric' => self::n('Metric', 1, 65535),
				'routerpriorityelections' => self::n('Router Priority', 0, 255), 'hellointervalinseconds' => self::n('Hello Interval', 1, 65535),
				'deadtimer' => self::n('Dead Timer', 1, 65535), 'retransmitinterval' => self::n('Retransmit Interval', 3, 65535), 'bfdenable' => self::b('BFD Enable')],
			'sections' => [['Interface Options', ['interface', 'descr', 'networktype', 'passive', 'mtuignore']], ['OSPF6 Interface Handling', ['interfacearea', 'instanceid', 'metric']],
				['Advanced', ['routerpriorityelections', 'hellointervalinseconds', 'deadtimer', 'retransmitinterval']], ['BFD', ['bfdenable']]]];

		$forms['rip'] = ['page' => 'frr-rip', 'tab' => 'RIP', 'title' => 'RIP', 'section' => 'frrripd', 'kind' => 'record',
			'fields' => ['enable' => self::b('Enable'), 'row' => self::rows('RIP Networks', ['routevalue' => self::t('RIP Subnet', 'net4')])]
				+ self::redistribution(['connectedsubnets' => 'Connected Networks', 'kernel' => 'FreeSense Kernel Routes', 'bgp' => 'BGP Routes', 'ospf' => 'OSPF Routes',
					'static' => 'FRR Static Routes'], 'rip') + [
				'redistributedefaultroute' => self::b('Redistribute Default'), 'ripversion' => self::e('RIP Version', ['2' => '2', '1' => '1'], '2'),
				'inoffsetlist' => self::r('Incoming Offset List', 'acl'), 'inmetricvalue' => self::metrics(), 'outoffsetlist' => self::r('Outgoing Offset List', 'acl'),
				'outmetricvalue' => self::metrics()],
			'sections' => [['RIP', ['enable']], ['RIP Networks', ['row']],
				['Route Redistribution', ['redistributeconnectedsubnets', 'redistributeconnectedsubnets_metric', 'redistributeconnectedsubnets_routemap', 'redistributeconnectedsubnets_distlist',
					'redistributekernel', 'redistributekernel_metric', 'redistributekernel_routemap', 'redistributekernel_distlist',
					'redistributebgp', 'redistributebgp_metric', 'redistributebgp_routemap', 'redistributebgp_distlist',
					'redistributeospf', 'redistributeospf_metric', 'redistributeospf_routemap', 'redistributeospf_distlist',
					'redistributestatic', 'redistributestatic_metric', 'redistributestatic_routemap', 'redistributestatic_distlist']],
				['Default Route Redistribution', ['redistributedefaultroute']],
				['Advanced', ['ripversion', 'inoffsetlist', 'inmetricvalue', 'outoffsetlist', 'outmetricvalue']]]];
		$versions = ['' => 'Default', '2' => '2', '1' => '1', '1 2' => '1 and 2', 'none' => 'None'];
		$forms['ripInterfaces'] = ['page' => 'frr-rip', 'tab' => 'Interfaces', 'title' => 'Interfaces', 'section' => 'frrripdinterfaces', 'kind' => 'list', 'item' => 'interface',
			'columns' => ['interface' => 'Interface', 'descr' => 'Description', 'authtype' => 'Authentication'], 'key' => 'interface',
			'fields' => ['interface' => self::r('Interface', 'interface'), 'descr' => self::t('Description', '', 80), 'passive' => self::b('Interface is Passive'),
				'authtype' => self::e('Authentication Type', ['' => 'None', 'digest' => 'Message digest', 'simple' => 'Simple'], ''), 'password' => self::t('Password', 'password', 16),
				'splithorizon' => self::e('Split Horizon', ['' => 'Default', 'none' => 'Disabled', 'splithorizon' => 'Split horizon', 'reversepoison' => 'Poisoned reverse'], ''),
				'sendbroadcast' => self::b('Send Broadcast'), 'sendversion' => self::e('Send Version', $versions, ''), 'receiveversion' => self::e('Receive Version', $versions, '')],
			'sections' => [['Interface Options', ['interface', 'descr', 'passive']], ['Authentication', ['authtype', 'password']],
				['Advanced', ['splithorizon', 'sendbroadcast', 'sendversion', 'receiveversion']]]];
		$forms['ripNeighbors'] = ['page' => 'frr-rip', 'tab' => 'Neighbors', 'title' => 'Neighbors', 'section' => 'frrripdneighbors', 'kind' => 'list', 'item' => 'neighbor',
			'columns' => ['neighbor' => 'Neighbor', 'descr' => 'Description'], 'key' => 'neighbor',
			'fields' => ['neighbor' => self::t('RIP Neighbor IPv4 Address', 'ipv4', 15), 'descr' => self::t('Description', '', 80)],
			'sections' => [['RIP Neighbors', ['neighbor', 'descr']]]];

		$forms['bfd'] = ['page' => 'frr-bfd', 'tab' => 'BFD', 'title' => 'BFD', 'section' => 'frrbfd', 'kind' => 'record',
			'fields' => ['enable' => self::b('Enable')], 'sections' => [['BFD', ['enable']]]];
		$forms['bfdPeers'] = ['page' => 'frr-bfd', 'tab' => 'Peers', 'title' => 'Peers', 'section' => 'frrbfdpeers', 'kind' => 'list', 'item' => 'peer',
			'columns' => ['peer' => 'Peer Address', 'descr' => 'Description', 'shutdown' => 'Shutdown'], 'key' => 'peer',
			'fields' => ['peer' => self::t('Peer Address', 'ip', 45), 'descr' => self::t('Description', '', 80), 'profile' => self::r('Profile', 'bfdprofile'),
				'multihop' => self::b('Multihop'), 'shutdown' => self::b('Shutdown'), 'interface' => self::r('Interface', 'interface'),
				'local_address' => self::t('Local Source Address', 'ip', 45), 'detectmultiplier' => self::n('Detect Multiplier', 2, 255),
				'receiveinterval' => self::n('Receive Interval', 10, 60000), 'transmitinterval' => self::n('Transmit Interval', 10, 60000),
				'echointerval' => self::n('Echo Interval', 10, 60000), 'echomode' => self::b('Echo Mode')],
			'sections' => [['Peer Configurations', ['peer', 'descr', 'profile']], ['Options', ['multihop', 'shutdown']], ['Source Address/Interface', ['interface', 'local_address']],
				['Advanced Options', ['detectmultiplier', 'receiveinterval', 'transmitinterval', 'echointerval', 'echomode']]]];
		$forms['bfdProfiles'] = ['page' => 'frr-bfd', 'tab' => 'Profiles', 'title' => 'Profiles', 'section' => 'frrbfdprofiles', 'kind' => 'list', 'item' => 'profile',
			'columns' => ['name' => 'Name', 'descr' => 'Description'], 'key' => 'name',
			'fields' => ['name' => self::t('Name', 'word', 64), 'descr' => self::t('Description', '', 80), 'shutdown' => self::b('Shutdown'), 'passive' => self::b('Passive'),
				'detectmultiplier' => self::n('Detect Multiplier', 2, 255), 'receiveinterval' => self::n('Receive Interval', 10, 60000),
				'transmitinterval' => self::n('Transmit Interval', 10, 60000), 'echointerval' => self::n('Echo Interval', 10, 60000),
				'minimumttl' => self::n('Minimum TTL', 1, 254), 'echomode' => self::b('Echo Mode')],
			'sections' => [['Profile Configuration', ['name', 'descr', 'shutdown', 'passive']],
				['Profile Options', ['detectmultiplier', 'receiveinterval', 'transmitinterval', 'echointerval', 'minimumttl', 'echomode']]]];
		return $forms;
	}
}
