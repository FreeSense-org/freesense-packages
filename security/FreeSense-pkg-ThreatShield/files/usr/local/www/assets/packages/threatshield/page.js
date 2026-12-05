/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {message} from '/assets/shared/language.js';
import {multiselectField, withHelp} from '/assets/shared/settings-form.js';
import {badge, el, showWhen, statTile} from '/assets/shared/ui.js';

const stateLabels = {running: 'Running', paused: 'Paused', stopped: 'Stopped', disabled: 'Disabled', unavailable: 'Unavailable'};
const stateTones = {running: 'pass', paused: 'warn', stopped: 'block', disabled: 'neutral', unavailable: 'neutral'};

function number(value) {
	return new Intl.NumberFormat(document.documentElement.lang).format(value);
}

const choiceLabels = {
	dns_coordination_mode: {
		primary: 'Primary DNS (recommended): Threat Shield on port 53, the DNS Resolver on another port',
		proxy: 'Proxy: the DNS Resolver stays on port 53 and forwards to Threat Shield on 127.0.0.1:5354',
		standalone: 'Standalone: Threat Shield answers on port 53 and the DNS Resolver is off'
	},
	upstream_mode: {
		parallel: 'Parallel: ask all upstreams, use the fastest answer (recommended)',
		fastest_addr: 'Fastest IP: benchmark upstreams and use the fastest one',
		load_balance: 'Load balancing: spread queries across all upstreams'
	},
	blocking_mode: {
		default: 'Default (0.0.0.0 and ::)', nxdomain: 'NXDOMAIN (domain does not exist)', refused: 'REFUSED (query refused)',
		null_ip: 'Null IP (0.0.0.0 and ::)', custom_ip: 'Custom sinkhole IP'
	},
	querylog_retention: {'6': '6 hours', '24': '1 day', '168': '7 days', '720': '30 days', '2160': '90 days (recommended)'},
	minutes: {'5': '5 minutes', '30': '30 minutes', '60': '1 hour', '240': '4 hours', '1440': '1 day', '0': 'Until resumed'}
};

const help = {
	enable: 'Runs the DNS filtering engine with encrypted upstreams and the blocklists.',
	dns_coordination_mode: 'Primary and proxy mode keep local host names and domain overrides of the DNS Resolver working.',
	listen_port: 'Port 53 is standard DNS. Primary mode requires 53.',
	interfaces: 'Leave empty to answer on every address. Proxy mode always listens on loopback only.',
	http_port: 'Bound to loopback only; used by these pages and the list updater.',
	upstreams: 'One per line: https://dns.quad9.net/dns-query (DoH), tls://1.1.1.1 (DoT), quic://dns.adguard-dns.com (DoQ) or a plain IP address.',
	bootstrap_dns: 'Plain IP addresses, one per line, used only to look up the host names of encrypted upstreams.',
	fallback_dns: 'Plain IP addresses, one per line, used only when no upstream answers.',
	enable_dnssec: 'Protects against spoofed and poisoned DNS answers.',
	safebrowsing_enabled: 'Blocks malware, phishing and command-and-control domains.',
	enable_safesearch: 'Enforces SafeSearch on search engines and YouTube.',
	enable_parental: 'Blocks adult content and gambling domains.',
	blocking_mode: 'What clients receive for a blocked domain.',
	block_doh_canary: 'Answers the canary domain use-application-dns.net so browsers keep using filtered DNS.',
	block_icloud_private_relay: 'Stops Apple devices from routing around the filter through mask.icloud.com.',
	querylog_enabled: 'Needed for the query log and the top lists on the status page.',
	anonymize_client_ip: 'Hides the last part of client addresses in the log and the statistics.',
	ignored_domains: 'One per line; these queries are not logged, for example frequent monitoring checks.',
	cache_size: 'Memory for cached answers; 4 MB holds about 150,000 records.',
	cache_ttl_min: '0 keeps the TTL as received.',
	cache_ttl_max: '0 sets no upper limit.',
	cache_optimistic: 'Answers from expired cache entries while refreshing them in the background.',
	health_test_domain: 'A domain the health check resolves to prove that upstream DNS works.',
	ratelimit: 'Queries per second for each client subnet; 0 turns rate limiting off.',
	rate_limit_whitelist: 'IPv4 or IPv6 addresses, one per line, that are never rate limited.',
	edns_client_subnet: 'Helps content networks pick a nearby server but reveals part of the client address. Leave off for privacy.'
};

const sections = [
	{title: 'General', icon: 'dns', fields: ['enable', 'dns_coordination_mode', 'listen_port', 'interfaces', 'http_port']},
	{title: 'Upstream DNS', fields: ['upstream_mode', 'upstreams', 'bootstrap_dns', 'fallback_dns']},
	{title: 'Filtering', fields: ['enable_dnssec', 'safebrowsing_enabled', 'enable_safesearch', 'enable_parental', 'blocking_mode', 'blocking_ipv4',
		'blocking_ipv6', 'block_doh_canary', 'block_icloud_private_relay']},
	{title: 'Query log', fields: ['querylog_enabled', 'querylog_retention', 'anonymize_client_ip', 'ignored_domains']},
	{title: 'Cache', disclosure: true, open: false, fields: ['cache_size', 'cache_ttl_min', 'cache_ttl_max', 'cache_optimistic']},
	{title: 'Checks', disclosure: true, open: false, fields: ['health_test_domain']},
	{title: 'Rate limiting and client subnet', disclosure: true, open: false, fields: ['ratelimit', 'rate_limit_subnet_len_ipv4',
		'rate_limit_subnet_len_ipv6', 'rate_limit_whitelist', 'edns_client_subnet']}
];

export function renderWidget(state) {
	const region = el('div');
	const status = state.status;
	region.append(badge(stateLabels[status.state] ?? 'Unavailable', stateTones[status.state] ?? 'neutral'));
	if (state.summary) {
		const readings = el('dl');
		readings.className = 'dashboard-readings';
		for (const [label, value] of [['DNS queries', number(state.summary.queries)], ['Blocked', number(state.summary.blocked) + ' (' + state.summary.percent + '%)']]) {
			readings.append(el('dt', label), el('dd', value));
		}
		region.append(readings);
	} else if (status.state === 'disabled') {
		region.append(el('p', message('Threat Shield is off.')));
	}
	return region;
}

export function renderPage({target, detail, operations, settingsForm, saved, api, signal}) {
	const values = detail.values, status = values.status;
	const prefix = 'package.threatshield.';
	const overview = el('section');
	overview.append(el('h2', message('Service status')));
	overview.append(badge(stateLabels[status.state] ?? 'Unavailable', stateTones[status.state] ?? 'neutral'));
	if (status.state === 'paused' && status.pausedUntil > 0) {
		overview.append(el('p', message('Filtering resumes at {time}.', {time: new Date(status.pausedUntil * 1000).toLocaleTimeString(document.documentElement.lang)})));
	}
	if (values.summary) {
		const tiles = el('div');
		tiles.append(statTile(message('DNS queries'), number(values.summary.queries), {icon: 'dns'}),
			statTile(message('Blocked'), number(values.summary.blocked), {icon: 'block', tone: 'block'}),
			statTile(message('Blocked share'), values.summary.percent + '%', {icon: 'gauge'}));
		overview.append(tiles);
	}
	if (values.resolverPort !== null && values.dns_coordination_mode !== 'proxy' && values.enable && values.resolverPort === values.listen_port) {
		overview.append(el('p', message('The DNS Resolver listens on the same port. Move it to another port under Services > DNS Resolver first.')));
	}
	target.append(overview);
	for (const [name, title, submit] of [['pause', 'Pause filtering', 'Pause'], ['resume', 'Resume filtering', 'Resume'], ['restart', 'Restart Threat Shield', 'Restart']]) {
		if (!operations[prefix + name]) continue;
		if (name === 'pause' && (status.state !== 'running')) continue;
		if (name === 'resume' && status.state !== 'paused') continue;
		if (name === 'restart' && (!values.enable || !status.running)) continue;
		settingsForm(target, {operation: prefix + name, descriptor: {...operations[prefix + name], choiceLabels: {minutes: choiceLabels.minutes}},
			values: {minutes: '30'}, title, submit, api, signal, saved: () => saved(message('Threat Shield updated.'))});
	}
	const descriptor = operations[prefix + 'save'];
	if (!descriptor) {
		return;
	}
	const roles = Object.entries(values.roleLabels);
	const {form} = settingsForm(target, {operation: prefix + 'save', descriptor: withHelp({...descriptor, choiceLabels}, help), values, title: 'Settings',
		submit: 'Save', api, signal, sections, accordion: 'threatshield', textareas: ['upstreams', 'bootstrap_dns', 'fallback_dns', 'ignored_domains', 'rate_limit_whitelist'],
		fieldEditors: {byName: {interfaces: multiselectField(roles)}}, saved: () => saved(message('Threat Shield settings saved and applied.'))});
	showWhen(form, ['blocking_ipv4', 'blocking_ipv6'], current => current.blocking_mode === 'custom_ip');
}
