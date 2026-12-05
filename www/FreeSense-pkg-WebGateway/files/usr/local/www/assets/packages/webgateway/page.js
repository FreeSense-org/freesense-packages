/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {message} from '/assets/shared/language.js';
import {certificateField, gateRawFields, multiselectField, rowCommand, settingsForm, withHelp} from '/assets/shared/settings-form.js';
import {actionLink, badge, certificatePicker, el, note, showWhen} from '/assets/shared/ui.js';
import {table} from '/assets/shared/page-parts.js';

const tones = {running: 'pass', stopped: 'block', disabled: 'neutral', unavailable: 'neutral'};

const choiceLabels = {
	listener_modes: {
		explicit: 'Explicit proxy: clients are set to use the proxy', intercept_http: 'Transparent HTTP: port 80 is redirected',
		intercept_https: 'Transparent HTTPS: port 443 is redirected (needs TLS inspection)'
	},
	failure_policy: {
		open: 'Fail open: transparent redirects are removed while the proxy is down',
		closed: 'Fail closed: transparent redirects stay and clients lose web access while the proxy is down'
	},
	tls_mode: {tunnel: 'Tunnel only: HTTPS is passed through unread', selective: 'Selective: inspect only the listed sites', full: 'Full: inspect everything except the exclusions'},
	policy_mode: {standard: 'Standard: everything is allowed except what is blocked', allowlist: 'Allowlist: only the always allowed destinations'},
	auth_mode: {none: 'No sign-in', local: 'Local users', ldap: 'LDAP server', radius: 'RADIUS server', kerberos: 'Kerberos (single sign-on)'},
	cache_profile: {disabled: 'No caching', metadata: 'Small objects in a shared cache', downloads: 'Downloads and updates on disk'},
	bandwidth_profile: {unlimited: 'No limit', low_latency: 'Low latency (1 MB/s per client)', balanced: 'Balanced (5 MB/s per client)', bulk: 'Bulk (20 MB/s per client)'},
	icap_failure: {bypass: 'Allow the request', closed: 'Block the request'},
	av_failure: {closed: 'Block the request', bypass: 'Allow the request'}
};

const help = {
	enable: 'Runs the Squid proxy. Changes apply when you save.',
	interfaces: 'The internal interfaces whose clients may use the proxy and whose traffic may be redirected.',
	listener_modes: 'Explicit listens on the interface addresses. The transparent modes use a loopback listener fed by firewall redirects.',
	port: 'The port clients are set to use. The ports 3129 and 3130 belong to the transparent listeners.',
	failure_policy: 'What the firewall does with the transparent redirects when the proxy is not running.',
	additional_client_networks: 'Networks behind these interfaces that may also use the proxy, one address or network per line.',
	exempt_sources: 'Transparent traffic from these sources bypasses the proxy, one address or network per line.',
	exempt_destinations: 'Transparent traffic to these destinations bypasses the proxy. Private and local networks are always exempt.',
	tls_mode: 'Inspection decrypts HTTPS with a certificate authority that every client must trust.',
	tls_ack: 'Inspection lets the firewall read private traffic. Confirm that you are allowed to do this and have told the users.',
	caref: 'An internal certificate authority with its private key. Download its certificate and install it on the clients.',
	inspect_domains: 'Selective mode only: sites to inspect, one domain per line (a leading dot includes subdomains).',
	splice_domains: 'Sites that are never inspected. Banking and system update sites are already excluded.',
	policy_mode: 'Allowlist mode refuses everything that is not listed as always allowed.',
	allowed_domains: 'One domain per line. A leading dot includes subdomains. Always wins over a block.',
	blocked_domains: 'One domain per line. A leading dot includes subdomains.',
	blocked_regex: 'One regular expression per line, matched against the whole URL, case-insensitive.',
	blocked_user_agents: 'One expression per line, matched against the browser identification.',
	blocked_mime_types: 'One expression per line, for example ^video/ , matched against the response type.',
	schedules: 'One per line as name|days|HH:MM-HH:MM, for example night|MTWHFAS|22:00-06:00. Days are M T W H F A S.',
	max_upload_mb: '0 sets no limit.', max_download_mb: '0 sets no limit.',
	youtube_restrict: 'Asks YouTube to hide mature content.',
	auth_mode: 'Needs an explicit listener: browsers cannot sign in through a transparent one.',
	auth_server: 'Select an LDAP or RADIUS server from System > User Manager > Authentication Servers.',
	auth_realm: 'Shown in the browser sign-in prompt.', auth_ttl: 'Minutes a successful sign-in is remembered.',
	kerberos_principal: 'For example HTTP/proxy.example.com@EXAMPLE.COM', kerberos_keytab: 'Absolute path of the keytab file on this firewall.',
	icap_enable: 'Sends traffic to an ICAP server for scanning or content adaptation.',
	icap_req_url: 'For example icap://scanner.example.com:1344/reqmod', icap_resp_url: 'For example icap://scanner.example.com:1344/respmod',
	local_av_enable: 'Scans downloads with ClamAV. Needs the Web Gateway Local Antivirus package.',
	av_max_mb: 'Larger objects are not scanned.',
	feeds_enable: 'Downloads the feed lists on a schedule and blocks every domain in them.',
	feed_urls: 'One https:// address per line, each a list of domains or a hosts file.',
	feed_interval: 'Hours between updates.', feed_max_mb: 'A larger download is refused and the last good list stays.',
	feed_max_entries: 'A feed with more domains in total is refused and the last good list stays.',
	cache_profile: 'Caching saves bandwidth for repeated downloads.', cache_size_mb: 'Disk space for cached objects.',
	memory_cache_mb: 'Memory for hot objects.', max_object_mb: 'Larger objects are not cached.',
	bandwidth_profile: 'Limits the speed of each client.',
	upstream_enable: 'Forward requests to another proxy instead of the internet.',
	upstream_never_direct: 'Never connect directly: when the parent proxy is down, requests fail.',
	privacy_headers: 'Removes the client address and proxy markers from forwarded requests.',
	access_log: 'Records requests for the status page.', log_anonymize: 'Leaves out user names and query strings in the log.',
	custom_options: 'Extra Squid directives. Listeners, includes, helpers and the runtime identity are managed by FreeSense and refused here.'
};

const sections = {
	listeners: [{title: 'General', fields: ['enable', 'interfaces', 'listener_modes', 'port', 'failure_policy']},
		{title: 'Clients', fields: ['additional_client_networks']}, {title: 'Transparent exemptions', disclosure: true, open: false, fields: ['exempt_sources', 'exempt_destinations']}],
	tls: [{title: 'TLS inspection', fields: ['tls_mode', 'tls_ack', 'caref', 'inspect_domains', 'splice_domains']}],
	policies: [{title: 'Policy', fields: ['policy_mode', 'allowed_domains', 'blocked_domains']},
		{title: 'Content rules', disclosure: true, open: false, fields: ['blocked_regex', 'blocked_user_agents', 'blocked_mime_types', 'schedules']},
		{title: 'Limits', disclosure: true, open: false, fields: ['max_upload_mb', 'max_download_mb', 'youtube_restrict']}],
	identity: [{title: 'Authentication', fields: ['auth_mode', 'auth_server', 'auth_realm', 'auth_ttl']}, {title: 'Kerberos', fields: ['kerberos_principal', 'kerberos_keytab']}],
	threat: [{title: 'External ICAP service', fields: ['icap_enable', 'icap_req_url', 'icap_resp_url', 'icap_failure']},
		{title: 'Local antivirus', fields: ['local_av_enable', 'av_failure', 'av_max_mb']}],
	feeds: [{title: 'Feeds', fields: ['feeds_enable', 'feed_urls', 'feed_interval']}, {title: 'Limits', disclosure: true, open: false, fields: ['feed_max_mb', 'feed_max_entries']}],
	cache: [{title: 'Cache', fields: ['cache_profile', 'cache_size_mb', 'memory_cache_mb', 'max_object_mb', 'bandwidth_profile']},
		{title: 'Parent proxy', fields: ['upstream_enable', 'upstream_host', 'upstream_port', 'upstream_user', 'upstream_password', 'upstream_password_clear', 'upstream_never_direct']},
		{title: 'Privacy and logging', fields: ['privacy_headers', 'access_log', 'log_anonymize']}, {title: 'Expert', disclosure: true, open: false, fields: ['custom_options']}]
};

const textareas = ['additional_client_networks', 'exempt_sources', 'exempt_destinations', 'inspect_domains', 'splice_domains', 'allowed_domains', 'blocked_domains',
	'blocked_regex', 'blocked_user_agents', 'blocked_mime_types', 'schedules', 'feed_urls', 'custom_options'];

function stamp(seconds) {
	return new Date(seconds * 1000).toLocaleString(document.documentElement.lang);
}

function stateBadge(status) {
	const labels = {running: message('Running'), stopped: message('Stopped'), disabled: message('Disabled'), unavailable: message('Unavailable')};
	return badge(labels[status.state] ?? labels.unavailable, tones[status.state] ?? 'neutral');
}

function shortLabels() {
	return {
		modes: {explicit: message('Explicit proxy'), intercept_http: message('Transparent HTTP'), intercept_https: message('Transparent HTTPS')},
		tls: {tunnel: message('Tunnel only'), selective: message('Selective inspection'), full: message('Full inspection')},
		auth: {none: message('No sign-in'), local: message('Local users'), ldap: message('LDAP server'), radius: message('RADIUS server'), kerberos: message('Kerberos')},
		failure: {open: message('Fail open'), closed: message('Fail closed')}
	};
}

function listenerTable(rows) {
	return table(['Type', 'Address', 'Mode'], rows.map(row => [row.type === 'https' ? 'HTTPS' : 'HTTP', row.address,
		row.flags.includes('intercept') ? message('Transparent') : message('Explicit')]), {empty: message('No listeners are configured.')});
}

function hookNote(target, hook) {
	if (!hook) return;
	const time = stamp(hook.at);
	target.append(el('p', hook.reason ? message('The firewall refused the transparent redirects: {reason}', {reason: hook.reason})
		: hook.enabled ? message('The transparent redirects are active (checked {time}).', {time}) : message('The transparent redirects are off (checked {time}).', {time})));
}

function renderStatus({target, detail}) {
	const values = detail.values, short = shortLabels();
	target.append(el('h2', message('Service')), stateBadge(values.status));
	if (!values.enabled) target.append(el('p', message('The Web Gateway is off. Turn it on under Services > Web Gateway.')));
	target.append(el('h2', message('Listeners')), listenerTable(values.listeners));
	target.append(el('h2', message('Protection')), table(['Setting', 'State'], [
		[message('Listener modes'), values.modes.map(mode => short.modes[mode]).join(', ')],
		[message('TLS inspection'), short.tls[values.tls_mode]],
		[message('Authentication'), short.auth[values.auth_mode]],
		[message('Proxy failure'), short.failure[values.failure_policy]],
		[message('Local antivirus'), values.antivirus ? message('On') : message('Off')], [message('External ICAP'), values.icap ? message('On') : message('Off')],
		[message('Feeds'), values.feeds.enabled ? (values.feeds.compiled.entries === undefined ? message('Not downloaded yet') : message('{entries} domains, updated {time}',
			{entries: values.feeds.compiled.entries, time: stamp(values.feeds.compiled.updated)})) : message('Off')]]));
	hookNote(target, values.hook);
	target.append(el('h2', message('Access log')));
	const query = new URLSearchParams(location.search);
	const form = el('form');
	const field = el('input');
	field.name = 'q';
	field.value = values.filter;
	field.type = 'search';
	field.setAttribute('aria-label', message('Search'));
	const go = el('button', message('Search'));
	go.type = 'submit';
	form.append(field, go);
	form.addEventListener('submit', event => {
		event.preventDefault();
		query.set('q', field.value);
		location.search = query.toString();
	});
	target.append(form);
	if (values.log === null) target.append(el('p', message('The access log is off. Turn it on under Services > Web Gateway > Cache and upstream.')));
	else if (values.log.length === 0) target.append(el('p', message('Nothing has been logged yet.')));
	else {
		const pre = el('pre');
		pre.textContent = values.log.join('\n');
		target.append(pre);
	}
}

function renderDiagnostics({target, detail, operations, saved, api, signal}) {
	const values = detail.values, p = 'package.webgateway-diagnostics.';
	target.append(el('h2', message('Installed software')), table(['Item', 'State'], [
		[message('Squid'), values.squid === '' ? message('Not installed') : values.squid],
		...Object.entries(values.helpers).map(([name, installed]) => [name, installed ? message('Installed') : message('Missing')]),
		[message('Local antivirus package'), values.antivirus ? message('Installed') : message('Not installed')],
		[message('Configuration file'), values.configuration ? message('Written') : message('Not written yet')]]));
	target.append(el('h2', message('Service')), stateBadge(values.status));
	hookNote(target, values.hook);
	if (operations[p + 'test']) {
		target.append(rowCommand({icon: 'check', label: message('Check the configuration'), command: p + 'test', descriptor: operations[p + 'test'], values: {}, api, signal,
			done: () => saved(message('Squid accepts the live configuration.'))}));
	}
	if (operations[p + 'hook']) {
		target.append(rowCommand({icon: 'refresh', label: message('Apply the firewall redirects'), command: p + 'hook', descriptor: operations[p + 'hook'], values: {}, api, signal,
			done: () => saved(message('The firewall redirects are being updated.'))}));
	}
}

function renderSimulator(target, values) {
	const form = el('form');
	const field = el('input');
	field.name = 'host';
	field.type = 'search';
	field.setAttribute('aria-label', message('Destination'));
	field.value = values.simulation?.host ?? '';
	const go = el('button', message('Simulate'));
	go.type = 'submit';
	form.append(field, go);
	form.addEventListener('submit', event => {
		event.preventDefault();
		location.search = new URLSearchParams({host: field.value}).toString();
	});
	target.append(el('h2', message('Simulate a decision')), el('p', message('Shows what the saved policy does with a destination. Nothing is sent.')), form);
	const result = values.simulation;
	if (!result) return;
	const kinds = {blocked: message('Blocked list'), feed: message('Feed'), allowed: message('Always allowed'), default: message('Default policy')};
	const handling = {inspect: message('Inspected'), splice: message('Passed through'), tunnel: message('Passed through')};
	target.append(table(['Item', 'Result'], [[message('Destination'), result.host],
		[message('Policy decision'), badge(message(result.action === 'allow' ? 'Allowed' : 'Blocked'), result.action === 'allow' ? 'pass' : 'block')],
		[message('Decided by'), kinds[result.rule_kind] + (result.rule ? ': ' + result.rule : '')],
		[message('HTTPS handling'), handling[result.tls]]]));
}

export function renderPage(context) {
	const {target, detail, operations, saved, api, signal} = context;
	const values = detail.values;
	if (values.page === undefined) return values.log !== undefined ? renderStatus(context) : renderDiagnostics(context);
	const page = values.page, prefix = 'package.' + (page === 'listeners' ? 'webgateway' : 'webgateway-' + page) + '.';
	if (page === 'listeners') {
		const overview = el('section');
		overview.append(el('h2', message('Service status')), stateBadge(values.status));
		if (values.listeners.length) overview.append(listenerTable(values.listeners));
		hookNote(overview, values.hook);
		overview.append(el('p', actionLink(message('Download the proxy auto-configuration file'), '/api/v1/packages/webgateway/files/download?filename=proxy.pac', 'download')));
		target.append(overview);
		for (const [name, title, submit] of [['restart', 'Restart Web Gateway', 'Restart'], ['stop', 'Stop Web Gateway', 'Stop']]) {
			if (!operations[prefix + name] || !values.status.running) continue;
			settingsForm(target, {operation: prefix + name, descriptor: operations[prefix + name], values: {}, title, submit, api, signal,
				saved: () => saved(message('Web Gateway updated.'))});
		}
	}
	if (page === 'tls' && values.caref) {
		target.append(el('p', actionLink(message('Download the inspection certificate for the clients'), '/api/v1/packages/webgateway-tls/files/download?filename=inspection-ca.crt', 'download')));
	}
	if (page === 'identity' && values.auth_mode !== 'none' && !values.enabled) target.append(note(message('The Web Gateway is off; sign-in applies once it runs.')));
	if (page === 'feeds') {
		target.append(el('p', values.compiled.entries === undefined ? message('The feeds have not been downloaded yet.')
			: message('{entries} domains from {sources} feeds, updated {time}.', {entries: values.compiled.entries, sources: values.compiled.sources, time: stamp(values.compiled.updated)})));
		const update = prefix + 'update';
		if (operations[update] && values.feeds_enable) {
			target.append(rowCommand({icon: 'refresh', label: message('Update feeds now'), command: update, descriptor: operations[update], values: {}, api, signal,
				done: () => saved(message('The feeds were updated.'))}));
		}
	}
	if (page === 'policies') renderSimulator(target, values);
	const descriptor = operations[prefix + 'save'];
	if (!descriptor) return;
	const modeLabels = Object.entries(choiceLabels.listener_modes);
	const editors = {};
	if (page === 'listeners') {
		editors.interfaces = multiselectField(Object.entries(values.roleLabels));
		editors.listener_modes = multiselectField(modeLabels);
	}
	if (page === 'tls') {
		editors.caref = certificateField(Object.entries(values.authorities).map(([refid, descr]) => ({refid, descr, kind: 'ca'})), {none: message('None')});
	}
	if (page === 'identity') {
		editors.auth_server = (value, spec, name) => certificatePicker(spec.label ?? name,
			Object.entries(values.servers).map(([server, type]) => ({refid: server, descr: server, group: type === 'ldap' ? 'LDAP' : 'RADIUS'})), value, {none: message('None'), name, help: spec.help});
	}
	const {form} = settingsForm(target, {operation: prefix + 'save', descriptor: withHelp({...descriptor, choiceLabels}, help), values, title: 'Settings', submit: 'Save', api,
		signal, sections: sections[page], accordion: 'webgateway-' + page, textareas, fieldEditors: {byName: editors}, saved: () => saved(message('Web Gateway settings saved and applied.'))});
	if (page === 'identity') {
		showWhen(form, ['auth_server'], current => ['ldap', 'radius'].includes(current.auth_mode));
		showWhen(form, ['kerberos_principal', 'kerberos_keytab'], current => current.auth_mode === 'kerberos');
	}
	if (page === 'tls') showWhen(form, ['inspect_domains'], current => current.tls_mode === 'selective');
	if (page === 'cache') {
		gateRawFields(form, values.advanced, descriptor);
		const confirm = operations[prefix + 'confirmAdvanced'];
		if (values.advanced?.held && values.advanced.present && !values.advanced.confirmed && confirm) {
			target.append(note(message(values.issues[0])));
			settingsForm(target, {operation: prefix + 'confirmAdvanced', descriptor: confirm, values: {revision: values.revision}, title: message('Confirm advanced content'),
				submit: confirm.label, api, signal, danger: true, saved: () => saved(message('The expert directives are confirmed and applied.'))});
		} else if (values.issues?.length) target.append(note(message(values.issues[0])));
	}
	if (page === 'cache') showWhen(form, ['upstream_host', 'upstream_port', 'upstream_user', 'upstream_password', 'upstream_password_clear', 'upstream_never_direct'], current => current.upstream_enable);
	if (page === 'threat') {
		showWhen(form, ['icap_req_url', 'icap_resp_url', 'icap_failure'], current => current.icap_enable);
		showWhen(form, ['av_failure', 'av_max_mb'], current => current.local_av_enable);
		if (!values.antivirusInstalled) target.append(note(message('Install the Web Gateway Local Antivirus package to scan downloads with ClamAV.')));
	}
}
