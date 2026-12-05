/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {message as t} from '/assets/shared/language.js';
import {recordList} from '/assets/shared/record-list.js';
import {editorDialog, multiselectField, rowCommand} from '/assets/shared/settings-form.js';
import {actionLink, badge, el, iconButton} from '/assets/shared/ui.js';

const LOG_CONTENTS = [['all', 'Everything'], ['system', 'System'], ['filter', 'Firewall'], ['resolver', 'DNS resolver'], ['dhcp', 'DHCP'], ['ppp', 'PPP'],
	['auth', 'Authentication'], ['portalauth', 'Captive portal'], ['vpn', 'VPN'], ['dpinger', 'Gateway monitor'], ['hostapd', 'Wireless'], ['routing', 'Routing'], ['ntpd', 'NTP']];

// Each settings area: its suffix on the operation names, labels, icon and how a snapshot reads in a table cell.
const KINDS = {
	dns: {suffix: '', icon: 'dns', list: 'DNS templates', add: 'Add DNS template', save: 'Save DNS template', saved: 'DNS template saved.', deleted: 'DNS template deleted.',
		remove: 'Delete this DNS template?', sync: 'DNS synchronization', observed: 'Observed DNS', desired: 'Desired DNS', apply: 'Apply these DNS settings to {name}?', done: 'DNS operation finished.',
		defaults: {dnsservers: [], dnsallowoverride: false},
		summary: s => s.dnsservers.join(', ') + ' · ' + (s.dnsallowoverride ? t('WAN DNS allowed') : t('WAN DNS disabled')),
		words: s => s.dnsservers},
	time: {suffix: 'Time', icon: 'clock', list: 'Time templates', add: 'Add time template', save: 'Save time template', saved: 'Time template saved.', deleted: 'Time template deleted.',
		remove: 'Delete this time template?', sync: 'Time synchronization', observed: 'Observed time settings', desired: 'Desired time settings', apply: 'Apply these time settings to {name}?', done: 'Time operation finished.',
		defaults: {timezone: 'Etc/UTC', timeservers: []},
		summary: s => [s.timezone, ...(s.timeservers ?? [])].filter(Boolean).join(' · ') || '—',
		words: s => [s.timezone, ...s.timeservers]},
	snmp: {suffix: 'Snmp', icon: 'status', list: 'SNMP templates', add: 'Add SNMP template', save: 'Save SNMP template', saved: 'SNMP template saved.', deleted: 'SNMP template deleted.',
		remove: 'Delete this SNMP template?', sync: 'SNMP synchronization', observed: 'Observed SNMP settings', desired: 'Desired SNMP settings', apply: 'Apply these SNMP settings to {name}?', done: 'SNMP operation finished.',
		defaults: {enable: false, syslocation: '', syscontact: '', rocommunity: ''},
		summary: s => [t(s.enable ? 'SNMP on' : 'SNMP off'), s.syslocation, s.syscontact].filter(Boolean).join(' · '),
		words: s => [s.syslocation, s.syscontact]},
	syslog: {suffix: 'Syslog', icon: 'logs', list: 'Remote logging templates', add: 'Add remote logging template', save: 'Save remote logging template', saved: 'Remote logging template saved.',
		deleted: 'Remote logging template deleted.', remove: 'Delete this remote logging template?', sync: 'Remote logging synchronization', observed: 'Observed logging settings',
		desired: 'Desired logging settings', apply: 'Apply these remote logging settings to {name}?', done: 'Remote logging operation finished.',
		defaults: {enable: false, servers: [], ipproto: 'ipv4', contents: ['all']},
		summary: s => [t(s.enable ? 'Remote logging on' : 'Remote logging off'), ...(s.servers ?? []), (s.contents ?? []).includes('all') ? t('Everything') : (s.contents ?? []).join(', ')].filter(Boolean).join(' · '),
		words: s => s.servers}
};

export function renderPage({target, detail, settingsForm, operations, saved, api, signal}) {
	const params = new URLSearchParams(location.search);
	const kindName = Object.hasOwn(KINDS, params.get('kind')) ? params.get('kind') : 'dns';
	const kind = KINDS[kindName];
	const time = kindName === 'time';
	const listPath = location.pathname + (kindName === 'dns' ? '' : '?kind=' + kindName);
	const {templates, nodes, targets, revision, zones = []} = kindName === 'dns' ? detail.values : (detail.values[kindName] ?? detail.values);
	const operation = name => 'package.fleet-templates.' + name + kind.suffix;
	const text = (key, vars) => t(kind[key], vars);
	const domainLinks = el('nav');
	domainLinks.setAttribute('aria-label', t('Template type'));
	for (const [label, href, active] of Object.entries(KINDS).map(([name, k]) => [t(k.list), location.pathname + (name === 'dns' ? '' : '?kind=' + name), name === kindName])) {
		const link = actionLink(label, href, active ? 'check' : 'table');
		if (active) link.setAttribute('aria-current','page');
		domainLinks.append(link);
	}
	target.append(domainLinks);
	const byId = new Map(templates.map(template => [template.id, template]));
	const choices = targets.map(({value, label}) => [value, value === 'all' ? t('All firewalls') : label]);
	const targetLabels = new Map(choices);
	const save = operation('save'), remove = operation('delete');
	function edit(template) {
		const editor = editorDialog({host: target, signal}, body => {
			const descriptor = operations[save];
			const fields = {...descriptor.fields};
			if (time) fields.timezone = {...fields.timezone,type:'enum',choices:zones};
			if (kindName === 'snmp') fields.rocommunity = {...fields.rocommunity, label: t(template?.hasrocommunity ? 'Read community string (leave empty to keep)' : 'Read community string')};
			const byName = {targets: multiselectField(choices)};
			if (kindName === 'syslog') byName.contents = multiselectField(LOG_CONTENTS.map(([value, label]) => [value, t(label)]));
			settingsForm(body, {operation: save, descriptor: {...descriptor,fields}, api, signal,
				title: template ? t('Edit {name}', {name: template.name}) : text('add'), submit: text('save'),
				values: {revision, name: '', ...kind.defaults, targets: [], ...template, ...(kindName === 'snmp' ? {rocommunity: ''} : {})},
				hidden: {template: () => template?.id}, fieldEditors: {byName},
				saved: () => { editor.close(); saved(text('saved')); }});
		});
	}
	const targetNames = template => template.targets.map(target => targetLabels.get(target) ?? target).join(', ');
	const selected = byId.get(new URLSearchParams(location.search).get('template'));
	const summary = kind.summary;
	const assigned = id => nodes.filter(node => node.templates.includes(id));
	const templateLink = item => {
		const link = el('a', item.name);
		link.href = listPath + (kindName === 'dns' ? '?template=' : '&template=') + encodeURIComponent(item.id);
		link.dataset.page = '';
		return link;
	};
	if (!selected) {
		recordList(target, {pageKey: 'page', rows: templates, headingIcon: kind.icon, title: text('list'), search: t('Find templates'), noun: t('template'), nouns: t('templates'),
			signal, empty: t('No templates of this type.'), text: item => [item.name, ...kind.words(item), targetNames(item)].join(' '),
			columns: [{title: t('Name'), cell: templateLink}, {title: t('Targets'), cell: targetNames},
				{title: text('desired'), cell: summary}, {title: t('Firewalls'), cell: item => String(assigned(item.id).length)}],
			create: operations[save] && {label: text('add'), open: () => edit(null)},
			actions: operations[save] && (item => [
				iconButton('edit', t('Edit {name}', {name: item.name}), () => edit(item)),
				...(operations[remove] ? [rowCommand({command: remove, descriptor: operations[remove], icon: 'delete', label: t('Delete {name}', {name: item.name}),
					values: {revision, template: item.id}, api, signal, danger: true, confirmation: text('remove'), done: () => saved(text('deleted'))})] : [])
			])});
		return;
	}

	target.append(actionLink(t('All templates'), listPath, 'table'), el('h2', selected.name), el('p', summary(selected)));
	const command = (op, node, template, label, icon) => {
		const key = operation(op);
		return rowCommand({command: key, descriptor: operations[key], icon, label,
			values: {node: node.node, template, revision, ...(op === 'apply' ? {token: node.preview.token} : {})}, api, signal,
			confirmation: op === 'apply' ? text('apply', {name: node.label}) : '',
			done: () => saved(text('done'))});
	};
	// Each row shows exactly the observation used for this node's apply button.
	const panel = el('section');
	target.append(panel);
	const rows = nodes.filter(node => node.templates.includes(selected.id) || node.claims.includes(selected.id));
	const outcome = node => {
		if (node.templates.length > 1) return badge(t('Conflicting assignments'), 'warn');
		if (!node.result || node.lastTemplate !== selected.id) return '—';
		const tone = ['In sync', 'Applied','Released'].includes(node.result) ? 'pass'
			: ['Different', 'Unclaimed','Delivery unconfirmed','Ownership conflict','Refused','Release required'].includes(node.result) ? 'warn' : 'neutral';
		return badge(t(node.result), tone);
	};
	recordList(panel, {pageKey: 'page', rows, headingIcon: kind.icon, title: text('sync'), search: t('Search firewalls'), noun: t('firewall'), nouns: t('firewalls'),
		signal, empty: t('No managed firewalls.'), text: node => [node.label, node.result].join(' '),
		columns: [{title: t('Firewall'), cell: node => node.label},
			{title: text('observed'), cell: node => node.preview && node.lastTemplate === selected.id ? summary(node.preview) : '—'},
			{title: text('desired'), cell: node => node.templates.includes(selected.id) ? summary(selected) : '—'},
			{title: t('Last result'), cell: outcome},
			{title: t('Last checked'), cell: node => node.at && node.lastTemplate === selected.id ? new Date(node.at * 1000).toLocaleString(document.documentElement.lang) : '—'}],
		actions: operations[operation('preview')] && (node => {
			const template = selected.id, actions = [];
			if (node.templates.length !== 1 || node.templates[0] !== template) {
				if (node.claims.includes(template)) actions.push(command('preview', node, template, t('Check release of {name}', {name: selected.name}), 'search'));
				return actions;
			}
			actions.push(command('preview', node, template, t('Preview {name}', {name: node.label}), 'search'));
			if (node.preview && ['Different', 'Unclaimed'].includes(node.result) && operations[operation('apply')]) {
				actions.push(command('apply', node, template, t('Apply to {name}', {name: node.label}), 'apply'));
			}
			return actions;
		})});
}
