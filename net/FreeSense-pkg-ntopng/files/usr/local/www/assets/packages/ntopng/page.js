/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {el, labeled, multiselectField} from '/assets/shared/settings-form.js';
import {message as translated} from '/assets/shared/language.js';

const stateLabels = {running: 'Running', stopped: 'Stopped', disabled: 'Disabled', degraded: 'Degraded', unavailable: 'Unavailable'};
const dnsModes = [
	[0, 'Decode DNS responses and resolve local numeric IPs only (default)'],
	[1, 'Decode DNS responses and resolve all numeric IPs'],
	[2, 'Decode DNS responses and don\'t resolve numeric IPs'],
	[3, 'Don\'t decode DNS responses and don\'t resolve numeric IPs']
];

/** A select of fixed choices as a field editor: `read` gives the chosen value, converted by `convert`. */
function selectField(options, convert = value => value) {
	return (value, spec) => {
		const group = el('div');
		const select = el('select');
		for (const [id, label] of options) select.add(new Option(translated(label), String(id)));
		select.value = String(value ?? options[0][0]);
		labeled(group, spec.label, select);
		return {group, read: () => convert(select.value)};
	};
}

export function renderPage({target, detail, operations, api, signal, settingsForm, serviceToggle, facts, table, saved}) {
	const values = detail.values;
	const status = values.status ?? {};
	target.append(el('h2', translated('ntopng status')), facts([['State', stateLabels[status.state] ?? 'Unavailable'],
		['Web interface', status.address ? values.protocol + '://' + location.hostname + ':' + values.port : 'Not running']]));
	if (status.state === 'running') {
		const link = el('a', translated('Access ntopng'));
		link.href = values.protocol + '://' + location.hostname + ':' + values.port;
		link.target = '_blank';
		link.rel = 'noopener';
		const row = el('p');
		row.append(link);
		target.append(row);
	}
	if (status.state !== 'unavailable' && (status.revision || values.enabled) && status.revision !== values.revision) {
		target.append(el('p', translated('Saved settings are awaiting approval.')));
	}
	if (Object.keys(values.devices ?? {}).length && status.state === 'running') {
		target.append(el('h2', translated('Monitored Interfaces')), table(['Interface', 'Device'],
			Object.entries(values.devices).map(([role, device]) => [role.toUpperCase(), device])));
	}
	const save = operations['package.ntopng.save'];
	if (save) {
		const roles = Object.entries(values.availableRoles ?? {}).map(([role, device]) => [role, role.toUpperCase() + ' (' + device + ')']);
		const servers = [['all', 'All'], ...(values.availableServerInterfaces ?? []).map(role => [role, role.toUpperCase()])];
		if (!servers.some(([id]) => id === values.serverInterface)) servers.push([values.serverInterface, values.serverInterface.toUpperCase()]);
		const form = settingsForm(target, {operation: 'package.ntopng.save', descriptor: save, values, title: 'ntopng settings',
			submit: 'Save', api, signal, textareas: ['customConfig'], sections: [
				{title: 'ntopng', fields: ['enabled', 'keepData', 'password', 'passwordConfirm']},
				{title: 'HTTP(S) Server Options', fields: ['serverInterface', 'serverIpv4', 'serverIpv6']},
				{title: 'Monitoring Options', fields: ['roles', 'promiscuous', 'dnsMode']},
				{title: 'Additional Local Networks', fields: ['networks']},
				{title: 'Advanced configuration', fields: ['customConfig']},
				{title: 'Geolocation support', fields: ['maxmindAccount', 'maxmindKey']}],
			fieldEditors: {byName: {
				serverInterface: selectField(servers),
				roles: multiselectField(roles),
				dnsMode: selectField(dnsModes, Number)
			}}, saved: () => saved('ntopng draft saved.')});
		serviceToggle(signal, {...form, field: 'enabled', name: 'ntopng', enabled: values.enabled === true,
			running: {running: true, stopped: false}[status.state] ?? null, staged: true});
	} else {
		target.append(el('h2', translated('Saved settings')), facts([
			['ntopng', values.enabled ? 'Enabled' : 'Disabled'], ['Server Interface', values.serverInterface === 'all' ? 'All' : values.serverInterface.toUpperCase()],
			['Monitored Interfaces', values.roles.map(role => role.toUpperCase()).join(', ') || 'None']
		]));
	}
	for (const [name, title, done] of [['apply', 'Apply saved settings', 'ntopng settings applied.'], ['geoip', 'Update GeoLite2 DB', 'GeoLite2 databases updated.'],
		['deleteData', 'Delete Data', 'ntopng traffic data deleted.'], ['reset', 'Reset ntopng', 'ntopng reset.']]) {
		const descriptor = operations['package.ntopng.' + name];
		if (descriptor) settingsForm(target, {operation: 'package.ntopng.' + name, descriptor, values, title,
			submit: title, danger: name === 'deleteData' || name === 'reset', api, signal, saved: () => saved(done)});
	}
}
