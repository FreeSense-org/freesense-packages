/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {certificateField, el, gateRawFields, labeled, multiselectField} from '/assets/shared/settings-form.js';
import {message as translated} from '/assets/shared/language.js';

const stateLabels = {running: 'Running', stopped: 'Stopped', disabled: 'Disabled', degraded: 'Degraded', unavailable: 'Unavailable'};
const key = row => row.role + '/' + row.address;

function socket(row, port) {
	return (row.address.includes(':') ? '[' + row.address + ']' : row.address) + ':' + port;
}

function assignedAddresses(initial, spec, available) {
	const group = el('fieldset');
	group.append(el('legend', spec.label));
	const selected = new Set(initial.map(key));
	const options = new Map(available.map(row => [key(row), row]));
	const rows = new Map(initial.map(row => [key(row), options.get(key(row)) ?? row]));
	for (const [id, row] of options) {
		if (!rows.has(id)) rows.set(id, row);
	}
	const choices = [];
	for (const [id, row] of rows) {
		const control = el('input');
		control.type = 'checkbox';
		control.checked = selected.has(id);
		const description = [row.label ?? row.role.toUpperCase(), row.address, options.has(id) ? row.device : 'Assignment changed'];
		labeled(group, description.join(' · '), control, {pick: true});
		choices.push({control, role: row.role, address: row.address});
	}
	if (choices.length === 0) group.append(el('p', translated('Assign a static address to an internal interface to add a listener.')));
	return {group, read: () => choices.filter(({control}) => control.checked).map(({role, address}) => ({role, address}))};
}

const pick = (rows, kind) => Object.entries(rows ?? {}).map(([refid, descr]) => ({refid, descr, kind}));

export function renderPage({target, detail, operations, api, signal, settingsForm, serviceToggle, facts, table, saved}) {
	const values = detail.values;
	const status = values.status ?? {};
	target.append(el('h2', translated('Zabbix Proxy status')), facts([['State', stateLabels[status.state] ?? 'Unavailable']]));
	if (status.state !== 'unavailable' && (status.revision || values.enabled) && status.revision !== values.revision) {
		target.append(el('p', translated('Saved settings are awaiting approval.')));
	}
	if (status.listeners?.length) {
		target.append(el('h2', translated('Active listeners')), table(['Interface', 'Address'],
			status.listeners.map(row => [row.role.toUpperCase() + ' (' + row.device + ')', socket(row, row.port)])));
	}
	if (values.issues?.length) {
		const list = el('ul');
		list.className = 'quiet';
		for (const issue of values.issues) list.append(el('li', translated(issue)));
		target.append(list);
	}
	const save = operations['package.zabbix-proxy.save'];
	if (save) {
		const certificates = values.availableCertificates ?? {};
		const none = translated('None');
		const descriptor = {...save, choiceLabels: {proxyMode: {active: 'Active', passive: 'Passive'}, tlsConnect: {unencrypted: 'unencrypted', psk: 'psk', cert: 'cert'},
			tlsAccept: {unencrypted: 'unencrypted', psk: 'psk', cert: 'cert'}}};
		const form = settingsForm(target, {operation: 'package.zabbix-proxy.save', descriptor, values, title: 'Proxy settings',
			submit: 'Save', api, signal, alwaysSubmit: ['hostname'], textareas: ['advancedParams'], sections: [
				{title: 'Zabbix Proxy Settings', fields: ['enabled', 'servers', 'serverPort', 'hostname', 'bindings', 'listenPort', 'proxyMode',
					'configFrequency', 'trapperTimeout', 'startTrappers']},
				{title: 'TLS-RELATED Parameters', fields: ['tlsConnect', 'tlsAccept', 'tlsCa', 'tlsCaSystem', 'tlsCrl', 'tlsCert', 'tlsPskIdentity', 'psk']},
				{title: 'SNMP Trap Monitoring', fields: ['startSnmpTrapper', 'snmpTrapperFile']},
				{title: 'Advanced Parameters', fields: ['advancedParams']}],
			fieldEditors: {byName: {
				bindings: (initial, spec) => assignedAddresses(initial, spec, values.availableBindings),
				tlsAccept: multiselectField(), 
				tlsCa: certificateField(pick(certificates.ca, 'ca'), {none, manage: '/system/certificates'}),
				tlsCrl: certificateField(pick(certificates.crl, 'crl'), {none, manage: '/system/certificates'}),
				tlsCert: certificateField(pick(certificates.cert, 'cert'), {none, manage: '/system/certificates'})
			}}, saved: () => saved('Zabbix Proxy draft saved.')});
		gateRawFields(target, values.advanced, descriptor);
		serviceToggle(signal, {...form, field: 'enabled', name: 'Zabbix Proxy', enabled: values.enabled === true,
			running: {running: true, stopped: false}[status.state] ?? null, staged: true});
	} else {
		target.append(el('h2', translated('Saved settings')), facts([
			['Proxy', values.enabled ? 'Enabled' : 'Disabled'], ['Hostname', values.hostname || 'Unconfigured'],
			['Proxy Mode', values.proxyMode === 'passive' ? 'Passive' : 'Active'], ['Server', values.servers.join(', ') || 'None'],
			['Listening addresses', values.bindings.map(row => socket(row, values.listenPort)).join(', ') || 'None']
		]));
	}
	const apply = operations['package.zabbix-proxy.apply'];
	if (apply) settingsForm(target, {operation: 'package.zabbix-proxy.apply', descriptor: apply, values,
		title: 'Apply saved settings', submit: 'Apply', api, signal, saved: () => saved('Zabbix Proxy settings applied.')});
	const confirm = operations['package.zabbix-proxy.confirmAdvanced'];
	if (confirm && values.advanced?.held && values.advanced.present && !values.advanced.confirmed) {
		settingsForm(target, {operation: 'package.zabbix-proxy.confirmAdvanced', descriptor: confirm, values: {revision: values.revision},
			title: translated('Confirm advanced content'), submit: confirm.label, api, signal, danger: true,
			saved: () => saved('The advanced content is confirmed. Apply the saved settings to use it.')});
	}
}
