/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {el, labeled} from '/assets/shared/settings-form.js';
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

function agentName(value, spec) {
	const group = el('div');
	const input = el('input');
	input.value = typeof value === 'string' ? value : '';
	input.autocomplete = 'off';
	labeled(group, spec.label, input);
	return {group, read: () => input.value || undefined};
}

export function renderPage({target, detail, operations, api, signal, settingsForm, serviceToggle, facts, table, saved}) {
	const values = detail.values;
	const status = values.status ?? {};
	target.append(el('h2', translated('Zabbix Agent status')), facts([['State', stateLabels[status.state] ?? 'Unavailable']]));
	if (status.state !== 'unavailable' && (status.revision || values.enabled) && status.revision !== values.revision) {
		target.append(el('p', translated('Saved settings are awaiting approval.')));
	}
	if (status.listeners?.length) {
		target.append(el('h2', translated('Active listeners')), table(['Interface', 'Address'],
			status.listeners.map(row => [row.role.toUpperCase() + ' (' + row.device + ')', socket(row, row.port)])));
	}
	const save = operations['package.zabbix-agent.save'];
	if (save) {
		const form = settingsForm(target, {operation: 'package.zabbix-agent.save', descriptor: save, values, title: 'Agent settings',
			submit: 'Save', api, signal, alwaysSubmit: ['hostname'], fieldEditors: {byName: {
				hostname: agentName, bindings: (initial, spec) => assignedAddresses(initial, spec, values.availableBindings)
			}}, saved: () => saved('Zabbix Agent draft saved.')});
		serviceToggle(signal, {...form, field: 'enabled', name: 'Zabbix Agent', enabled: values.enabled === true,
			running: {running: true, stopped: false}[status.state] ?? null, staged: true});
	} else {
		target.append(el('h2', translated('Saved settings')), facts([
			['Agent', values.enabled ? 'Enabled' : 'Disabled'], ['Hostname', values.hostname || 'Unconfigured'],
			['Allowed servers', values.servers.join(', ') || 'None'],
			['Listening addresses', values.bindings.map(row => socket(row, values.listenPort)).join(', ') || 'None'],
			['Timeout', values.timeout + ' seconds'], ['Passive workers', values.startAgents]
		]));
	}
	const apply = operations['package.zabbix-agent.apply'];
	if (apply) settingsForm(target, {operation: 'package.zabbix-agent.apply', descriptor: apply, values,
		title: 'Apply saved settings', submit: 'Apply', api, signal, saved: () => saved('Zabbix Agent settings applied.')});
}
