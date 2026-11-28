/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {el, labeled, settingsPanels} from '/assets/shared/settings-form.js';

const prefix = 'package.net-snmp.';
let activePanel = 'general';
const bindingKey = row => [row.role, row.transport, row.address].join('/');
const bindingText = row => (row.label ?? row.role.toUpperCase()) + ' · ' + row.address + ' (' + row.transport.toUpperCase() + ')';

function button(label, action) {
	const control = el('button', label);
	control.type = 'button';
	control.addEventListener('click', action);
	return control;
}

function listenerEditor(initial, spec, available) {
	const group = el('fieldset');
	group.append(el('legend', spec.label));
	const list = el('div');
	const options = new Map(available.map(row => [bindingKey(row), row]));
	const editors = new Map();
	const add = button('Add listener', () => append(null));
	add.disabled = available.length === 0;
	const refresh = () => { add.disabled = editors.size >= spec.maxItems || available.length === 0; };
	function append(value) {
		const row = el('div');
		const choice = el('select');
		choice.append(new Option('Select an assigned address', ''));
		for (const [key, binding] of options) choice.append(new Option(bindingText(binding), key));
		const key = value ? bindingKey(value) : '';
		if (key && !options.has(key)) choice.append(new Option(bindingText(value) + ' · assignment changed', key));
		choice.value = key;
		const port = el('input');
		port.type = 'number';
		port.min = spec.items.fields.port.min;
		port.max = spec.items.fields.port.max;
		port.value = value?.port ?? 161;
		labeled(row, 'Assigned address', choice);
		labeled(row, 'UDP port', port);
		editors.set(row, () => {
			const binding = options.get(choice.value) ?? (choice.value === key ? value : null);
			return {role: binding?.role ?? '', address: binding?.address ?? '', transport: binding?.transport ?? '', port: port.valueAsNumber};
		});
		row.append(button('Remove listener', () => { editors.delete(row); row.remove(); refresh(); }));
		list.append(row);
		refresh();
	}
	for (const row of initial) append(row);
	group.append(list, add);
	return {group, read: () => [...editors.values()].map(read => read())};
}

function secretOptions(descriptor, fields) {
	return {...descriptor, fields: Object.fromEntries(Object.entries(descriptor.fields).map(([name, spec]) =>
		[name, fields.includes(name) ? {...spec, required: true} : spec]))};
}

function identities(container, view, renderForm, revision, rows, actions) {
	const {title, columns, saveAction, removeAction, secrets} = view;
	const editor = el('section');
	const table = el('table');
	const header = el('tr');
	const head = el('thead');
	for (const [, label] of columns) header.append(el('th', label));
	if (actions[saveAction] || actions[removeAction]) header.append(el('th', 'Actions'));
	head.append(header);
	table.append(head);
	const body = el('tbody');
	const save = (row) => {
		editor.replaceChildren();
		renderForm(saveAction, editor, row ? 'Edit ' + view.label : 'Add ' + view.label, 'Save', {...row, revision}, {
			descriptor: row ? actions[saveAction] : secretOptions(actions[saveAction], secrets)
		});
	};
	for (const value of rows) {
		const row = el('tr');
		for (const [key] of columns) row.append(el('td', value[key] || '—'));
		if (actions[saveAction] || actions[removeAction]) {
			const cell = el('td');
			if (actions[saveAction]) cell.append(button('Edit', () => save(value)));
			if (actions[removeAction]) cell.append(button('Remove', () => {
				editor.replaceChildren();
				renderForm(removeAction, editor, 'Remove ' + view.label, 'Remove', {id: value.id, revision});
			}));
			row.append(cell);
		}
		body.append(row);
	}
	table.append(body);
	container.append(el('h2', title));
	if (rows.length) container.append(table);
	else container.append(el('p', 'No ' + title.toLowerCase() + ' configured.'));
	if (actions[saveAction]) container.append(button('Add ' + view.label, () => save(null)));
	container.append(editor);
}

export function renderPage({target, detail, operations, api, signal, settingsForm, facts, saved}) {
	const values = detail.values;
	const status = values.status ?? {};
	const actions = Object.fromEntries(Object.entries(operations).map(([name, value]) => [name.slice(prefix.length), value]));
	const renderForm = (action, container, title, submit, input, options = {}) => {
		const descriptor = options.descriptor ?? actions[action];
		const idEditor = Object.hasOwn(descriptor.fields, 'id') ? {id: () => {
			const group = el('div');
			group.hidden = true;
			return {group, read: () => input.id};
		}} : {};
		settingsForm(container, {operation: prefix + action, descriptor, values: input, title, submit, api, signal,
			saved: () => saved(action === 'apply' ? 'Agent settings applied.' : 'Agent draft updated.'),
			alwaysSubmit: ['id'], fieldEditors: {byName: {...idEditor, ...options.editors}}});
	};
	target.append(el('h2', 'Agent status'), facts([['State', {
		running: 'Running', stopped: 'Stopped', disabled: 'Disabled', degraded: 'Degraded', unavailable: 'Unavailable'
	}[status.state] ?? 'Unavailable']]));
	if (status.state !== 'unavailable' && (status.revision || values.general.enabled) && status.revision !== values.revision) {
		target.append(el('p', 'Saved settings are awaiting approval.'));
	}
	if (status.listeners?.length) {
		target.append(el('h2', 'Active polling listeners'), facts(status.listeners.map(listener => [
			listener.role.toUpperCase() + ' (' + listener.device + ')',
			(listener.transport === 'udp6' ? '[' + listener.address + ']' : listener.address) + ':' + listener.port
		])));
	}
	const panels = settingsPanels(target, {id: 'net-snmp', label: 'Net-SNMP agent settings', selected: activePanel,
		sections: {general: 'General', users: 'Users', communities: 'Communities', host: 'Host Information'},
		change: key => { activePanel = key; }});
	if (actions.saveGeneral) {
		renderForm('saveGeneral', panels.general, 'General Settings', 'Save', {...values.general, revision: values.revision}, {
			editors: {bindings: (initial, spec) => listenerEditor(initial, spec, values.availableBindings)}
		});
	} else {
		panels.general.append(el('h2', 'General Settings'), facts([
			['Agent', values.general.enabled ? 'Enabled' : 'Disabled'],
			['Listeners', values.general.bindings.map(bindingText).join(', ') || 'None'],
			['Maximum GETBULK repetitions', values.general.maxGetbulkRepeats ?? 'Default'],
			['Maximum GETBULK responses', values.general.maxGetbulkResponses ?? 'Default']
		]));
	}
	if (actions.saveHost) renderForm('saveHost', panels.host, 'Host Information', 'Save', {...values.host, revision: values.revision});
	else panels.host.append(el('h2', 'Host Information'), facts([
		['Location', values.host.location], ['Contact', values.host.contact], ['Name', values.host.name], ['Description', values.host.description]
	]));
	identities(panels.users, {title: 'Users', label: 'user', columns: [['name', 'User'], ['description', 'Description'], ['baseOid', 'OID subtree']],
		saveAction: 'saveUser', removeAction: 'removeUser', secrets: ['authSecret', 'privSecret']}, renderForm, values.revision, values.users, actions);
	identities(panels.communities, {title: 'Communities', label: 'community', columns: [['description', 'Description'], ['source', 'Source'], ['baseOid', 'OID subtree']],
		saveAction: 'saveCommunity', removeAction: 'removeCommunity', secrets: ['community']}, renderForm, values.revision, values.communities, actions);
	if (actions.apply) renderForm('apply', target, 'Apply saved settings', 'Apply', values);
}
