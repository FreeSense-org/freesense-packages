/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {addButton, toolbar, toolbarFill} from '/assets/shared/ui.js';
import {button, el, emptyState, iconButton, labeled, repeater, repeatRow, rowActions, settingsPanels} from '/assets/shared/settings-form.js';
import {message as translated} from '/assets/shared/language.js';

const prefix = 'package.bind.';
const stateLabels = {running: 'Running', stopped: 'Stopped', disabled: 'Disabled', degraded: 'Degraded'};
const panels = {settings: 'Settings', acls: 'ACLs', views: 'Views', zones: 'Zones'};
const zoneDefaults = {enabled: true, ttl: 3600, refresh: 86400, retry: 7200, expire: 2419200, minimum: 3600, records: []};
let selectedPanel = 'settings';

// The shared repeatable rows: one choice per row (or, for an order list, the fixed name), move up/down where order matters.
function referenceList(current, spec, options, {reorder = false, locked = false} = {}) {
	const rows = new Map();
	const repeat = repeater(spec.label, {actionSlots: reorder ? 3 : 1, activate: () => append('')});
	const {group, list, add} = repeat;
	add.hidden = locked;
	const update = () => {
		add.disabled = rows.size >= spec.maxItems || options.length === 0;
		const ordered = [...list.children];
		ordered.forEach((row, index) => {
			const entry = rows.get(row);
			entry.title.textContent = spec.label + ' ' + (index + 1);
			if (reorder) {
				entry.up.disabled = index === 0;
				entry.down.disabled = index === ordered.length - 1;
			}
		});
	};
	function append(id) {
		const select = el('select');
		select.append(new Option('Choose an item', ''));
		for (const item of options) select.append(new Option(item.name, item.id));
		if (id && !options.some(item => item.id === id)) select.append(new Option(id + ' (unavailable)', id));
		select.value = id;
		const title = el('span');
		const cell = el('div');
		if (locked) {
			title.className = 'visually-hidden';
			cell.append(title, el('span', options.find(item => item.id === id)?.name ?? id));
		} else {
			labeled(cell, '', select);
			// The numbered title is the select's label text, so the control is named "match-clients 1" and so on.
			const label = cell.querySelector('label');
			label.classList.add('visually-hidden');
			label.append(title);
		}
		const entry = {title, select};
		const buttons = [];
		let row;
		if (reorder) {
			entry.up = iconButton('arrow-up', 'Move up', () => { list.insertBefore(row, row.previousElementSibling); update(); });
			entry.down = iconButton('arrow-down', 'Move down', () => { list.insertBefore(row.nextElementSibling, row); update(); });
			buttons.push(entry.up, entry.down);
		}
		if (!locked) buttons.push(iconButton('delete', 'Remove', () => { rows.delete(row); row.remove(); update(); }, 'danger'));
		row = repeatRow([locked ? cell : cell.firstElementChild], ...buttons);
		rows.set(row, entry);
		list.append(row);
		update();
	}
	for (const id of current) append(id);
	update();
	return {group, read: () => [...list.children].map(row => rows.get(row).select.value)};
}

const catalog = {
	acls: {label: 'ACL', action: 'Acl', columns: [['name', 'Name'], ['description', 'Description'], ['count', 'Entries']]},
	views: {label: 'view', action: 'View', columns: [['name', 'Name'], ['description', 'Description'], ['matches', 'Match clients']]},
	zones: {label: 'zone', action: 'Zone', columns: [['name', 'Zone'], ['description', 'Description'], ['assigned', 'Views'], ['active', 'Enabled'], ['count', 'Records']]}
};

function showCatalog(panel, spec, rows, table, commands, form, values, defaults, editors) {
	const save = 'save' + spec.action;
	const remove = 'remove' + spec.action;
	const writable = commands[save] || commands[remove];
	const detail = el('section');
	const edit = row => {
		detail.replaceChildren();
		form(save, detail, (row ? 'Edit ' : 'Add ') + spec.label, 'Save', {...defaults, ...row, revision: values.revision}, editors);
	};
	const columns = spec.columns.map(([, label]) => label);
	if (writable) columns.push('Actions');
	panel.append(el('h2', spec.label === 'ACL' ? 'ACLs' : spec.label.charAt(0).toUpperCase() + spec.label.slice(1) + 's'));
	const add = kind => addButton(translated('Add ') + spec.label, () => edit(null), kind);
	if (commands[save]) panel.append(toolbar(toolbarFill(), add()));
	if (rows.length) panel.append(table(columns, rows.map(row => {
		const cells = spec.columns.map(([key]) => row[key] ?? '—');
		if (writable) {
			const actions = rowActions();
			if (commands[save]) actions.append(iconButton('edit', 'Edit', () => edit(row)));
			if (commands[remove]) actions.append(iconButton('delete', 'Remove', () => {
				detail.replaceChildren();
				form(remove, detail, 'Remove ' + spec.label, 'Remove', {id: row.id, revision: values.revision});
			}, 'danger'));
			cells.push(actions);
		}
		return cells;
	})));
	else panel.append(emptyState(translated('No ') + (spec.label === 'ACL' ? 'ACLs' : spec.label + 's') + ' configured.', undefined, commands[save] ? add('secondary') : undefined));
	panel.append(detail);
	const order = 'order' + spec.action + 's';
	if (commands[order] && rows.length > 1) {
		const label = spec.label === 'ACL' ? 'ACL' : spec.label.charAt(0).toUpperCase() + spec.label.slice(1);
		form(order, panel, label + ' order', 'Save order', {revision: values.revision, ids: rows.map(row => row.id)},
			{ids: (initial, definition) => referenceList(initial, definition, rows, {reorder: true, locked: true})});
	}
}

export function renderPage({target, detail, operations, api, signal, table, facts, settingsForm, saved}) {
	const values = detail.values;
	const commands = Object.fromEntries(Object.entries(operations).map(([name, definition]) => [name.slice(prefix.length), definition]));
	const status = values.status ?? {};
	target.append(el('h2', translated('Authoritative DNS status')),
		facts([['State', stateLabels[status.state] ?? 'Unavailable']]));
	if (status.state !== 'unavailable' && (status.revision || values.general.enabled) && status.revision !== values.revision) {
		target.append(el('p', translated('Saved settings are awaiting approval.')));
	}
	const page = settingsPanels(target, {id: 'bind', label: 'BIND DNS Server settings', sections: panels,
		selected: selectedPanel, change: key => { selectedPanel = key; }});
	const form = (action, targetPanel, title, submit, input, editors = {}) => {
		const descriptor = commands[action];
		const keyEditor = Object.hasOwn(descriptor.fields, 'id') ? {id: () => {
			const group = el('div');
			group.hidden = true;
			return {group, read: () => input.id};
		}} : {};
		settingsForm(targetPanel, {operation: prefix + action, descriptor, title, submit, api, signal, values: input,
			alwaysSubmit: ['id'], fieldEditors: {byName: {...keyEditor, ...editors}},
			saved: () => saved(action === 'apply' ? 'BIND settings applied.' : 'BIND draft updated.')});
	};
	const bindings = new Map(values.availableBindings.map(row => [row.role, row]));
	const general = {...values.general, revision: values.revision, availableRoles: [...bindings.keys()],
		roleLabels: Object.fromEntries([...bindings].map(([role, row]) => [role, row.label + ' (' + row.device + ')']))};
	if (commands.saveGeneral) form('saveGeneral', page.settings, 'General Settings', 'Save', general);
	else page.settings.append(facts([['BIND DNS Server', general.enabled ? 'Enabled' : 'Disabled'],
		['Listen interfaces', general.roles.join(', ') || 'None'], ['Listen port', general.port], ['IP version', general.ipVersion]]));
	if (values.listeners.length) page.settings.append(el('h2', translated('Configured listener addresses')), table(['Interface', 'Address'],
		values.listeners.map(row => [row.role.toUpperCase() + ' (' + row.device + ')', row.address])));
	const names = (ids, rows) => ids.map(id => rows.find(row => row.id === id)?.name ?? id).join(', ') || 'None';
	showCatalog(page.acls, catalog.acls, values.acls.map(row => ({...row, count: row.entries.length})),
		table, commands, form, values, {entries: []});
	showCatalog(page.views, catalog.views, values.views.map(row => ({...row, matches: names(row.matchAcls, values.acls)})),
		table, commands, form, values, {matchAcls: []}, {matchAcls: (initial, spec) => referenceList(initial, spec, values.acls)});
	showCatalog(page.zones, catalog.zones, values.zones.map(row => ({...row, assigned: names(row.views, values.views),
		count: row.records.length, active: row.enabled ? 'Yes' : 'No'})), table, commands, form, values, {...zoneDefaults, views: []},
		{views: (initial, spec) => referenceList(initial, spec, values.views)});
	if (commands.apply) form('apply', target, 'Apply saved settings', 'Apply', values);
}

export function renderWidget(values) {
	const status = values.status ?? {};
	const region = el('div');
	region.append(el('strong', stateLabels[status.state] ?? 'BIND status unavailable'));
	if (status.state === 'running') {
		const readings = el('dl');
		readings.className = 'dashboard-readings';
		readings.append(el('dt', translated('Authoritative zones')), el('dd', status.zones?.length ?? 0),
			el('dt', translated('Listener addresses')), el('dd', status.listeners?.length ?? 0));
		region.append(readings);
	}
	return region;
}
