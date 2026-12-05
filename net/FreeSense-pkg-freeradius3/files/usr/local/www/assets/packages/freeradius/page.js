/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {message as translated} from '/assets/shared/language.js';
import {recordList} from '/assets/shared/record-list.js';
import {certificateField, editorDialog, rowCommand} from '/assets/shared/settings-form.js';
import {el, hint, iconButton, linkTabs, note} from '/assets/shared/ui.js';
import {optionNames, sections} from '/assets/packages/freeradius/page-data.js';

const PAGES = [
	['freeradius', 'Users', '/services/freeradius', 'users'],
	['freeradius-macs', 'MACs', '/services/freeradius/macs', 'users'],
	['freeradius-clients', 'NAS / Clients', '/services/freeradius/clients', 'server'],
	['freeradius-interfaces', 'Interfaces', '/services/freeradius/interfaces', 'ethernet'],
	['freeradius-settings', 'Settings', '/services/freeradius/settings', 'sliders'],
	['freeradius-eap', 'EAP', '/services/freeradius/eap', 'key'],
	['freeradius-sql', 'SQL', '/services/freeradius/sql', 'database'],
	['freeradius-ldap', 'LDAP', '/services/freeradius/ldap', 'directory'],
	['freeradius-ldap2', 'LDAP Server 2', '/services/freeradius/ldap2', 'directory'],
	['freeradius-config', 'View Config', '/services/freeradius/view-config', 'table'],
];
const KEYS = {freeradius: 'users', 'freeradius-macs': 'macs', 'freeradius-clients': 'clients', 'freeradius-interfaces': 'interfaces', 'freeradius-settings': 'settings',
	'freeradius-eap': 'eap', 'freeradius-sql': 'sql', 'freeradius-ldap': 'ldap', 'freeradius-ldap2': 'ldap2'};
const ROWS = {
	users: {noun: 'user', columns: [['Username', 'varusersusername'], ['Description', 'description'], ['Password Encryption', 'varuserspasswordencryption']], name: 'varusersusername'},
	macs: {noun: 'MAC', columns: [['MAC Address', 'varmacsaddress'], ['Description', 'description']], name: 'varmacsaddress'},
	clients: {noun: 'client', columns: [['Client Shortname', 'varclientshortname'], ['Client IP Address', 'varclientip'], ['Description', 'description']], name: 'varclientshortname'},
	interfaces: {noun: 'interface', columns: [['Interface IP Address', 'varinterfaceip'], ['Port', 'varinterfaceport'], ['Interface Type', 'varinterfacetype'], ['Description', 'description']], name: 'varinterfaceip'},
};
const TEXTAREAS = ['varuserstopadditionaloptions', 'varuserscheckitemsadditionaloptions', 'varusersreplyitemsadditionaloptions', 'varmacstopadditionaloptions',
	'varmacscheckitemsadditionaloptions', 'varmacsreplyitemsadditionaloptions'];

function tabs(active) {
	return linkTabs('FreeRADIUS', PAGES.map(([id, title, href, icon]) => ({title, href, current: id === active, icon})));
}

const pick = (rows, kind) => Object.entries(rows ?? {}).map(([refid, descr]) => ({refid, descr, kind}));

function formOptions(id, key, values, operations) {
	const certificates = values.availableCertificates ?? {};
	const none = translated('None');
	const names = {};
	for (const name of Object.keys(operations['package.' + id + '.save'].fields)) {
		if (!name.startsWith('ssl_')) continue;
		const kind = name.includes('crl') ? 'crl' : name.includes('_ca_') ? 'ca' : 'cert';
		names[name] = certificateField(pick(certificates[kind], kind), {none, manage: '/system/certificates'});
	}
	return {sections: sections[key].map(section => ({title: section.title, fields: section.fields})), fieldEditors: {byName: names}, textareas: TEXTAREAS};
}

function applyForm({target, id, values, operations, settingsForm, api, signal, saved}) {
	const apply = operations['package.' + id + '.apply'];
	if (!apply) return;
	target.append(hint(translated('Saved settings take effect when they are applied. Applying restarts the FreeRADIUS server.')));
	settingsForm(target, {operation: 'package.' + id + '.apply', descriptor: apply, values: {revision: values.revision}, title: 'Apply saved settings', submit: 'Apply', api, signal,
		saved: () => saved('FreeRADIUS settings applied.')});
}

export function renderPage({target, detail, operations, api, signal, settingsForm, facts, saved}) {
	const id = detail.id;
	const values = detail.values;
	target.append(tabs(id));
	target.append(note(values.running ? translated('The FreeRADIUS server is running.') : translated('The FreeRADIUS server is not running.'), values.running ? 'success' : 'warning'));
	if (id === 'freeradius-config') {
		for (const warning of values.warnings ?? []) target.append(note(warning, 'warning'));
		for (const [name, text] of Object.entries(values.files)) {
			target.append(el('h2', name), el('pre', text));
		}
		return;
	}
	const key = KEYS[id];
	const save = operations['package.' + id + '.save'];
	const done = text => () => saved(translated(text));
	if (!ROWS[key]) {
		if (save) {
			const options = formOptions(id, key, values, operations);
			settingsForm(target, {operation: 'package.' + id + '.save', descriptor: {...save, choiceLabels: optionNames}, values, title: 'FreeRADIUS ' + translated(PAGES.find(page => page[0] === id)[1]), submit: 'Save',
				api, signal, collapse: true, accordion: 'freeradius:' + key, ...options, saved: done('FreeRADIUS settings saved.')});
		} else {
			target.append(facts(Object.entries(save?.fields ?? {}).map(([name]) => [name, String(values[name] ?? '')])));
		}
		applyForm({target, id, values, operations, settingsForm, api, signal, saved});
		return;
	}
	const info = ROWS[key];
	const remove = 'package.' + id + '.remove';
	const move = 'package.' + id + '.move';
	const edit = (row, index) => {
		const options = formOptions(id, key, values, operations);
		const editor = editorDialog({host: target, signal}, body => {
			settingsForm(body, {operation: 'package.' + id + '.save', descriptor: {...save, choiceLabels: optionNames}, api, signal, title: row ? translated('Edit {name}', {name: row[info.name]}) : 'Add',
				submit: 'Save', values: {...values.defaults, ...row, revision: values.revision}, hidden: {index: () => row ? index : undefined}, ...options,
				saved: () => { editor.close(); done('FreeRADIUS entry saved.')(); }});
		});
	};
	recordList(target, {rows: values.rows.map((row, index) => ({...row, index})), title: translated(PAGES.find(page => page[0] === id)[1]), headingIcon: 'users', search: translated('Search'),
		noun: translated(info.noun), nouns: translated(info.noun + 's'), empty: translated('Nothing is configured yet.'), signal,
		text: row => info.columns.map(([, field]) => row[field]).join(' '),
		columns: info.columns.map(([title, field]) => ({title: translated(title), cell: row => String(row[field] ?? ''), sort: true})),
		create: save && {label: translated('Add'), open: () => edit(null, null)},
		actions: row => [
			...(save ? [iconButton('edit', translated('Edit {name}', {name: row[info.name]}), () => edit(row, row.index))] : []),
			...(operations[move] && row.index > 0 ? [rowCommand({icon: 'up', label: translated('Move up'), command: move, descriptor: operations[move],
				values: {revision: values.revision, index: row.index, direction: 'up'}, api, signal, done: done('FreeRADIUS entry moved.')})] : []),
			...(operations[move] && row.index < values.rows.length - 1 ? [rowCommand({icon: 'down', label: translated('Move down'), command: move, descriptor: operations[move],
				values: {revision: values.revision, index: row.index, direction: 'down'}, api, signal, done: done('FreeRADIUS entry moved.')})] : []),
			...(operations[remove] ? [rowCommand({icon: 'delete', label: translated('Delete {name}', {name: row[info.name]}), command: remove, descriptor: operations[remove],
				values: {revision: values.revision, index: row.index}, confirmation: translated('Remove this entry?'), api, signal, done: done('FreeRADIUS entry removed.'), danger: true})] : []),
		]});
	applyForm({target, id, values, operations, settingsForm, api, signal, saved});
}
