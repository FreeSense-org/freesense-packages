/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {message} from '/assets/shared/language.js';
import {recordList} from '/assets/shared/record-list.js';
import {editorDialog, gateRawFields, rowCommand} from '/assets/shared/settings-form.js';
import {actionLink, badge, el, iconButton} from '/assets/shared/ui.js';
import {done, link, sectionTitle} from './common.js';

const tabs = {saveSettings: 'Settings', saveEve: 'EVE output', saveFlow: 'Flow and stream', saveParsers: 'Application layer'};

export function renderPage({target, detail, operations, settingsForm, saved, api, signal}) {
	const values = detail.values, p = 'package.suricata-interfaces.';
	const edit = new URLSearchParams(location.search).get('edit');
	const row = values.interfaces.find(item => item.uuid === edit);
	for (const issue of values.issues ?? []) target.append(el('p', message(issue)));
	if (row) return editPage();
	const create = p + 'create', toggle = p + 'toggle', remove = p + 'delete';
	function add() {
		const editor = editorDialog({host: target, signal}, body => {
			settingsForm(body, {operation: create, descriptor: operations[create], api, signal, title: 'Add interface', submit: 'Add',
				values: {revision: values.revision, interface: values.available[0] ?? ''}, saved: () => { editor.close(); done(saved, message('Interface added.'))(); }});
		});
	}
	recordList(target, {rows: values.interfaces, title: message('Suricata interfaces'), headingIcon: 'interfaces', search: message('Search interfaces'), noun: message('Suricata interface'),
		nouns: message('Suricata interfaces'), empty: message('No interfaces yet.'), signal, text: r => r.descr + ' ' + r.interface,
		columns: [{title: message('Interface'), cell: r => r.descr || values.roleLabels[r.interface] || r.interface, sort: true},
			{title: message('Status'), cell: r => badge(r.enable ? message('On') : message('Off'), r.enable ? 'pass' : 'neutral')},
			{title: message('Blocking'), cell: r => badge(r.blockoffenders ? message('On') : message('Off'), r.blockoffenders ? 'block' : 'neutral')},
			{title: message('Rule categories'), cell: r => String(r.rulesets)}],
		create: operations[create] && values.available.length > 0 && {label: message('Add interface'), open: add},
		actions: r => [
			...(operations[toggle] ? [rowCommand({icon: r.enable ? 'pause' : 'play', label: r.enable ? message('Switch off {name}', {name: r.descr}) : message('Switch on {name}', {name: r.descr}),
				command: toggle, descriptor: operations[toggle], values: {revision: values.revision, uuid: r.uuid}, api, signal, done: done(saved, message('Interface saved.'))})] : []),
			iconButton('edit', message('Edit {name}', {name: r.descr}), () => { location.href = link({edit: r.uuid}); }),
			...(operations[remove] ? [rowCommand({icon: 'delete', label: message('Remove {name}', {name: r.descr}), command: remove, descriptor: operations[remove],
				values: {revision: values.revision, uuid: r.uuid}, confirmation: message('Remove the Suricata settings of {name}?', {name: r.descr}), api, signal,
				done: done(saved, message('Interface removed.')), danger: true})] : [])
		]});

	function editPage() {
		target.append(el('h2', row.descr), actionLink(message('Back to the interfaces'), link({edit: null}), 'back'));
		const full = {...row, revision: values.revision, uuid: row.uuid};
		for (const [operation, title] of Object.entries(tabs)) {
			const name = p + operation;
			if (!operations[name]) continue;
			const descriptor = {...operations[name], fields: {...operations[name].fields}};
			delete descriptor.fields.interface;
			const present = new Set(Object.keys(descriptor.fields));
			const sections = values.sections.filter(s => values.groups[operation].includes(s.id)).map(s => ({title: sectionTitle(s.id), fields: s.fields.filter(f => present.has(f))}));
			settingsForm(target, {operation: name, descriptor, values: full, title, submit: 'Save', api, signal, sections, accordion: 'suricata-' + operation, hidden: {uuid: () => row.uuid},
				textareas: ['configpassthru'], saved: () => saved(message('Interface saved and applied.'))});
		}
		const save = operations[p + 'saveSettings'];
		if (save) gateRawFields(target, values.advanced, save);
		const confirm = operations[p + 'confirmAdvanced'];
		if (confirm && values.advanced?.held && values.advanced.present && !values.advanced.confirmed) {
			settingsForm(target, {operation: p + 'confirmAdvanced', descriptor: confirm, values: {revision: values.revision}, title: message('Confirm advanced content'),
				submit: confirm.label, api, signal, danger: true, saved: () => saved(message('The advanced content is confirmed and applied.'))});
		}
	}
}
