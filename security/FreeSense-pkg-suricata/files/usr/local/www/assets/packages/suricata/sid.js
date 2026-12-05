/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {message} from '/assets/shared/language.js';
import {recordList} from '/assets/shared/record-list.js';
import {editorDialog, rowCommand} from '/assets/shared/settings-form.js';
import {el, iconButton} from '/assets/shared/ui.js';
import {done} from './common.js';

export function renderPage({target, detail, operations, settingsForm, saved, api, signal}) {
	const values = detail.values, p = 'package.suricata-sid.';
	const save = p + 'listSave', remove = p + 'listDelete', assign = p + 'assign';
	target.append(el('p', message('A list holds one entry per line: a rule as 1:2000, a range as 1:2000-2100, a category, or a rule search. Name it enablesid-, disablesid-, modifysid-, dropsid- or rejectsid- and choose it for an interface below.')));
	function edit(list) {
		const editor = editorDialog({host: target, signal}, body => {
			settingsForm(body, {operation: save, descriptor: operations[save], api, signal, title: 'SID list', submit: 'Save', textareas: ['content'],
				values: {revision: values.revision, name: '', content: '', ...list}, hidden: {index: () => list?.index}, saved: () => { editor.close(); done(saved, message('The list was saved.'))(); }});
		});
	}
	recordList(target, {rows: values.lists, title: message('SID lists'), headingIcon: 'logs', search: message('Search the lists'), noun: message('Suricata list'), nouns: message('Suricata lists'),
		empty: message('No lists yet.'), signal, text: l => l.name, columns: [{title: message('Name'), cell: l => l.name, sort: true}, {title: message('Entries'), cell: l => String(l.lines)},
			{title: message('Used by'), cell: l => String(l.usedBy)}],
		create: operations[save] && {label: message('Add a list'), open: () => edit(null)},
		actions: l => [...(operations[save] ? [iconButton('edit', message('Edit {name}', {name: l.name}), () => edit(l))] : []),
			...(operations[remove] ? [rowCommand({icon: 'delete', label: message('Remove {name}', {name: l.name}), command: remove, descriptor: operations[remove],
				values: {revision: values.revision, index: l.index}, confirmation: message('Remove this list?'), api, signal, done: done(saved, message('List removed.')), danger: true})] : [])]});
	if (!operations[assign]) return;
	for (const row of values.interfaces) {
		const descriptor = {...operations[assign], fields: Object.fromEntries(Object.entries(operations[assign].fields).map(([key, spec]) =>
			[key, key === 'revision' || key === 'uuid' ? spec : {type: 'enum', label: spec.label, required: false, choices: ['', ...values.lists.map(l => l.name)]}]))};
		settingsForm(target, {operation: assign, descriptor, values: {...row, revision: values.revision}, title: row.descr, submit: 'Save', api, signal,
			hidden: {uuid: () => row.uuid}, saved: () => saved(message('Lists saved and applied.'))});
	}
}
