/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {message} from '/assets/shared/language.js';
import {recordList} from '/assets/shared/record-list.js';
import {editorDialog, rowCommand} from '/assets/shared/settings-form.js';
import {badge, el} from '/assets/shared/ui.js';

const tones = {enabled: 'pass', disabled: 'neutral', tainted: 'warn', 'not installed': 'neutral'};

export function renderPage({target, detail, operations, settingsForm, saved, api, signal}) {
	const values = detail.values, p = 'package.crowdsec-collections.', install = p + 'install', remove = p + 'remove';
	if (!values.available) target.append(el('p', message('The CrowdSec hub items could not be read. Is CrowdSec installed?')));
	const done = text => () => saved(message(text));
	const status = item => badge(item.status || 'unknown', tones[item.status] ?? 'neutral');
	recordList(target, {rows: values.collections, title: message('Collections'), headingIcon: 'package', search: message('Search collections'), noun: message('collection'),
		nouns: message('collections'), signal, text: c => c.name + ' ' + c.description, empty: message('No collections installed.'),
		create: operations[install] && {label: message('Install collection'), open: () => {
			const editor = editorDialog({host: target, signal}, body => {
				settingsForm(body, {operation: install, descriptor: operations[install], api, signal, title: 'Install collection', submit: 'Install', values: {name: ''},
					saved: () => { editor.close(); done('Collection installed. CrowdSec was restarted.')(); }});
			});
		}},
		columns: [{title: message('Name'), cell: c => c.name, sort: true}, {title: message('Status'), cell: status},
			{title: message('Version'), cell: c => c.version}, {title: message('Description'), cell: c => c.description}],
		actions: c => operations[remove] ? [rowCommand({icon: 'delete', label: message('Remove {name}', {name: c.name}), command: remove, descriptor: operations[remove],
			values: {name: c.name}, confirmation: message('Remove the collection {name}?', {name: c.name}), api, signal, done: done('Collection removed. CrowdSec was restarted.'), danger: true})] : []});
	for (const [key, title, search, noun, nouns] of [['parsers', 'Parsers', 'Search parsers', 'parser', 'parsers'], ['scenarios', 'Scenarios', 'Search scenarios', 'scenario', 'scenarios']]) {
		recordList(target, {rows: values[key], title: message(title), headingIcon: 'logs', search: message(search), noun: message(noun), nouns: message(nouns), signal,
			text: item => item.name + ' ' + item.description, empty: message('Nothing installed.'),
			columns: [{title: message('Name'), cell: item => item.name, sort: true}, {title: message('Status'), cell: status},
				{title: message('Version'), cell: item => item.version}, {title: message('Description'), cell: item => item.description}]});
	}
}
