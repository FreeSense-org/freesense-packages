/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {message} from '/assets/shared/language.js';
import {recordList} from '/assets/shared/record-list.js';
import {editorDialog, rowCommand} from '/assets/shared/settings-form.js';
import {badge, el, iconButton} from '/assets/shared/ui.js';

const states = {ok: ['OK', 'pass'], pending: ['Waiting', 'neutral'], failing: ['Failing', 'block'], stale: ['Outdated', 'warn'], empty: ['No rules', 'warn'], off: ['Off', 'neutral']};

export function renderPage({target, detail, operations, settingsForm, saved, api, signal}) {
	const values = detail.values, p = 'package.threatshield-lists.';
	const save = p + 'feedSave', toggle = p + 'feedToggle', remove = p + 'feedDelete', preset = p + 'feedPreset', level = p + 'level', options = p + 'options', update = p + 'update';
	const done = text => () => saved(message(text));
	const kinds = {block: 'Block list', allow: 'Allow list'};
	function edit(feed) {
		const editor = editorDialog({host: target, signal}, body => {
			settingsForm(body, {operation: save, descriptor: {...operations[save], choiceLabels: {kind: kinds}}, api, signal,
				title: feed ? message('Edit {name}', {name: feed.name}) : 'Add list', submit: 'Save list',
				values: {revision: values.revision, name: '', url: '', category: '', kind: 'block', ...feed},
				hidden: {id: () => feed?.id}, saved: () => { editor.close(); done('List saved.')(); }});
		});
	}
	if (operations[level]) {
		const box = el('section');
		box.append(el('h2', message('Protection level')));
		for (const item of values.levels) {
			const row = el('div');
			row.append(badge(item.name, item.id === values.level ? 'pass' : 'neutral'), el('span', ' ' + message(item.help)));
			row.append(rowCommand({icon: 'check', label: message('Use {name}', {name: item.name}), command: level, descriptor: operations[level],
				values: {revision: values.revision, level: item.id}, confirmation: operations[level].confirmation, api, signal, done: done('Protection level set.'),
				disabled: item.id === values.level}));
			box.append(row);
		}
		target.append(box);
	}
	const buttons = operations[update] ? [rowCommand({icon: 'refresh', label: message('Update now'), command: update, descriptor: operations[update], values: {},
		api, signal, done: done('The list download started. Reload in a minute to see the result.')})] : [];
	recordList(target, {rows: values.feeds, title: message('DNS lists'), headingIcon: 'rule', search: message('Search lists'), noun: message('list'), nouns: message('lists'),
		empty: message('No lists here yet. Add one from the catalogue below.'), signal, buttons, text: f => [f.name, f.url, f.category].join(' '),
		columns: [
			{title: message('Status'), cell: f => badge(...states[f.state] ?? states.pending)},
			{title: message('Name'), cell: f => f.name + (f.kind === 'allow' ? ' (' + message('Allow list') + ')' : ''), sort: true},
			{title: message('Source'), cell: f => f.category},
			{title: message('Rules'), cell: f => f.state === 'off' || f.state === 'pending' ? '' : String(f.rules)},
			{title: message('Downloaded'), cell: f => f.downloaded ? new Date(f.downloaded * 1000).toLocaleString(document.documentElement.lang) : message('Not yet')}
		],
		create: operations[save] && {label: message('Add list'), open: () => edit(null)},
		actions: f => [
			...(operations[toggle] ? [rowCommand({icon: f.enabled ? 'pause' : 'play', label: message(f.enabled ? 'Turn off {name}' : 'Turn on {name}', {name: f.name}), command: toggle,
				descriptor: operations[toggle], values: {revision: values.revision, id: f.id}, api, signal, done: done('List changed.')})] : []),
			...(operations[save] ? [iconButton('edit', message('Edit {name}', {name: f.name}), () => edit(f))] : []),
			...(operations[remove] ? [rowCommand({icon: 'delete', label: message('Delete {name}', {name: f.name}), command: remove, descriptor: operations[remove],
				values: {revision: values.revision, id: f.id}, confirmation: message('Delete list {name}?', {name: f.name}), api, signal, done: done('List deleted.'), danger: true})] : [])
		]});
	if (operations[preset]) {
		recordList(target, {rows: values.catalogue, title: message('Catalogue'), headingIcon: 'package', search: message('Search the catalogue'), noun: message('preset'),
			nouns: message('presets'), empty: message('The catalogue is empty.'), signal, text: c => c.name + ' ' + c.category,
			columns: [{title: message('Name'), cell: c => c.name, sort: true}, {title: message('Category'), cell: c => c.category},
				{title: message('Levels'), cell: c => c.levels.length ? c.levels.map(l => message(l[0].toUpperCase() + l.slice(1))).join(', ') : message('Optional')}],
			actions: c => c.added ? [badge(message('Added'), 'pass')] : [rowCommand({icon: 'add', label: message('Add {name}', {name: c.name}), command: preset, descriptor: operations[preset],
				values: {revision: values.revision, preset: c.preset}, api, signal, done: done('List added.')})]});
	}
	if (operations[options]) {
		settingsForm(target, {operation: options, title: 'Automatic updates', submit: 'Save', api, signal, values,
			descriptor: {...operations[options], choiceLabels: {feed_update_interval: {'6hours': 'Every 6 hours', '12hours': 'Every 12 hours', daily: 'Daily (recommended)', weekly: 'Weekly'}}},
			saved: done('Update schedule saved.')});
	}
}
