/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {message} from '/assets/shared/language.js';
import {recordList} from '/assets/shared/record-list.js';
import {editorDialog, rowCommand} from '/assets/shared/settings-form.js';
import {badge, button, el, iconButton} from '/assets/shared/ui.js';

const sources = {manual: 'Added here', querylog: 'Query log', overview: 'Overview'};

export function renderPage({target, detail, operations, settingsForm, saved, api, signal}) {
	const values = detail.values, p = 'package.threatshield-allowlist.';
	const save = p + 'entrySave', toggle = p + 'entryToggle', remove = p + 'entryDelete', bulk = p + 'entryBulk';
	const done = text => () => saved(message(text));
	function edit(entry) {
		const editor = editorDialog({host: target, signal}, body => {
			settingsForm(body, {operation: save, descriptor: operations[save], api, signal, title: entry ? message('Edit {name}', {name: entry.domain}) : 'Add domain',
				submit: 'Save', textareas: entry ? [] : ['domain'], alwaysSubmit: ['comment'],
				values: {revision: values.revision, domain: '', subdomains: true, comment: '', ...entry}, hidden: {index: () => entry?.index},
				saved: () => { editor.close(); done('Allowlist saved.')(); }});
		});
	}
	const selected = new Set();
	const buttons = [];
	if (operations[bulk]) {
		for (const [action, label] of [['on', 'Turn on'], ['off', 'Turn off'], ['delete', 'Remove']]) {
			buttons.push(button(message(label), async () => {
				if (!selected.size) return;
				if (action === 'delete' && !globalThis.confirm(message('Remove the selected entries from the allowlist?'))) return;
				await api.request(operations[bulk].path, {method: operations[bulk].method, command: bulk, signal,
					body: {revision: values.revision, indices: [...selected], action}});
				if (!signal.aborted) await saved(message('Allowlist saved.'));
			}));
		}
	}
	const tiles = el('p', message('{count} of {total} on', {count: values.enabled, total: values.entries.length}));
	target.append(tiles, el('p', message('An allowed domain wins over every list and custom rule. Changes apply within seconds.')));
	recordList(target, {rows: values.entries, title: message('Allowed domains'), headingIcon: 'pass', search: message('Search domains'), noun: message('entry'), nouns: message('entries'),
		empty: message('Nothing allowed yet. Unblock a domain from the query log, or add one here.'), signal, buttons, text: e => [e.domain, e.comment].join(' '),
		columns: [
			{title: message('Select'), cell: e => { const box = el('input'); box.type = 'checkbox'; box.setAttribute('aria-label', message('Select {name}', {name: e.domain}));
				box.addEventListener('change', () => box.checked ? selected.add(e.index) : selected.delete(e.index)); return box; }},
			{title: message('Domain'), cell: e => e.domain, sort: true},
			{title: message('Status'), cell: e => badge(e.enabled ? 'On' : 'Off', e.enabled ? 'pass' : 'neutral')},
			{title: message('Match'), cell: e => badge(e.subdomains ? 'With subdomains' : 'Exact name', e.subdomains ? 'info' : 'neutral')},
			{title: message('Comment'), cell: e => e.comment},
			{title: message('Source'), cell: e => message(sources[e.source] ?? e.source)},
			{title: message('Added'), cell: e => new Date(e.added * 1000).toLocaleDateString(document.documentElement.lang)}
		],
		create: operations[save] && {label: message('Add domain'), open: () => edit(null)},
		actions: e => [
			...(operations[toggle] ? [rowCommand({icon: e.enabled ? 'pause' : 'play', label: message(e.enabled ? 'Turn off {name}' : 'Turn on {name}', {name: e.domain}), command: toggle,
				descriptor: operations[toggle], values: {revision: values.revision, index: e.index}, api, signal, done: done('Allowlist saved.')})] : []),
			...(operations[save] ? [iconButton('edit', message('Edit {name}', {name: e.domain}), () => edit(e))] : []),
			...(operations[remove] ? [rowCommand({icon: 'delete', label: message('Remove {name}', {name: e.domain}), command: remove, descriptor: operations[remove],
				values: {revision: values.revision, index: e.index}, confirmation: message('Remove {name} from the allowlist?', {name: e.domain}), api, signal,
				done: done('Allowlist saved.'), danger: true})] : [])
		]});
}
