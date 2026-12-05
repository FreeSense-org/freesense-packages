/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {message} from '/assets/shared/language.js';
import {rowCommand} from '/assets/shared/settings-form.js';
import {actionLink, el} from '/assets/shared/ui.js';
import {table} from '/assets/shared/page-parts.js';
import {done, interfaceLinks, link, time} from './common.js';

export function renderPage({target, detail, operations, settingsForm, saved, api, signal}) {
	const values = detail.values, p = 'package.suricata-logs.';
	const save = p + 'save', clear = p + 'clear', remove = p + 'delete';
	const nav = interfaceLinks(values);
	if (nav) target.append(nav);
	const files = el('p');
	files.append(values.file === 'update' ? actionLink(message('Update log'), link({file: null}), 'logs') : actionLink(message('Update log'), link({file: 'update'}), 'logs'));
	target.append(files);
	if (values.file !== 'update') {
		const buttons = f => {
			const cell = el('span');
			if (operations[clear]) cell.append(rowCommand({icon: 'reset', label: message('Empty {name}', {name: f.name}), command: clear, descriptor: operations[clear], values: {uuid: values.uuid, file: f.name},
				confirmation: operations[clear].confirmation, api, signal, done: done(saved, message('Log emptied.'))}));
			if (operations[remove]) cell.append(rowCommand({icon: 'delete', label: message('Delete {name}', {name: f.name}), command: remove, descriptor: operations[remove], values: {uuid: values.uuid, file: f.name},
				confirmation: operations[remove].confirmation, api, signal, done: done(saved, message('Log deleted.')), danger: true}));
			return cell;
		};
		target.append(table([message('File'), message('Size'), message('Modified'), ''], values.files.map(f => [f.name, String(f.size), time(f.time), buttons(f)]),
			{empty: message('There are no log files yet.')}));
		const open = el('p');
		for (const f of values.files) if (f.name !== values.file) open.append(actionLink(f.name, link({file: f.name}), 'logs'), ' ');
		target.append(open);
	}
	if (values.truncated) target.append(el('p', message('Only the end of this file is shown.')));
	const text = el('pre');
	text.textContent = values.text || message('This log is empty.');
	target.append(el('h2', values.file === 'update' ? message('Update log') : values.file), text);
	if (operations[save]) {
		settingsForm(target, {operation: save, descriptor: operations[save], values, title: 'Log management', submit: 'Save', api, signal,
			saved: () => saved(message('Log settings saved.'))});
	}
}
