/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {message} from '/assets/shared/language.js';
import {el} from '/assets/shared/ui.js';
import {table} from '/assets/shared/page-parts.js';
import {time} from './common.js';

export function renderPage({target, detail, operations, saved, api, signal, settingsForm}) {
	const values = detail.values, name = 'package.suricata-categories.save';
	if (values.interfaces.length === 0) {
		target.append(el('p', message('Add an interface first.')));
		return;
	}
	if (values.categories.length === 0) target.append(el('p', message('No rule categories are installed. Update the rules under Updates.')));
	if (values.updated) target.append(el('p', message('Rules last updated: {time}', {time: time(values.updated)})));
	const sources = [...new Set(values.categories.map(c => c.source))];
	for (const row of values.interfaces) {
		const section = el('section');
		section.append(el('h2', row.descr));
		const form = el('form');
		const boxes = new Map();
		const flow = el('label');
		const flowBox = el('input');
		flowBox.type = 'checkbox';
		flowBox.checked = row.autoflowbitrules;
		flow.append(flowBox, ' ', message('Resolve flowbit dependencies automatically'));
		form.append(flow);
		for (const source of sources) {
			const group = el('fieldset');
			group.append(el('legend', source));
			for (const category of values.categories.filter(c => c.source === source)) {
				const label = el('label');
				const box = el('input');
				box.type = 'checkbox';
				box.checked = row.rulesets.includes(category.name);
				boxes.set(category.name, box);
				label.append(box, ' ', category.name);
				group.append(label, el('br'));
			}
			form.append(group);
		}
		const submit = el('button', message('Save'));
		submit.type = 'submit';
		const output = el('output');
		form.append(submit, output);
		form.addEventListener('submit', async event => {
			event.preventDefault();
			submit.disabled = true;
			try {
				await api.request(operations[name].path, {method: operations[name].method, command: name, signal, body: {revision: values.revision, uuid: row.uuid,
					rulesets: [...boxes].filter(([, box]) => box.checked).map(([key]) => key), autoflowbitrules: flowBox.checked}});
				if (!signal.aborted) await saved(message('Categories saved and applied.'));
			} catch (error) {
				output.textContent = error.message;
				submit.disabled = false;
			}
		});
		section.append(form);
		target.append(section);
	}
}
