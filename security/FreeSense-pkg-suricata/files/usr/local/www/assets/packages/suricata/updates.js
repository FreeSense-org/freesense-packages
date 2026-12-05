/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {message} from '/assets/shared/language.js';
import {rowCommand} from '/assets/shared/settings-form.js';
import {badge, el} from '/assets/shared/ui.js';
import {table} from '/assets/shared/page-parts.js';
import {count, time} from './common.js';

export function renderPage({target, detail, operations, saved, api, signal}) {
	const values = detail.values, name = 'package.suricata-updates.update';
	target.append(el('p', message('{count} rule categories installed. Last update: {time}', {count: count(values.categories), time: values.lastUpdate ? time(values.lastUpdate) : message('never')})));
	if (values.running) target.append(badge(message('An update is running'), 'warn'));
	if (operations[name] && !values.running) {
		const buttons = el('p');
		for (const [force, label] of [[false, 'Update now'], [true, 'Force update']]) {
			buttons.append(rowCommand({icon: 'refresh', label: message(label), command: name, descriptor: operations[name], values: {force}, api, signal,
				confirmation: force ? message('Download every rule file again, even when unchanged?') : '', done: () => saved(message('The rule update started. Reload this page in a minute.'))}));
		}
		target.append(buttons);
	}
	target.append(el('h2', message('Rule sources')), table([message('Source'), message('Last change'), message('Last check'), message('Files'), message('Result')],
		values.sources.map(s => [s.label, time(s.updated), time(s.checked), count(s.files), s.ok === null ? '' : s.ok ? badge(message('Up to date'), 'pass') : badge(s.error || message('Failed'), 'block')]),
		{empty: message('No rule sources are switched on. Turn one on under Advanced.')}));
	target.append(el('h2', message('Update log')));
	const log = el('pre');
	log.textContent = values.log.length ? values.log.join('\n') : message('The log is empty.');
	target.append(log);
}
