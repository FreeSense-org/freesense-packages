/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {message} from '/assets/shared/language.js';
import {el} from '/assets/shared/ui.js';
import {time} from './common.js';

const groups = [
	{title: () => message('Rule sources'), keys: /^(enable_(vrt|etopen|etpro|gplv2|feodo|sslbl|extra)|.*(oinkcode|etprocode|_url)$|hide_deprecated|snort_|emerging|etpro)/},
	{title: () => message('Rule updates'), keys: /^(autoruleupdate|live_swap|update_)/},
	{title: () => message('Blocking'), keys: /^(rm_blocked|clearblocks|block_)/},
	{title: () => message('Package'), keys: /^(forcekeepsettings|maxmind|geoip|send_)/}
];

export function renderPage({target, detail, operations, settingsForm, saved, api, signal}) {
	const values = detail.values, name = 'package.suricata-advanced.save';
	if (!operations[name]) return;
	if (values.lastUpdate) target.append(el('p', message('Rules last updated: {time}', {time: time(values.lastUpdate)})));
	const fields = Object.keys(operations[name].fields).filter(field => field !== 'revision');
	const used = new Set();
	const sections = [];
	for (const group of groups) {
		const list = fields.filter(field => !used.has(field) && group.keys.test(field));
		list.forEach(field => used.add(field));
		if (list.length) sections.push({title: group.title(), fields: list});
	}
	const rest = fields.filter(field => !used.has(field));
	if (rest.length) sections.push({title: message('More settings'), fields: rest});
	settingsForm(target, {operation: name, descriptor: operations[name], values, title: 'Advanced settings', submit: 'Save', api, signal, sections, accordion: 'suricata-advanced',
		saved: () => saved(message('Suricata settings saved.'))});
}
