/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {message} from '/assets/shared/language.js';
import {recordList} from '/assets/shared/record-list.js';
import {rowCommand} from '/assets/shared/settings-form.js';
import {actionLink, badge, el, statTile} from '/assets/shared/ui.js';

export function renderPage({target, detail, operations, saved, api, signal}) {
	const values = detail.values, remove = 'package.crowdsec-decisions.delete';
	if (!values.running) {
		target.append(el('p', message('CrowdSec is not running, so no decisions can be shown.')));
	} else if (values.failed) {
		target.append(el('p', message('Could not read the CrowdSec decisions.')));
	}
	const origins = Object.keys(values.origins);
	const tiles = el('div');
	tiles.append(statTile(message('Active decisions'), values.total, {icon: 'block', tone: 'block'}), statTile(message('Scenarios'), values.scenarios, {icon: 'logs'}),
		statTile(message('Origins'), origins.length, {icon: 'filter'}));
	target.append(tiles);
	const link = origin => { const q = new URLSearchParams(location.search); origin === '' ? q.delete('origin') : q.set('origin', origin); return location.pathname + (q.size ? '?' + q : ''); };
	const filters = origins.length > 1 ? [...(values.origin === '' ? [] : [actionLink(message('All origins'), link(''), 'filter')]),
		...origins.filter(origin => origin !== values.origin).map(origin => actionLink(origin + ' (' + values.origins[origin] + ')', link(origin), 'filter'))] : [];
	if (values.truncated) target.append(el('p', message('Only the first 5,000 decisions are shown. Search or filter by origin to narrow the list.')));
	recordList(target, {rows: values.rows, title: message('Active decisions'), headingIcon: 'block', search: message('Search addresses, scenarios'), noun: message('decision'),
		nouns: message('decisions'), signal, buttons: filters, text: d => [d.value, d.scenario, d.origin, d.type].join(' '),
		empty: values.running ? message('No active decisions. Nothing is blocked by CrowdSec right now.') : message('No decisions while CrowdSec is not running.'),
		columns: [
			{title: message('Value'), cell: d => d.scope && d.scope.toLowerCase() !== 'ip' ? d.value + ' (' + d.scope + ')' : d.value, sort: true},
			{title: message('Action'), cell: d => badge(d.type === '' || d.type.toLowerCase() === 'ban' ? message('Ban') : d.type, d.type === '' || d.type.toLowerCase() === 'ban' ? 'block' : 'warn')},
			{title: message('Reason'), cell: d => d.scenario, sort: true},
			{title: message('Origin'), cell: d => d.origin, sort: true},
			{title: message('Expires in'), cell: d => d.duration}
		],
		actions: d => /^[0-9]{1,18}$/.test(d.id) && operations[remove] ? [rowCommand({icon: 'delete', label: message('Remove decision for {name}', {name: d.value}), command: remove,
			descriptor: operations[remove], values: {id: d.id}, confirmation: message('Remove the decision for {name}?', {name: d.value}), api, signal,
			done: () => saved(message('Decision removed. The address is unblocked within a minute.')), danger: true})] : []});
}
