/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {message} from '/assets/shared/language.js';
import {recordList} from '/assets/shared/record-list.js';
import {rowCommand} from '/assets/shared/settings-form.js';
import {actionLink, badge, el} from '/assets/shared/ui.js';
import {count, done, interfaceLinks, link, pageLinks} from './common.js';

export function renderPage({target, detail, operations, saved, api, signal}) {
	const values = detail.values, p = 'package.suricata-rules.';
	const set = p + 'set', bulk = p + 'bulk';
	if (values.interfaces.length === 0) {
		target.append(el('p', message('Add an interface first.')));
		return;
	}
	const nav = interfaceLinks(values);
	if (nav) target.append(nav);
	const categories = el('p');
	for (const c of values.categories.filter(item => item.active)) {
		categories.append(c.name === values.category ? el('strong', c.name) : actionLink(c.name, link({category: c.name, page: null}), 'rules'), ' ');
	}
	target.append(el('h2', values.category || message('Rules')), categories);
	if (values.categories.every(c => !c.active)) target.append(el('p', message('This interface uses no rule categories yet. Choose some under Categories.')));
	target.append(el('p', message('{enabled} rules on, {disabled} rules off in this category', values.counts)));
	const filters = el('p');
	for (const [state, label] of [['all', 'All'], ['enabled', 'On'], ['disabled', 'Off']]) {
		filters.append(state === values.state ? el('strong', message(label)) : actionLink(message(label), link({state, page: null}), 'filter'), ' ');
	}
	const actions = [];
	if (operations[bulk]) {
		for (const [action, label] of [['on', 'Turn all on'], ['off', 'Turn all off'], ['reset', 'Reset all']]) {
			actions.push(rowCommand({icon: action === 'off' ? 'pause' : action === 'on' ? 'play' : 'reset', label: message(label), command: bulk, descriptor: operations[bulk],
				values: {revision: values.revision, uuid: values.uuid, category: values.category, action}, confirmation: message('Change every rule of this category?'), api, signal, done: done(saved, message('Rules saved and applied.'))}));
		}
	}
	const change = (r, state, action) => rowCommand({icon: state === 'off' ? 'pause' : state === 'on' ? 'play' : action === 'drop' ? 'block' : 'reset',
		label: state === 'off' ? message('Switch off {name}', {name: r.sid}) : state === 'on' ? message('Switch on {name}', {name: r.sid}) : action === 'drop' ? message('Drop {name}', {name: r.sid}) : message('Reset {name}', {name: r.sid}),
		command: set, descriptor: operations[set], values: {revision: values.revision, uuid: values.uuid, key: r.key, state, action}, api, signal, done: done(saved, message('Rule saved and applied.'))});
	target.append(filters);
	recordList(target, {rows: values.rules, title: message('Rules'), headingIcon: 'logs', search: message('Search these entries'), noun: message('rule'), nouns: message('rules'),
		empty: message('No matching rules.'), signal, buttons: [...actions, ...pageLinks(values)], text: r => [r.msg, r.sid, r.classtype].join(' '),
		columns: [{title: message('State'), cell: r => badge(r.disabled ? message('Off') : message('On'), r.disabled ? 'neutral' : 'pass')},
			{title: message('Action'), cell: r => r.action}, {title: message('SID'), cell: r => r.gid + ':' + r.sid}, {title: message('Class'), cell: r => r.classtype},
			{title: message('Message'), cell: r => r.msg}, {title: message('Changed'), cell: r => r.override.state === 'default' && r.override.action === 'default' ? '' : count(1)}],
		actions: r => operations[set] ? [change(r, r.disabled ? 'on' : 'off', 'default'), change(r, 'default', r.action === 'drop' ? 'alert' : 'drop'), change(r, 'default', 'default')] : []});
}
