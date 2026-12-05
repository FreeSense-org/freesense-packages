/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {message} from '/assets/shared/language.js';
import {recordList} from '/assets/shared/record-list.js';
import {rowCommand} from '/assets/shared/settings-form.js';
import {badge, el} from '/assets/shared/ui.js';
import {done, pageLinks, time} from './common.js';

export function renderPage({target, detail, operations, saved, api, signal}) {
	const values = detail.values, p = 'package.suricata-blocked.';
	const hook = p + 'hook', remove = p + 'remove', clear = p + 'clear';
	target.append(badge(values.hook ? message('The firewall blocks these hosts') : message('The firewall does not block these hosts yet'), values.hook ? 'block' : 'warn'));
	if (!values.registered) target.append(el('p', message('The packet filter hook of this package is not registered.')));
	if (operations[hook] && values.registered) {
		target.append(el('p', message('The firewall uses the block list only while this is on.')),
			rowCommand({icon: values.hook ? 'pause' : 'play', label: values.hook ? message('Stop blocking') : message('Start blocking'), command: hook, descriptor: operations[hook],
				values: {enable: !values.hook}, api, signal, done: () => saved(message('Saved. The firewall is loading the block list.'))}));
	}
	const buttons = [...pageLinks({...values, more: values.more})];
	if (operations[clear] && values.all > 0) {
		buttons.push(rowCommand({icon: 'delete', label: message('Unblock all'), command: clear, descriptor: operations[clear], values: {}, confirmation: operations[clear].confirmation,
			api, signal, done: done(saved, message('All hosts unblocked.')), danger: true}));
	}
	recordList(target, {rows: values.rows, title: message('Blocked hosts'), headingIcon: 'block', search: message('Search these entries'), noun: message('host'), nouns: message('hosts'),
		empty: message('No hosts are blocked.'), signal, buttons, text: r => [r.ip, r.msg, r.sid, r.interface].join(' '),
		columns: [{title: message('Host'), cell: r => r.ip, sort: true}, {title: message('Blocked at'), cell: r => time(r.time)}, {title: message('Rule'), cell: r => r.sid ? String(r.sid) : ''},
			{title: message('Message'), cell: r => r.msg}, {title: message('Interface'), cell: r => r.interface}],
		actions: r => operations[remove] ? [rowCommand({icon: 'delete', label: message('Unblock {name}', {name: r.ip}), command: remove, descriptor: operations[remove],
			values: {addresses: [r.ip]}, api, signal, done: done(saved, message('Host unblocked.'))})] : []});
}
