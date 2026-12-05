/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {message} from '/assets/shared/language.js';
import {recordList} from '/assets/shared/record-list.js';
import {rowCommand} from '/assets/shared/settings-form.js';
import {badge, el} from '/assets/shared/ui.js';
import {done, interfaceLinks, pageLinks, time} from './common.js';

export function renderPage({target, detail, operations, saved, api, signal}) {
	const values = detail.values, p = 'package.suricata-alerts.';
	const block = p + 'block', clear = p + 'clear', disable = p + 'disable', suppress = p + 'suppress';
	if (values.interfaces.length === 0) {
		target.append(el('p', message('Add an interface first.')));
		return;
	}
	const nav = interfaceLinks(values);
	if (nav) target.append(nav);
	const current = values.interfaces.find(i => i.uuid === values.uuid);
	if (current && !current.eve) target.append(el('p', message('Alerts are read from the EVE JSON log. Turn on the EVE JSON log with alerts, in the regular file format, in the interface settings.')));
	const buttons = [...pageLinks(values)];
	if (operations[clear] && values.uuid) {
		buttons.push(rowCommand({icon: 'delete', label: message('Clear alerts'), command: clear, descriptor: operations[clear], values: {uuid: values.uuid},
			confirmation: operations[clear].confirmation, api, signal, done: done(saved, message('Alerts cleared.')), danger: true}));
	}
	const act = (command, icon, label, name, fields, confirmation) => rowCommand({icon, label, command, descriptor: operations[command], values: fields, confirmation, api, signal,
		done: done(saved, name), danger: command === block});
	recordList(target, {rows: values.alerts, title: message('Alert log'), headingIcon: 'logs', search: message('Search these entries'), noun: message('Suricata alert'), nouns: message('Suricata alerts'),
		empty: message('No alerts.'), signal, buttons, text: a => [a.msg, a.src, a.dst, a.sid, a.category].join(' '),
		columns: [{title: message('Time'), cell: a => time(a.time)}, {title: message('Severity'), cell: a => String(a.severity)}, {title: message('Rule category'), cell: a => a.category},
			{title: message('Protocol'), cell: a => a.proto}, {title: message('Source'), cell: a => a.src + (a.sport ? ':' + a.sport : '') + (a.srcBlocked ? ' ' : '')},
			{title: message('Destination'), cell: a => a.dst + (a.dport ? ':' + a.dport : '')}, {title: message('Rule'), cell: a => a.gid + ':' + a.sid},
			{title: message('Message'), cell: a => a.msg}, {title: message('Action'), cell: a => a.action && a.action !== 'allowed' ? badge(a.action, 'block') : ''}],
		actions: a => [
			...(operations[block] && values.hook ? [a.srcBlocked ? badge(message('Blocked'), 'block') : act(block, 'block', message('Block host {name}', {name: a.src}), message('Host blocked.'),
				{uuid: values.uuid, ip: a.src, sid: a.sid, msg: a.msg}, message('Block {name}?', {name: a.src}))] : []),
			...(operations[suppress] ? [act(suppress, 'pause', message('Suppress {name}', {name: a.sid}), message('Rule suppressed.'), {revision: values.revision, uuid: values.uuid, gid: a.gid, sid: a.sid, track: 'none', ip: ''})] : []),
			...(operations[disable] && !a.disabled ? [act(disable, 'stop', message('Switch off {name}', {name: a.sid}), message('Rule turned off.'), {revision: values.revision, uuid: values.uuid, key: a.key})] : [])
		]});
}
