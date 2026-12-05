/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {message} from '/assets/shared/language.js';
import {rowCommand} from '/assets/shared/settings-form.js';
import {badge, el, statTile} from '/assets/shared/ui.js';
import {table} from '/assets/shared/page-parts.js';
import {count, time} from './common.js';

export function renderPage({target, detail, operations, saved, api, signal}) {
	const values = detail.values, p = 'package.suricata.';
	const control = p + 'control', all = p + 'controlAll';
	const ok = text => () => saved(message(text));
	const tones = {running: 'pass', stopped: 'block', disabled: 'neutral', degraded: 'warn'};
	const states = {running: message('Running'), stopped: message('Stopped'), disabled: message('Disabled'), degraded: message('Partly running')};
	target.append(badge(states[values.state] ?? values.state, tones[values.state] ?? 'neutral'));
	if (!values.native) target.append(el('p', message('The Suricata engine runs only on the firewall itself.')));
	if (values.engine) target.append(el('p', message('Suricata {version}', {version: values.engine})));
	const tiles = el('div');
	tiles.append(statTile(message('Interfaces'), count(values.interfaces.length), {icon: 'interfaces'}), statTile(message('Rule categories'), count(values.categories), {icon: 'logs'}),
		statTile(message('Blocked hosts'), count(values.blocked), {icon: 'block', tone: values.blocked ? 'block' : 'neutral'}));
	target.append(tiles);
	if (!values.hook && values.blocking > 0) target.append(el('p', message('Blocking is on for an interface, but the firewall does not use the block list yet. Turn it on under Status > Suricata > Blocked hosts.')));
	target.append(el('h2', message('Interfaces')));
	const buttons = el('p');
	for (const [action, label] of [['start', 'Start all'], ['stop', 'Stop all']]) {
		if (!operations[all]) continue;
		buttons.append(rowCommand({icon: action === 'start' ? 'play' : 'stop', label: message(label), command: all, descriptor: operations[all], values: {action}, api, signal, done: ok('Suricata updated.')}));
	}
	target.append(buttons, table([message('Interface'), message('State'), message('Rules'), message('Blocking'), ''], values.interfaces.map(row => [
		row.descr || values.roleLabels[row.interface] || row.interface,
		badge(!row.enable ? message('Disabled') : row.running ? message('Running') : message('Stopped'), !row.enable ? 'neutral' : row.running ? 'pass' : 'block'),
		row.rules === null ? '' : count(row.rules), row.blocking ? message('On') : message('Off'),
		operations[control] && row.enable ? [row.running ? 'stop' : 'start'].map(action => rowCommand({icon: action === 'stop' ? 'stop' : 'play',
			label: action === 'stop' ? message('Stop {name}', {name: row.descr}) : message('Start {name}', {name: row.descr}), command: control, descriptor: operations[control],
			values: {uuid: row.uuid, action}, api, signal, done: ok('Suricata updated.')}))[0] : ''
	]), {empty: message('No interfaces yet. Add one under Interfaces.')}));
	target.append(el('h2', message('Rule sources')), table([message('Source'), message('Last update'), message('Result')], values.sources.map(s => [s.label, time(s.updated),
		s.ok === null ? '' : s.ok ? badge(message('Up to date'), 'pass') : badge(s.error || message('Failed'), 'block')]), {empty: message('No rule sources are switched on. Turn one on under Advanced.')}));
	target.append(el('p', message('Pass lists: {pass}, suppress lists: {suppress}, SID lists: {sid}', values.lists)));
}
