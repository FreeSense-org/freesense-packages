/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {message} from '/assets/shared/language.js';
import {recordList} from '/assets/shared/record-list.js';
import {editorDialog, multiselectField, rowCommand} from '/assets/shared/settings-form.js';
import {badge, el, iconButton, labeled} from '/assets/shared/ui.js';

const days = [['mon', 'Monday'], ['tue', 'Tuesday'], ['wed', 'Wednesday'], ['thu', 'Thursday'], ['fri', 'Friday'], ['sat', 'Saturday'], ['sun', 'Sunday']];
const filtering = {inherit: 'Use the global settings', on: 'Always filter', off: 'No filtering'};
const help = {
	ids: 'Up to 20 IP addresses, networks or host names, one per line.',
	filtering: '"Always filter" keeps the global safe browsing, parental control and SafeSearch settings. "No filtering" exempts these clients from every list.',
	blocked_services: 'With none selected and no schedule, the network-wide services apply.',
	schedule_tz: '"Local" uses the firewall time zone, or an IANA name such as Europe/Copenhagen. Use 24:00 for the end of the day.'
};

/** One row per weekday: switch, start and end time. Reads back "day|start|end" strings. */
function scheduleEditor(current) {
	return (values) => {
		const group = el('fieldset');
		const chosen = new Map((values ?? current ?? []).map(row => row.split('|')).map(([day, start, end]) => [day, [start, end]]));
		const rows = days.map(([day, name]) => {
			const line = el('div');
			const on = el('input'), start = el('input'), end = el('input');
			on.type = 'checkbox'; on.checked = chosen.has(day);
			start.type = 'time'; start.value = chosen.get(day)?.[0] ?? '16:00'; start.setAttribute('aria-label', message('{day} start', {day: message(name)}));
			end.type = 'text'; end.value = chosen.get(day)?.[1] ?? '20:00'; end.pattern = '([01]\\d|2[0-3]):[0-5]\\d|24:00'; end.size = 5;
			end.setAttribute('aria-label', message('{day} end', {day: message(name)}));
			labeled(line, message(name), on);
			line.append(start, end);
			group.append(line);
			return {day, on, start, end};
		});
		return {group, read: () => rows.filter(row => row.on.checked).map(row => row.day + '|' + row.start.value + '|' + row.end.value)};
	};
}

function idsEditor(values) {
	const group = el('div');
	const area = el('textarea');
	area.rows = 4; area.spellcheck = false; area.value = (values ?? []).join('\n');
	labeled(group, message('Clients'), area);
	return {group, read: () => area.value.split(/[\s,]+/).filter(Boolean)};
}

export function renderPage({target, detail, operations, settingsForm, saved, api, signal}) {
	const values = detail.values, p = 'package.threatshield-clients.';
	const save = p + 'profileSave', remove = p + 'profileDelete', services = p + 'servicesSave';
	const done = text => () => saved(message(text));
	const catalogue = values.services.map(s => [s.id, s.name + ' (' + message(s.group) + ')']);
	const names = new Map(values.services.map(s => [s.id, s.name]));
	function edit(profile) {
		const editor = editorDialog({host: target, signal}, body => {
			settingsForm(body, {operation: save, descriptor: {...operations[save], choiceLabels: {filtering}}, api, signal,
				title: profile ? message('Edit {name}', {name: profile.name}) : 'Add profile', submit: 'Save profile',
				values: {revision: values.revision, name: '', ids: [], filtering: 'inherit', blocked_services: [], schedule_enable: false, schedule_tz: 'Local',
					schedule_days: [], ...profile}, hidden: {index: () => profile?.index},
				sections: [{title: 'Profile', fields: ['name', 'ids', 'filtering']}, {title: 'Blocked services for this profile', fields: ['blocked_services']},
					{title: 'Unblock schedule', fields: ['schedule_enable', 'schedule_tz', 'schedule_days']}],
				fieldEditors: {byName: {ids: idsEditor, blocked_services: multiselectField(catalogue), schedule_days: scheduleEditor(profile?.schedule_days)}},
				saved: () => { editor.close(); done('Profile saved.')(); }});
		});
	}
	recordList(target, {rows: values.profiles, title: message('Client profiles'), headingIcon: 'users', search: message('Search profiles'), noun: message('profile'),
		nouns: message('profiles'), empty: message('No client profiles yet. Every client uses the global settings.'), signal,
		text: c => [c.name, c.ids.join(' ')].join(' '),
		footnote: message('Profiles override filtering and blocked services for matching clients. Use fixed addresses or host names.'),
		columns: [{title: message('Name'), cell: c => c.name, sort: true}, {title: message('Clients'), cell: c => c.ids.join(', ')},
			{title: message('Filtering'), cell: c => badge(c.filtering === 'on' ? 'Always' : c.filtering === 'off' ? 'Off' : 'Global', c.filtering === 'off' ? 'block' : 'neutral')},
			{title: message('Blocked services'), cell: c => c.blocked_services.length ? c.blocked_services.slice(0, 5).map(id => names.get(id) ?? id).join(', ')
				+ (c.blocked_services.length > 5 ? ' +' + (c.blocked_services.length - 5) : '') : message('Network-wide')},
			{title: message('Schedule'), cell: c => c.schedule_enable && c.schedule_days.length ? message('{count} days', {count: c.schedule_days.length}) : message('None')}],
		create: operations[save] && {label: message('Add profile'), open: () => edit(null)},
		actions: c => [
			...(operations[save] ? [iconButton('edit', message('Edit {name}', {name: c.name}), () => edit(c))] : []),
			...(operations[remove] ? [rowCommand({icon: 'delete', label: message('Delete {name}', {name: c.name}), command: remove, descriptor: operations[remove],
				values: {revision: values.revision, index: c.index}, confirmation: message('Delete profile {name}? Its clients fall back to the global settings.', {name: c.name}),
				api, signal, done: done('Profile deleted.'), danger: true})] : [])
		]});
	if (operations[services]) {
		settingsForm(target, {operation: services, descriptor: operations[services], api, signal, title: 'Blocked for the whole network', submit: 'Save',
			values, sections: [{title: 'Blocked services', fields: ['blocked_services']}, {title: 'Unblock schedule', fields: ['services_schedule_enable', 'services_schedule_tz', 'services_schedule_days']}],
			fieldEditors: {byName: {blocked_services: multiselectField(catalogue), services_schedule_days: scheduleEditor(values.services_schedule_days)}},
			saved: done('Blocked services saved.')});
	}
}
