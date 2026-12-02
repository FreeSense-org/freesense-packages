/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {message} from '/assets/shared/language.js';
import {recordList} from '/assets/shared/record-list.js';
import {editorDialog, multiselectField, rowCommand} from '/assets/shared/settings-form.js';
import {badge, el, iconButton} from '/assets/shared/ui.js';

export function renderPage({target, detail, operations, settingsForm, saved, api, signal}) {
	const {nodes, groups, revision} = detail.values;
	const labels = new Map(nodes.map(node => [node.node, node.label]));
	const save = 'package.fleet-groups.save', remove = 'package.fleet-groups.delete';
	const savedGroup = () => saved(message('Fleet groups updated.'));
	function edit(group) {
		const editor = editorDialog({host: target, signal}, body => {
			const title = group ? message('Edit {name}', {name: group.name}) : message('Add group');
			settingsForm(body, {
				operation: save, descriptor: {...operations[save], choiceLabels: {color: {
					1: 'Blue', 2: 'Orange', 3: 'Teal', 4: 'Amber', 5: 'Pink', 6: 'Green', 7: 'Purple', 8: 'Red'
				}}}, api, signal, title, submit: message('Save group'),
				values: {revision, name: '', description: '', color: '1', members: [], ...group},
				hidden: {id: () => group?.id}, alwaysSubmit: ['description'],
				fieldEditors: {byName: {members: multiselectField([...labels])}},
				saved: () => { editor.close(); savedGroup(); }
			});
		});
	}
	const memberNames = group => group.members.map(node => labels.get(node)).filter(Boolean).join(', ');
	const groupName = group => {
		const item = badge(group.name);
		const dot = el('span', '● ');
		dot.style.color = 'var(--fs-series-' + group.color + ')';
		dot.setAttribute('aria-hidden', 'true');
		item.prepend(dot);
		return item;
	};
	const members = group => {
		if (!group.members.length) return '0';
		const details = el('details');
		const summary = el('summary', String(group.members.length));
		summary.setAttribute('aria-label', message('Show {count} firewalls in {name}', {count: group.members.length, name: group.name}));
		details.append(summary, el('p', memberNames(group)));
		return details;
	};
	recordList(target, {pageKey: 'page',
		rows: groups, headingIcon: 'network', title: message('Firewall groups'), search: message('Search groups'), noun: message('group'), nouns: message('groups'),
		empty: message('No firewall groups.'), signal, text: group => [group.name, group.description, memberNames(group)].join(' '),
		columns: [
			{title: message('Name'), cell: groupName},
			{title: message('Description'), cell: group => group.description},
			{title: message('Firewalls'), cell: members}
		],
		create: operations[save] && {label: message('Add group'), open: () => edit(null)},
		actions: (operations[save] || operations[remove]) && (group => [
			...(operations[save] ? [iconButton('edit', message('Edit {name}', {name: group.name}), () => edit(group))] : []),
			...(operations[remove] ? [rowCommand({
				icon: 'delete', label: message('Delete {name}', {name: group.name}), command: remove, descriptor: operations[remove],
				values: {revision, id: group.id}, confirmation: message('Delete group {name}?', {name: group.name}),
				api, signal, done: savedGroup, danger: true
			})] : [])
		])
	});
}
