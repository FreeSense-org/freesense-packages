/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {editorDialog, rowCommand} from '/assets/shared/settings-form.js';
import {el, iconButton, linkTabs, rowActions} from '/assets/shared/ui.js';
import {message as translated} from '/assets/shared/language.js';

const consent = [['allowManaged', 'Managed'], ['allowGlobal', 'Global'], ['allowDefault', 'Default route'], ['allowDNS', 'DNS']];

function tabs(active) {
	return linkTabs('ZeroTier', [
		{title: 'Networks', href: '/vpn/zerotier', current: active === 'zerotier', icon: 'sliders'},
		{title: 'Peers', href: '/status/zerotier-peers', current: active === 'zerotier-peers', icon: 'table'},
	]);
}

export function renderPage({target, detail, operations, api, signal, settingsForm, serviceToggle, facts, table, saved}) {
	target.append(tabs(detail.id));
	const values = detail.values;
	if (detail.id === 'zerotier-peers') {
		target.append(el('h2', translated('Peers') + ' (' + values.peers.length + ')'));
		if (!values.enabled) target.append(el('p', translated('ZeroTier is not enabled.')));
		else if (!values.available) target.append(el('p', translated('ZeroTier is not running.')));
		else target.append(table(['Address', 'Role', 'Latency', 'Paths'], values.peers.map(peer => [peer.address, peer.role,
			peer.latency === null ? '-' : peer.latency + ' ms', peer.paths.map(path => path.address + (path.preferred ? ' (' + translated('preferred') + ')' : '')).join(', ')]),
			{empty: translated('No peers.')}));
		return;
	}
	const save = operations['package.zerotier.save'];
	if (save) {
		const form = settingsForm(target, {operation: 'package.zerotier.save', descriptor: save, values, title: 'ZeroTier settings', submit: 'Save',
			sections: [{title: 'General', fields: ['enabled']}], api, signal, saved: () => saved('ZeroTier settings saved.')});
		serviceToggle(signal, {...form, field: 'enabled', name: 'ZeroTier', enabled: values.enabled, running: values.enabled ? values.available : false, staged: true});
	}
	target.append(el('h2', translated('Node')), facts([['Node ID', values.address || translated('Unavailable')],
		['Status', !values.enabled ? translated('Disabled') : values.online ? translated('Online') : translated('Offline')], ['Version', values.version || '-']]));
	const list = values.networks;
	const leave = operations['package.zerotier.leave'];
	const edit = operations['package.zerotier.consent'];
	const columns = ['Network', 'Status', 'Interface', 'Addresses', 'Routes', 'Route consent'];
	if (leave || edit) columns.push('Actions');
	target.append(el('h2', translated('Networks')), table(columns, list.map(network => {
		const row = [el('span', (network.name || translated('Unnamed')) + ' ' + network.id), network.status, network.device,
			network.addresses.join(', '), network.routes.join(', '),
			consent.filter(([key]) => network[key]).map(([, label]) => translated(label)).join(', ') || translated('None')];
		if (leave || edit) {
			const actions = rowActions();
			if (edit) actions.append(iconButton('edit', translated('Change route consent of {name}', {name: network.id}), () => editorDialog({host: target, signal}, panel =>
				settingsForm(panel, {operation: 'package.zerotier.consent', descriptor: edit, hidden: {network: () => network.id}, alwaysSubmit: consent.map(([key]) => key),
					values: network, title: translated('Route consent') + ' ' + network.id, submit: 'Apply consent', api, signal, saved: () => saved('Route consent applied.')}))));
			if (leave) actions.append(rowCommand({icon: 'delete', label: translated('Leave network {name}', {name: network.id}), command: 'package.zerotier.leave', descriptor: leave,
				values: {network: network.id}, confirmation: translated('Leave this ZeroTier network?'), api, signal, danger: true, done: () => saved('Network left.')}));
			row.push(actions);
		}
		return row;
	}), {empty: translated('This node has not joined a network.')}));
	const join = operations['package.zerotier.join'];
	if (join) {
		settingsForm(target, {operation: 'package.zerotier.join', descriptor: join, values: {network: ''}, title: 'Join network', submit: 'Join', api, signal,
			sections: [{title: 'Join network', fields: ['network'], help: 'Managed routes, global routes, default routes and DNS stay disabled until you accept them for the network.'}],
			saved: () => saved('Network joined.')});
	}
	const apply = operations['package.zerotier.apply'];
	if (apply) settingsForm(target, {operation: 'package.zerotier.apply', descriptor: apply, values, title: 'Apply saved settings', submit: 'Apply', api, signal,
		saved: () => saved('ZeroTier settings applied.')});
}
