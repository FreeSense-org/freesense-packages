/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {addButton, toolbar, toolbarFill, emptyState} from '/assets/shared/ui.js';
import {linkTabs} from '/assets/shared/settings-form.js';
import {registerForm} from '/assets/shared/commands.js';
import {message as translated} from '/assets/shared/language.js';

const tabs = new Map([['wireguard', 'Tunnels'], ['wireguard-peers', 'Peers'],
	['wireguard-settings', 'Settings'], ['wireguard-status', 'Status']]);

function element(tag, text, className) {
	const node = document.createElement(tag);
	if (text !== undefined) node.textContent = text;
	if (className) node.className = className;
	return node;
}

function button(label, clicked) {
	const item = element('button', label, 'secondary');
	item.type = 'button';
	item.addEventListener('click', clicked);
	return item;
}

function section(target, heading) {
	const node = element('section');
	node.append(element('h2', heading));
	target.append(node);
	return node;
}

// Immutable IDs stay in each revisioned AJAX submission and out of the editable controls.
function form(context, parent, name, values, title, fields, fixed = []) {
	const operation = 'package.' + context.detail.id + '.' + name;
	const descriptor = context.operations[operation];
	if (!descriptor) return;
	context.settingsForm(parent, {operation, descriptor: {...descriptor, fields: fields ?? descriptor.fields},
		values, title, submit: descriptor.label, api: context.api, signal: context.signal, alwaysSubmit: ['enabled', 'dynamic', 'trackSystem'],
		saved: () => context.saved(name === 'apply' ? 'Saved settings applied.' : 'Changes saved.')});
	for (const key of fixed) {
		const control = parent.lastElementChild.querySelector('input[name="' + key + '"]');
		control.readOnly = true;
		control.closest('[data-field]').hidden = true;
	}
}

function endpoint(peer) {
	if (peer.dynamic) return 'Dynamic';
	return (peer.endpoint.includes(':') ? '[' + peer.endpoint + ']' : peer.endpoint) + ':' + peer.endpointPort;
}

function peerState(peer, tunnel) {
	return peer.enabled ? (tunnel.enabled ? 'Enabled' : 'Inactive') : 'Disabled';
}

function peerToggle(context, spec, revision, peer) {
	const command = 'package.wireguard-peers.setPeerEnabled';
	const form = element('form');
	const submit = element('button', (peer.enabled ? 'Disable ' : 'Enable ') + peer.description, 'secondary');
	submit.type = 'submit';
	const error = element('p');
	error.dataset.formError = '';
	error.setAttribute('role', 'alert');
	form.append(submit, error);
	registerForm(form, {descriptor: spec, signal: context.signal,
		computed: {revision: () => revision, id: () => peer.id, enabled: () => !peer.enabled},
		async execute(body) {
			await context.api.request(spec.path, {method: spec.method, command, body, signal: context.signal});
			if (!context.signal.aborted) await context.saved('Changes saved. Apply the settings to update the running tunnel.');
		}});
	return form;
}

function tunnels(context, values) {
	const {target, table} = context;
	const {tunnel, availableRoles} = values;
	const list = section(target, 'WireGuard tunnels');
	if (tunnel) {
		list.append(table(['Status', 'Tunnel', 'Description', 'Interface', 'Addresses', 'Listen port', 'Public key'],
			[[tunnel.enabled ? 'Enabled' : 'Disabled', tunnel.device, tunnel.description, tunnel.role.toUpperCase(),
				[tunnel.address, tunnel.additionalAddress].filter(Boolean).join(', '), tunnel.listenPort, element('code', tunnel.publicKey, 'value')]]));
		if (values.peers.length) {
			const peers = element('details');
			peers.open = true;
			peers.append(element('summary', 'Peers (' + values.peers.length + ')'), table(['Peer', 'Status', 'Allowed IPs', 'Endpoint'],
				values.peers.map(peer => [peer.description, peerState(peer, tunnel), peer.allowedIps.join(', '), endpoint(peer)])));
			list.append(peers);
		}
	}
	const spec = context.operations['package.wireguard.tunnel'];
	if (!spec) {
		if (!tunnel) list.append(emptyState(translated('No tunnel configured.')));
		return;
	}
	if (!availableRoles.length && !tunnel) {
		list.append(emptyState(translated('No tunnel configured.'), 'Assign tun_wg0 to an enabled OPT interface to configure this tunnel.'));
		return;
	}
	const roles = [...availableRoles];
	if (tunnel && !roles.includes(tunnel.role)) {
		roles.push(tunnel.role);
		list.append(element('p', 'The saved assignment is unavailable. Disable this tunnel or select its current OPT assignment.', 'quiet'));
	}
	const fields = {...spec.fields, role: {type: 'enum', label: spec.fields.role.label, required: true, choices: roles}};
	if (tunnel?.additionalAddress) fields.clearAdditional = {...fields.clearAdditional, required: true};
	else delete fields.clearAdditional;
	const editor = element('div');
	const label = tunnel ? 'Edit tunnel' : 'Add tunnel';
	const open = () => {
		editor.replaceChildren();
		form(context, editor, 'tunnel', {revision: values.revision, enabled: false, listenPort: 51820,
			role: availableRoles.length === 1 ? availableRoles[0] : '', ...tunnel}, label, fields);
		editor.append(button(translated('Cancel'), () => editor.replaceChildren()));
		editor.querySelector('input[name="description"]').focus();
	};
	if (tunnel) list.append(button(label, open));
	else list.append(toolbar(toolbarFill(), addButton(label, open)), emptyState(translated('No tunnel configured.'), undefined, addButton(label, open, 'secondary')));
	target.append(editor);
}

function peers(context, values) {
	const {target, table, operations} = context;
	const {tunnel, peers, revision} = values;
	const list = section(target, 'Peers');
	const editor = element('div');
	const spec = operations['package.wireguard-peers.peer'];
	const toggle = operations['package.wireguard-peers.setPeerEnabled'];
	const removable = operations['package.wireguard-peers.removePeer'];
	const edit = peer => {
		editor.replaceChildren();
		const fields = {...spec.fields};
		if (peer) fields.id = {...fields.id, required: true};
		else delete fields.id;
		if (peer?.hasPresharedKey) fields.clearPreshared = {...fields.clearPreshared, required: true};
		else delete fields.clearPreshared;
		form(context, editor, 'peer', {revision, enabled: true, dynamic: peer ? (peer.dynamic ?? false) : true, endpointPort: 51820, keepalive: 0, allowedIps: [''], ...peer},
			peer ? 'Edit peer' : 'Add peer', fields, peer ? ['id'] : []);
		editor.append(
			element(
			'p',
			'For a routed site, add its network and the peer’s connected address for that family. Approve a System static route through that peer and a firewall rule from the site to a LAN service on the assigned OPT interface.'));
		if (removable && peer) form(context, editor, 'removePeer', {revision, id: peer.id}, 'Remove peer', undefined, ['id']);
		editor.append(button(translated('Cancel'), () => editor.replaceChildren()));
		editor.querySelector('input[name="description"]').focus();
	};
	const headings = ['Description', 'Status', 'Public key', 'Endpoint', 'Allowed IPs', 'Keepalive (seconds)', 'Preshared key'];
	if (spec) headings.push('Actions');
	const canAdd = tunnel && spec && peers.length < 32;
	const add = kind => addButton(translated('Add peer'), () => edit(null), kind);
	if (canAdd) list.append(toolbar(toolbarFill(), add()));
	if (peers.length) list.append(table(headings, peers.map(peer => {
		const row = [peer.description, peerState(peer, tunnel), element('code', peer.publicKey), endpoint(peer),
			peer.allowedIps.join(', '), peer.keepalive, peer.hasPresharedKey ? 'Configured' : 'None'];
		if (spec) {
			const actions = element('div');
			actions.append(button(translated('Edit ') + peer.description, () => edit(peer)));
			if (toggle) actions.append(peerToggle(context, toggle, revision, peer));
			row.push(actions);
		}
		return row;
	})));
	else list.append(emptyState(tunnel ? 'No peers configured.' : 'Save a tunnel before adding peers.', undefined, canAdd ? add('secondary') : undefined));
	target.append(editor);
}

function settings(context, values) {
	const {target} = context;
	if (!values.tunnel) {
		target.append(element('p', 'Save a tunnel to apply settings or replace its identity.', 'quiet'));
		return;
	}
	const identity = section(target, 'Tunnel public key');
	identity.append(element('code', values.tunnel.publicKey));
	form(context, target, 'resolution', {revision: values.revision, trackSystem: values.tunnel.trackSystem ?? false,
		resolveInterval: values.tunnel.resolveInterval ?? 300}, 'Endpoint hostname resolution');
	if (values.tunnel.trackSystem) target.append(element('p', 'Following the System alias resolver interval of ' + values.effectiveResolveInterval + ' seconds.'));
	target.append(element('p', 'Apply checks hostnames immediately. The minute timer refreshes confirmed peers after the interval elapses. Set 0 for manual checks.'));
	form(context, target, 'apply', {revision: values.revision}, 'Apply configuration');
	form(context, target, 'rotate', {revision: values.revision, publicKey: values.tunnel.publicKey},
		'Replace tunnel identity', undefined, ['publicKey']);
}

function status(context, values) {
	const {target, facts, table} = context;
	const state = values.available ? (values.running ? 'Running' : 'Stopped') : 'Unavailable';
	target.append(facts([['Service', state], ...(values.running ?
		[['Interface', values.interface], ['Listen port', values.listenPort], ['Peers', values.peers.length]] : [])]));
	if (values.resolution?.length) {
		const dns = section(target, 'Endpoint hostname resolution');
		dns.append(table(['Peer', 'Hostname', 'DNS answers', 'Approved address', 'Resolution', 'Last check (UTC)'],
			values.resolution.map(row => [row.description, row.name, row.answers?.join(', ') || 'None', row.address ?? 'None', row.state,
				new Date(row.checkedAt * 1000).toISOString().slice(0, 19).replace('T', ' ')])));
	}
	if (!values.running) return;
	const identity = section(target, 'Tunnel public key');
	identity.append(element('code', values.publicKey));
	const list = section(target, 'Peer status');
	if (!values.peers.length) {
		list.append(element('p', 'No active peers.', 'quiet'));
		return;
	}
	list.append(table(['Public key', 'Endpoint', 'Allowed IPs', 'Keepalive (seconds)', 'Last handshake (UTC)',
		'Received (bytes)', 'Sent (bytes)'], values.peers.map(peer => [element('code', peer.publicKey),
		peer.endpoint ?? 'Unknown', peer.allowed.join(', '), peer.keepalive,
		peer.lastHandshake ? new Date(peer.lastHandshake * 1000).toISOString().replace('T', ' ').slice(0, 19) : 'Never',
		peer.received, peer.sent])));
}

export function renderPage(context) {
	const {target, detail, pages} = context;
	const glyphs = {wireguard: 'vpn', 'wireguard-peers': 'users', 'wireguard-settings': 'sliders', 'wireguard-status': 'status'};
	target.append(linkTabs('WireGuard', [...tabs].flatMap(([id, title]) => {
		const page = pages.find(page => page.id === id);
		return page ? [{title, href: page.path, current: id === detail.id, icon: glyphs[id]}] : [];
	})));
	const render = {wireguard: tunnels, 'wireguard-peers': peers, 'wireguard-settings': settings, 'wireguard-status': status}[detail.id];
	render(context, detail.values);
}
