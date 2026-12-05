/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {el, hint, linkTabs, note} from '/assets/shared/ui.js';
import {message as translated} from '/assets/shared/language.js';

function tabs(active) {
	return linkTabs('Tailscale', [
		{title: 'Authentication', href: '/vpn/tailscale/authentication', current: active === 'tailscale-auth', icon: 'key'},
		{title: 'Settings', href: '/vpn/tailscale', current: active === 'tailscale', icon: 'sliders'},
		{title: 'Status', href: '/status/tailscale', current: active === 'tailscale-status', icon: 'table'},
	]);
}

/** The notice above the tabs of every page: not enabled, not running, not online, online. */
function banner(target, enabled, status) {
	if (!enabled) target.append(note(translated('Tailscale is not enabled.'), 'warning'));
	else if (!status) return;
	else if (!status.running) target.append(note(translated('Tailscale is not running.'), 'danger'));
	else if (!status.online) target.append(note(translated('Tailscale is not online. Refresh or check the Tailscale status page.'), 'warning'));
	else target.append(note(translated('Tailscale is online.'), 'success'));
	for (const line of status?.health ?? []) target.append(hint(line));
}

export function renderPage({target, detail, operations, api, signal, settingsForm, serviceToggle, facts, table, saved}) {
	const values = detail.values;
	const id = detail.id;
	target.append(tabs(id));
	if (id === 'tailscale-status') {
		banner(target, values.enabled, values.backend);
		for (const section of values.sections) {
			target.append(el('h2', translated(section.title)));
			target.append(el('pre', section.ok ? section.output : translated('Error executing command')));
		}
		target.append(el('h2', translated('Package Versions')),
			table(['Name', 'Version', 'Comment'], values.packages.map(row => [row.name, row.version, row.comment]), {empty: translated('No package information is available.')}));
		return;
	}
	banner(target, id === 'tailscale' ? values.enabled : values.enabled, values.status);
	const warning = translated('Changes to these settings may temporarily disrupt peer connections and access to Tailscale.');
	const apply = operations['package.' + id + '.apply'];
	if (id === 'tailscale') {
		const save = operations['package.tailscale.save'];
		if (save) {
			const form = settingsForm(target, {operation: 'package.tailscale.save', descriptor: save, values, title: 'Settings', submit: 'Save', api, signal,
				sections: [
					{title: 'Settings', fields: ['enabled', 'listenport', 'statedir', 'keepconfig'], help: warning},
					{title: 'DNS', fields: ['acceptdns']},
					{title: 'Routing', fields: ['exitnode', 'acceptroutes', 'routes'], help: 'Routes are aligned to their subnet start boundary before they are validated and saved.'},
				],
				saved: () => saved('Tailscale settings saved.')});
			serviceToggle(signal, {...form, field: 'enabled', name: 'Tailscale', enabled: values.enabled, running: values.status ? values.status.running : null, staged: true});
		} else {
			target.append(facts([['Enable', values.enabled ? translated('Yes') : translated('No')], ['Listen Port', values.listenport], ['State Directory', values.statedir],
				['Accept DNS', values.acceptdns ? translated('Yes') : translated('No')], ['Advertise Exit Node', values.exitnode ? translated('Yes') : translated('No')],
				['Accept Subnet Routes', values.acceptroutes ? translated('Yes') : translated('No')], ['Advertised Routes', values.routes.map(row => row.route).join(', ') || translated('None')]]));
		}
	} else {
		const save = operations['package.tailscale-auth.save'];
		if (save) settingsForm(target, {operation: 'package.tailscale-auth.save', descriptor: save, values: {...values, preauthkey: undefined}, title: 'Authentication', submit: 'Save', api, signal,
			sections: [{title: 'Authentication', fields: ['loginserver', 'preauthkey'],
				help: values.hasKey ? 'A pre-authentication key is saved. Leave the key empty to keep it. Use a non-reusable auth key and disable key expiry for trusted machines in the provider admin console.'
					: 'Use a non-reusable auth key and disable key expiry for trusted machines in the provider admin console.'}],
			saved: () => saved('Tailscale authentication saved.')});
		else target.append(facts([['Login Server', values.loginserver], ['Pre-authentication Key', values.hasKey ? translated('Saved') : translated('Not set')]]));
		const clean = operations['package.tailscale-auth.clean'];
		if (clean) settingsForm(target, {operation: 'package.tailscale-auth.clean', descriptor: clean, values, title: 'Logout and Clean', submit: 'Logout and Clean', danger: true, api, signal,
			sections: [{title: 'Logout and Clean', fields: [], help: 'Disconnect the local machine from the login server (if connected), expire the current login and flush the local state cache.'}],
			saved: () => saved('Tailscale was logged out and its state flushed.')});
	}
	target.append(hint(warning));
	if (apply) settingsForm(target, {operation: 'package.' + id + '.apply', descriptor: apply, values, title: 'Apply saved settings', submit: 'Apply', api, signal,
		saved: () => saved('Tailscale settings applied.')});
}
