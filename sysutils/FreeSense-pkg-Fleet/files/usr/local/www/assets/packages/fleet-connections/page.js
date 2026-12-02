/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {message} from '/assets/shared/language.js';
import {recordList} from '/assets/shared/record-list.js';
import {editorDialog, withHelp} from '/assets/shared/settings-form.js';
import {actionLink, badge, el, iconButton} from '/assets/shared/ui.js';

export function renderPage({target, detail, operations, settingsForm, saved, api, signal}) {
	const command = 'package.fleet-connections.save';
	const methods = {wireguard: 'WireGuard overlay', cloudflare: 'Cloudflare Access TCP', direct: 'Direct TLS', tailscale: 'Tailscale'};
	function edit(node) {
		const descriptor = withHelp({...operations[command], choiceLabels: {method: methods, fallback: {none:'None',wireguard:'WireGuard overlay'}}}, {
			fallback: 'If the primary path is unreachable, use the enrolled WireGuard overlay.',
			address: 'Enter the IPv4 address of the matching Fleet listener on the enrolled firewall.',
			port: 'Use the port of the local Access TCP listener that forwards to this firewall.'
		});
		const editor = editorDialog({host: target, signal}, body => {
			settingsForm(body, {
				operation: command, descriptor, api, signal, title: message('Connection for {name}', {name: node.label}),
				submit: message('Save connection'), hidden: {node: () => node.node},
				values: {revision: node.revision, method: node.method, fallback: node.fallback ?? 'none', ...(node.address ? {address: node.address} : {}), ...(node.port === null ? {} : {port: node.port})},
				saved: () => { editor.close(); saved(message('Fleet connection setting saved.')); }
			});
		});
	}
	const query = new URLSearchParams(location.search);
	const fallbackOnly = query.get('show') === 'fallback';
	if (fallbackOnly) query.delete('show'); else query.set('show','fallback');
	query.delete('page');
	const filter = actionLink(message(fallbackOnly ? 'All connections' : 'Last poll used fallback'),location.pathname+(query.size ? '?'+query : ''),'network');
	recordList(target, {pageKey: 'page',
		buttons: [filter], rows: detail.values.nodes.filter(node => !fallbackOnly || node.lastFallback), headingIcon: 'network', title: message('Management connections'), search: message('Search firewalls'),
		noun: message('firewall'), nouns: message('firewalls'), empty: message('No enrolled firewalls.'), signal,
		text: node => [node.label, node.hostname, node.authority, message(methods[node.method]), node.address, node.port].join(' '),
		columns: [
			{title: message('Firewall'), cell: node => {
				const label = el('span', node.label);
				if (node.hostname && node.hostname !== node.label) label.append(el('br'), el('small', node.hostname));
				return label;
			}},
			{title: message('Callback address'), cell: node => node.authority},
			{title: message('Configured method'), cell: node => {
				const label = el('span',message(methods[node.method]));
				if (node.fallback === 'wireguard') label.append(el('br'),el('small',message('Fallback: WireGuard')));
				return label;
			}},
			{title: message('Last verified path'), cell: node => methods[node.lastPath] ? badge(node.lastFallback ? message('{method} (fallback)',{method:message(methods[node.lastPath])}) : message(methods[node.lastPath]), node.lastFallback ? 'warn' : 'info') : '—'},
			{title: message('Last seen'), cell: node => node.lastSeen ? new Date(node.lastSeen * 1000).toLocaleString(document.documentElement.lang) : '—'},
			{title: message('Endpoint'), cell: node => node.address ? node.address + ':8444' : node.port ? '127.0.0.1:' + node.port : node.authority}
		],
		actions: operations[command] && (node => [iconButton('edit', message('Edit {name}', {name: node.label}), () => edit(node))])
	});
}
