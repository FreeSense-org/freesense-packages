/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {message} from '/assets/shared/language.js';
import {recordList} from '/assets/shared/record-list.js';
import {rowCommand} from '/assets/shared/settings-form.js';
import {actionLink, badge, el, statTile} from '/assets/shared/ui.js';
import {table} from '/assets/shared/page-parts.js';

const tones = {blocked: 'block', allowed: 'pass', rewritten: 'info', processed: 'neutral'};
const filters = {all: 'All results', blocked: 'Blocked', allowed: 'Allowed', processed: 'Processed'};
const states = {running: 'Running', paused: 'Paused', stopped: 'Stopped', disabled: 'Disabled', unavailable: 'Unavailable'};

function count(value) {
	return new Intl.NumberFormat(document.documentElement.lang).format(value);
}

export function renderPage({target, detail, operations, saved, api, signal}) {
	const values = detail.values, p = 'package.threatshield-status.';
	const allow = p + 'allowDomain', block = p + 'blockDomain', clearLog = p + 'clearLog', clearStats = p + 'clearStats';
	const done = text => () => saved(message(text));
	const summary = values.summary;
	target.append(badge(states[values.status.state] ?? 'Unavailable', values.status.running ? 'pass' : 'neutral'));
	if (values.problem) target.append(el('p', values.problem));
	if (!values.enable) target.append(el('p', message('Threat Shield is off. Turn it on under Services > Threat Shield.')));
	if (summary) {
		const tiles = el('div');
		tiles.append(statTile(message('DNS queries'), count(summary.queries), {icon: 'dns'}), statTile(message('Blocked'), count(summary.blocked), {icon: 'block', tone: 'block'}),
			statTile(message('Blocked share'), summary.percent + '%', {icon: 'gauge'}), statTile(message('Average answer time'), summary.averageMs + ' ms', {icon: 'timing'}),
			statTile(message('Safe browsing'), count(summary.safebrowsing), {icon: 'warning', tone: 'warn'}),
			statTile(message('Parental control'), count(summary.parental), {icon: 'users'}));
		target.append(tiles);
		for (const [title, rows] of [['Top queried domains', summary.topQueried], ['Top blocked domains', summary.topBlocked], ['Top clients', summary.topClients]]) {
			target.append(el('h2', message(title)), table(['Name', 'Queries'], rows.map(row => [row.name, count(row.count)]), {numeric: [1], empty: message('Nothing recorded yet.')}));
		}
	}
	target.append(el('h2', message('Block lists')), el('p', message('{enabled} lists on, {failing} failing, {rules} rules in total.', values.lists)),
		el('p', values.lists.lastUpdate ? message('Last update: {time}', {time: new Date(values.lists.lastUpdate * 1000).toLocaleString(document.documentElement.lang)}) : message('The lists have not been downloaded yet.')));
	if (!values.querylog_enabled) {
		target.append(el('p', message('The query log is off. Turn it on under Services > Threat Shield > Query log.')));
	} else if (values.status.running) {
		const query = new URLSearchParams(location.search);
		const link = status => { const q = new URLSearchParams(query); q.set('status', status); q.delete('page'); return location.pathname + '?' + q; };
		const current = query.get('status') ?? 'all';
		const nav = Object.keys(filters).filter(key => key !== current).map(key => actionLink(message(filters[key]), link(key), 'filter'));
		const paging = [];
		if (values.page > 1) { const q = new URLSearchParams(query); q.set('page', String(values.page - 1)); paging.push(actionLink(message('Newer'), location.pathname + '?' + q, 'back')); }
		if (values.log.more) { const q = new URLSearchParams(query); q.set('page', String(values.page + 1)); paging.push(actionLink(message('Older'), location.pathname + '?' + q, 'next')); }
		const clear = operations[clearLog] ? [rowCommand({icon: 'delete', label: message('Clear query log'), command: clearLog, descriptor: operations[clearLog], values: {},
			confirmation: operations[clearLog].confirmation, api, signal, done: done('Query log cleared.'), danger: true})] : [];
		const reset = operations[clearStats] ? [rowCommand({icon: 'reset', label: message('Clear statistics'), command: clearStats, descriptor: operations[clearStats], values: {},
			confirmation: operations[clearStats].confirmation, api, signal, done: done('Statistics cleared.'), danger: true})] : [];
		const allowed = new Set(values.allowed);
		recordList(target, {rows: values.log.rows, title: message('Query log') + ' (' + message(filters[current]) + ')', headingIcon: 'logs', search: message('Search this page'), noun: message('query'),
			nouns: message('queries'), empty: message('No matching queries.'), signal, buttons: [...nav, ...paging, ...clear, ...reset], text: r => [r.domain, r.client, r.upstream].join(' '),
			columns: [{title: message('Time'), cell: r => new Date(r.time).toLocaleString(document.documentElement.lang)}, {title: message('Domain'), cell: r => r.domain},
				{title: message('Type'), cell: r => r.type}, {title: message('Client'), cell: r => r.client},
				{title: message('Result'), cell: r => badge(message(r.status[0].toUpperCase() + r.status.slice(1)), tones[r.status] ?? 'neutral')},
				{title: message('Upstream'), cell: r => r.upstream || (r.cached ? message('Cache') : '')}, {title: message('Time taken'), cell: r => r.elapsedMs + ' ms'}],
			actions: r => [
				...(operations[allow] && r.status === 'blocked' && !allowed.has(r.domain) ? [rowCommand({icon: 'pass', label: message('Allow {name}', {name: r.domain}), command: allow,
					descriptor: operations[allow], values: {revision: values.revision, domain: r.domain}, api, signal, done: done('Domain allowed.')})] : []),
				...(operations[block] && r.status !== 'blocked' ? [rowCommand({icon: 'block', label: message('Block {name}', {name: r.domain}), command: block,
					descriptor: operations[block], values: {revision: values.revision, domain: r.domain}, confirmation: message('Block {name} and its subdomains?', {name: r.domain}),
					api, signal, done: done('Domain blocked.'), danger: true})] : [])
			]});
	}
}
