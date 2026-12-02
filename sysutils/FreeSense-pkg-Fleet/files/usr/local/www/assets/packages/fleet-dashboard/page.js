/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {actionLink, badge, button, card, choices, el, emptyState, labeled, pager, statTile, style, toolbar} from '/assets/shared/ui.js';
import {recordList} from '/assets/shared/record-list.js';
import {facts} from '/assets/shared/page-parts.js';
import {icon} from '/assets/shared/icons.js';
import {message} from '/assets/shared/language.js';

const states = [
	['Online', 'pass', 'check'],
	['Unreachable', 'block', 'firewall'],
	['Status stale', 'warn', 'status'],
	['Transport pending', 'neutral', 'exchange']
];
const timestamp = seconds => seconds > 0 ? new Date(seconds * 1000).toLocaleString(document.documentElement.lang) : message('Never');

function pulse(node, current) {
	const strip = el('div');
	strip.dataset.fsProbeHistory = '';
	let online = 0, offline = 0;
	for (let bucket = current - 47; bucket <= current; bucket++) {
		const value = node.pulse?.[bucket];
		const segment = el('span');
		segment.dataset.fsResult = value === true ? 'pass' : value === false ? 'block' : 'unknown';
		segment.title = timestamp(bucket * 1800) + ' · ' + message(value === true ? 'Online' : value === false ? 'Unreachable' : 'No observation');
		if (value === true) online++;
		if (value === false) offline++;
		strip.append(segment);
	}
	strip.setAttribute('role', 'img');
	strip.setAttribute('aria-label', [message('Online') + ' ' + online, message('Unreachable') + ' ' + offline,
		message('No observation') + ' ' + (48 - online - offline)].join(', '));
	return strip;
}

const methods = {wireguard:'WireGuard', cloudflare:'Cloudflare Tunnel', direct:'Direct TLS', tailscale:'Tailscale'};

// Availability of the whole fleet over the last 24 hours, from the per-firewall polling record the controller keeps: one segment per half
// hour (green: every observed firewall answered, red: at least one did not, gray: nothing observed). Nothing here is estimated.
function fleetPulse(nodes, current) {
	const strip = el('div');
	strip.dataset.fsProbeHistory = '';
	let observed = 0, answered = 0, outages = 0;
	for (let bucket = current - 47; bucket <= current; bucket++) {
		const values = nodes.map(node => node.pulse?.[bucket]).filter(value => value === true || value === false);
		observed += values.length;
		answered += values.filter(Boolean).length;
		const down = values.some(value => value === false);
		if (down) outages++;
		const segment = el('span');
		segment.dataset.fsResult = !values.length ? 'unknown' : down ? 'block' : 'pass';
		segment.title = timestamp(bucket * 1800) + ' · ' + message(!values.length ? 'No observation' : down ? 'Unreachable' : 'Online');
		strip.append(segment);
	}
	const percent = observed ? Math.round(answered * 1000 / observed) / 10 : null;
	strip.setAttribute('role', 'img');
	strip.setAttribute('aria-label', percent === null ? message('No observation') : message('{percent} % available, {outages} outages', {percent, outages}));
	const labels = el('div');
	labels.className = 'fs-fleet-times';
	const first = new Date((current - 47) * 1800000);
	labels.append(el('span', first.toLocaleTimeString(document.documentElement.lang, {hour: '2-digit', minute: '2-digit'})), el('span', message('Now')));
	const caption = el('p', percent === null ? message('No polling history.') : message('{percent} % available, {outages} outages', {percent, outages}));
	caption.className = 'form-text';
	const box = el('div');
	box.append(strip, labels, caption);
	return box;
}

export function renderWidget({nodes}) {
	if (!nodes.length) return emptyState(message('No enrolled firewalls.'));
	const body = el('div');
	body.className = 'fs-fleet-widget';
	const counts = Object.fromEntries(states.map(([state]) => [state, nodes.filter(node => node.management === state).length]));
	const attention = counts['Unreachable'] + counts['Status stale'];
	// Headline: one verdict with its icon.
	const head = el('div');
	head.className = 'fs-fleet-verdict';
	head.dataset.tone = attention ? 'warn' : 'pass';
	const mark = el('span');
	mark.dataset.iconChip = '';
	mark.append(icon(attention ? 'warning' : 'check'));
	head.append(mark, el('strong', attention ? message('{count} of {total} firewalls need attention', {count: attention, total: nodes.length})
		: counts['Online'] === nodes.length ? message('All firewalls are online.') : message('No firewall needs attention.')));
	// Tiles: only what the controller reports.
	const tiles = el('div');
	tiles.className = 'fs-kpis';
	tiles.append(statTile(message('Firewalls'), nodes.length, {icon: icon('firewall'), tone: 'info'}),
		...states.map(([state, tone, name]) => statTile(message(state), counts[state], {icon: icon(name), tone: counts[state] || state === 'Online' ? tone : 'neutral'})));
	body.append(head, tiles);
	const problems = ['Unreachable', 'Status stale'].flatMap(state => nodes.filter(node => node.management === state));
	if (problems.length) {
		const list = el('ul');
		for (const node of problems.slice(0, 5)) {
			const item = el('li');
			item.append(el('strong', node.label), document.createTextNode(' ' + message(node.management)));
			list.append(item);
		}
		body.append(list);
	}
	const title = el('p', message('Last 24 hours'));
	title.className = 'fs-fleet-subtitle';
	const newest = Math.max(0, ...nodes.map(node => node.lastPoll ?? 0));
	const versions = [...new Set(nodes.map(node => node.version).filter(Boolean))];
	body.append(title, fleetPulse(nodes, Math.floor(Date.now() / 1800000)), facts([
		[message('Versions in use'), versions.join(', ') || '—'], [message('Last poll'), newest ? timestamp(newest) : '—']]));
	return body;
}

function firewallLink(node) {
	const url = new URL(location.href);
	url.searchParams.set('node', node.node);
	const link = el('a', node.label);
	link.href = url.pathname + url.search;
	link.dataset.page = '';
	return link;
}

function firewallOverview(target, node, canOpen) {
	const url = new URL(location.href);
	url.searchParams.delete('node');
	target.append(actionLink(message('All firewalls'), url.pathname + url.search, 'table'));
	if (!node) {
		target.append(emptyState(message('Firewall is no longer enrolled.')));
		return;
	}
	const overview = card(node.label, {icon:'firewall'});
	if (canOpen?.('/status/fleet/activity')) {
		overview.tools.append(actionLink(message('Activity'), '/status/fleet/activity?' + new URLSearchParams({node:node.node}), 'logs'));
	}
	if (canOpen?.('/status/fleet/updates')) {
		overview.tools.append(actionLink(message('Updates'), '/status/fleet/updates?' + new URLSearchParams({node:node.node}), 'updates'));
	}
	overview.append(facts([
		['Hostname', node.hostname], ['Role', message(node.role)], ['Groups', node.groups.join(', ')],
		['Management connection', message(node.management)], ['Last connection', methods[node.lastPath]],
		['Version', node.version], ['Enrolled', timestamp(node.joined)], ['Last poll', timestamp(node.lastPoll)],
		['Last seen', timestamp(node.lastSeen)],
		...(node.role==='managed' ? [['Controller changes at last poll',node.changePause===null || node.changePause===undefined ? message('Unknown') :
			node.changePause.active ? (node.changePause.until ? message('Suspended until {time}',{time:timestamp(node.changePause.until)}) : message('Suspended')) : message('Allowed')]] : [])
	].map(([label, value]) => [message(label), value || '\u2014'])));
	const history = card(message('Last 24 hours'), {icon:'status'});
	history.append(pulse(node, Math.floor(Date.now() / 1800000)));
	const resources = card(message('System resources'), {icon:'gauge'});
	const metricUrl = new URL(location.href);
	metricUrl.searchParams.set('view','resources');
	resources.tools.append(actionLink(message('History'),metricUrl.pathname + metricUrl.search,'restore'));
	const health = node.health;
	if (health) {
		const percent = value => value == null ? message('Unknown') : value + '%';
		const numbers = new Intl.NumberFormat(document.documentElement.lang);
		resources.append(facts([
			[message('Uptime (minutes)'), health.uptime == null ? message('Unknown') : numbers.format(Math.floor(health.uptime / 60))],
			[message('Load average (1 minute)'), health.load == null ? message('Unknown') : numbers.format(health.load)],
			[message('Memory used'), percent(health.memory)], [message('Root filesystem used'), percent(health.disk)],
			[message('Observed'), timestamp(health.at)]
		]));
		if (health.gateways) {
			const states = {online:'Online', degraded:'Degraded', down:'Down', pending:'Pending', disabled:'Disabled', unavailable:'Unavailable'};
			const observed = Object.entries(states).filter(([key]) => health.gateways[key] > 0)
				.map(([key,label]) => message(label) + ' ' + numbers.format(health.gateways[key]));
			resources.append(facts([[message('Gateway status'), observed.join(', ') || message('No configured gateways.')]]));
		}
	} else resources.append(emptyState(message('No recent resource sample.')));
	target.append(overview, resources, history);
}

export async function renderPage({target, detail, table, signal, canOpen, api}) {
	const nodes = detail.values.nodes;
	const params = new URLSearchParams(location.search);
	if (params.has('node') && params.get('view') === 'resources') {
		const id = params.get('node');
		const node = nodes.find(row=>row.node === id);
		params.delete('view');
		params.delete('historyPage');
		params.delete('historyQ');
		if (!node) params.delete('node');
		target.append(actionLink(node?.label ?? message('All firewalls'),location.pathname + (params.size ? '?' + params : ''),'firewall'));
		if (!node) {
			target.append(emptyState(message('Firewall is no longer enrolled.')));
			return;
		}
		const query = new URLSearchParams({node:id,view:'resources'});
		const result = await api.request('/api/v1/packages/fleet-dashboard',{query,signal});
		if (signal.aborted) return;
		const numbers = new Intl.NumberFormat(document.documentElement.lang);
		const percent = value => value == null ? message('Unknown') : numbers.format(value) + '%';
		recordList(target,{rows:result.values.samples,signal,pageKey:'historyPage',searchKey:'historyQ',title:message('Resource history'),headingIcon:'status',
			search:message('Search measurements'),noun:message('sample'),nouns:message('samples'),empty:message('No resource samples in the last 24 hours.'),
			text:r=>[timestamp(r.time),r.load,r.memory,r.disk].join(' '),
			columns:[{title:message('Observed'),cell:r=>timestamp(r.time)},{title:message('Load average (1 minute)'),cell:r=>r.load == null ? message('Unknown') : numbers.format(r.load)},
				{title:message('Memory used'),cell:r=>percent(r.memory)},{title:message('Root filesystem used'),cell:r=>percent(r.disk)}]});
		return;
	}
	if (params.has('node')) {
		firewallOverview(target, nodes.find(node => node.node === params.get('node')), canOpen);
		return;
	}
	const stateLabels={online:'Online',unreachable:'Unreachable',stale:'Status stale',pending:'Transport pending'};
	const sortLabels={state:'Needs attention first',name:'Name',seen:'Last seen',version:'Version'};
	const compareText=new Intl.Collator(document.documentElement.lang,{numeric:true,sensitivity:'base'}).compare;
	const names=[...new Set(nodes.flatMap(n=>n.groups ?? []))].sort(compareText);
	const versions=detail.values.versions;
	function pick(key,items,any,labels,keepMissing=false) {
		const value=params.get(key) ?? '';
		const allowed=keepMissing && value && !items.includes(value) && value.length<=160 ? [value,...items] : items;
		return choices({choices:['',...allowed]},allowed.includes(value)?value:'',{'':message(any),...labels});
	}
	const groups=pick('group',names,'All groups',{},true);
	const state=pick('state',Object.keys(stateLabels),'Any state',Object.fromEntries(Object.entries(stateLabels).map(([k,v])=>[k,message(v)])));
	const version=pick('version',versions,'Any version',{},true);
	const sort=choices({choices:Object.keys(sortLabels)},Object.hasOwn(sortLabels,params.get('sort'))?params.get('sort'):'state',
		Object.fromEntries(Object.entries(sortLabels).map(([k,v])=>[k,message(v)])));
	const search=el('input');search.type='search';search.value=params.get('q') ?? '';
	const filters=toolbar();filters.setAttribute('role','search');
	labeled(filters,message('Group'),groups);labeled(filters,message('Status'),state);labeled(filters,message('Version'),version);
	labeled(filters,message('Sort by'),sort);labeled(filters,message('Search firewalls'),search);
	const clear=button(message('Clear filters'),()=>{
		groups.value='';state.value='';version.value='';sort.value='state';search.value='';filter();groups.focus();
	});
	filters.append(clear);
	const summary = el('div');
	summary.className = 'fs-kpis';
	const history = card(message('Fleet pulse'), {icon:'status'});
	const inventory = card(message('Firewalls'), {icon:'firewall'});
	const chart = el('div');
	const listing = el('div');
	history.append(chart);
	inventory.append(listing);
	const initial = params.get('page');
	let page = initial && /^[1-9][0-9]{0,5}$/.test(initial) ? Number(initial) : 1;

	function draw() {
		const term = search.value.trim().toLowerCase();
		const filtered=nodes.filter(n=>(!groups.value || n.groups?.includes(groups.value)) && (!state.value || n.inventoryState===state.value)
			&& (!version.value || n.version===version.value) && [n.label,n.hostname,n.management,message(n.management),n.node,n.version].join(' ').toLowerCase().includes(term));
		const rank=node=>sort.value==='seen' ? -(node.lastSeen ?? 0) : node.inventoryOrder[sort.value];
		filtered.sort((a,b)=>rank(a)-rank(b) || a.inventoryOrder.name-b.inventoryOrder.name);
		clear.hidden=!(term || groups.value || state.value || version.value || sort.value!=='state');
		const lastPage=Math.max(1,Math.ceil(filtered.length/25));
		if (page>lastPage) { page=lastPage;rememberPage(); }
		const shown = filtered.slice((page - 1) * 25, page * 25);
		summary.replaceChildren(...states.map(([state, tone, name]) => statTile(message(state),
			filtered.filter(n => n.management === state).length, {icon:icon(name), tone})));
		inventory.tools.replaceChildren(badge(String(filtered.length)));
		const current = Math.floor(Date.now() / 1800000);
		chart.replaceChildren(shown.length ? fleetPulse(filtered, current) : emptyState(message('No polling history.')));
		if (shown.length) chart.append(table([message('Firewall'), message('Last 24 hours')], shown.map(n => [n.label, pulse(n, current)])));
		if (shown.length) chart.append(style(el('p', message('Last poll per half hour. Green: online. Red: unreachable. Gray: no observation.')), 'quiet'));
		listing.replaceChildren(table(['Firewall','Groups','Role','Status','Version','Last connection','Last seen'].map(s => message(s)),
			shown.map(n => [firewallLink(n), n.groups?.join(', ') || '\u2014', message(n.role),
				badge(message(n.management), states.find(([s]) => s === n.management)?.[1]), n.version || '\u2014', methods[n.lastPath] ?? '\u2014', timestamp(n.lastSeen)]),
			{empty:message(nodes.length ? 'Nothing matches the search.' : 'No enrolled firewalls.')}),
			pager(page, lastPage, selected => {
				page = selected;
				rememberPage();
				draw();
			}));
	}
	function rememberPage() {
		const url=new URL(location.href);
		if (page>1) url.searchParams.set('page',String(page)); else url.searchParams.delete('page');
		window.history.replaceState(window.history.state,'',url.pathname+url.search);
	}
	function filter() {
		const url = new URL(location.href);
		url.searchParams.delete('page');
		for (const [key,value] of [['group',groups.value],['state',state.value],['version',version.value],['sort',sort.value==='state'?'':sort.value],['q',search.value]]) {
			if (value) url.searchParams.set(key,value);
			else url.searchParams.delete(key);
		}
		window.history.replaceState(window.history.state,'',url.pathname + url.search);
		page = 1;
		draw();
	}
	for (const select of [groups,state,version,sort]) select.addEventListener('change',filter,{signal});
	search.addEventListener('input',filter,{signal});
	target.append(filters,summary,history,inventory);
	draw();
}
