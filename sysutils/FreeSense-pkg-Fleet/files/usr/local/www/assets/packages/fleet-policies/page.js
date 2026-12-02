/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {message as t} from '/assets/shared/language.js';
import {recordList} from '/assets/shared/record-list.js';
import {editorDialog, multiselectField, rowCommand} from '/assets/shared/settings-form.js';
import {badge, choices, el, iconButton, labeled, statTile} from '/assets/shared/ui.js';

const sections = {compliance:'Compliance', policies:'Policies', exceptions:'Exceptions'};
const tone = {Compliant:'pass', Pass:'pass', Fails:'block', Conflict:'block', Unknown:'warn', Exception:'info'};

export function renderPage({target, detail, operations, settingsForm, api, signal, saved}) {
	const data = detail.values;
	const op = action => 'package.fleet-policies.' + action;
	const nodes = Object.fromEntries(data.nodes.map(node => [node.node, node.label]));
	let active;
	const body = el('div');
	const navigation = el('div');
	const selector = choices({choices:Object.keys(sections)}, 'compliance', Object.fromEntries(Object.entries(sections).map(([key,title])=>[key,t(title)])));
	labeled(navigation, t('View'), selector);
	target.append(navigation, body);
	selector.addEventListener('change', () => {
		history.pushState(history.state, '', location.pathname + '?view=' + selector.value);
		draw();
	}, {signal});

	function editor(action, title, values, fields, editors = {}, hidden = {}) {
		const dialog = editorDialog({host:target, signal:active.signal}, content => {
			const descriptor = operations[op(action)];
			settingsForm(content, {operation:op(action), descriptor:{...descriptor, ...fields}, values:{...values, revision:data.revision},
				api, signal:active.signal, hidden, title, submit:t(descriptor.label), fieldEditors:{byName:editors},
				saved:() => { dialog.close(); saved(t('Fleet policies updated.')); }});
		});
	}

	function policyForm(policy) {
		const rules = policy?.rules ?? {};
		editor('save', policy ? t('Change {name}', {name:policy.name}) : t('Add policy'), {
			name:policy?.name ?? '', description:policy?.description ?? '', targets:policy?.targets ?? ['all'], enabled:policy?.enabled ?? true,
			ssh:rules['SEC-001'] ?? false, channel:rules['VER-004'] ?? 'any',
			...(rules['VER-001'] ? {minimum:rules['VER-001']} : {}),
			...(rules['VER-002'] ? {pinned:rules['VER-002']} : {}),
			...(rules['OPS-010'] ? {days:rules['OPS-010']} : {})
		}, {choiceLabels:{channel:{any:t('Any channel'), stable:t('Stable'), testing:t('Testing'), devel:t('Development')}}},
		{targets:multiselectField(Object.entries(data.targets))}, {id:() => policy?.id});
	}

	function except(node, rule = 'SEC-001') {
		const fields = operations[op('exception')].fields;
		editor('exception', t('Add an exception'), {node:node ?? data.nodes[0]?.node, rule, reason:'', until:''}, {
			fields:{...fields, node:{...fields.node, type:'enum', choices:Object.keys(nodes)}},
			choiceLabels:{node:nodes, rule:Object.fromEntries(Object.entries(data.catalog).map(([id,title]) => [id, t(title) + ' (' + id + ')']))}
		});
	}

	function command(action, fields, question) {
		return rowCommand({command:op(action), descriptor:operations[op(action)], values:{revision:data.revision,...fields},
			icon:'delete', label:t(operations[op(action)].label), confirmation:question, danger:true, api, signal:active.signal,
			done:() => saved(t('Fleet policies updated.'))});
	}

	function compliance() {
		const kpis = el('div');
		kpis.className = 'fs-kpis';
		kpis.append(statTile(t('Compliance'), data.percentage === null ? '—' : data.percentage + '%'),
			statTile(t('Firewalls failing a rule'), data.totals.Fails), statTile(t('Not known yet'), data.totals.Unknown),
			statTile(t('Compliant'), data.totals.Compliant));
		body.append(kpis);
		const counts = Object.entries(data.ruleCounts).map(([id,count]) => ({id, ...count}));
		recordList(body, {signal:active.signal, pageKey:'rulePage', rows:counts, title:t('Rules across the fleet'), search:t('Search rules'),
			noun:t('rule'), nouns:t('rules'), empty:t('No rules apply to the enrolled firewalls.'), text:r=>r.id + ' ' + t(data.catalog[r.id]),
			columns:[{title:t('Rule'), cell:r=>t(data.catalog[r.id]) + ' (' + r.id + ')'},
				...['Fails','Pass','Unknown','Conflict','Exception'].map(label => ({title:t(label), cell:r=>String(r[label] ?? 0)}))]});
		const results = n => Object.entries(n.checks).map(([id,state]) => t(data.catalog[id]) + ' · ' + t(state)).join(', ');
		function fact(id, value, expected) {
			if (value === null || value === undefined) return t(expected ? 'Conflict' : id === 'OPS-010' ? 'No archive' : 'Unknown');
			if (id === 'SEC-001') return t(value ? 'Disabled or key only' : 'Password authentication enabled');
			if (id === 'OPS-010') return expected ? t('{count} days', {count:value}) : new Date(value * 1000).toLocaleString(document.documentElement.lang);
			if (id === 'VER-004') return t(({stable:'Stable', testing:'Testing', devel:'Development'})[value] ?? value);
			return value;
		}
		function report(node) {
			if (!Object.keys(node.checks).length) return t('No policy');
			const details = el('details');
			details.append(el('summary',results(node)));
			const list = el('dl');
			for (const [id, finding] of Object.entries(node.findings ?? {})) {
				list.append(el('dt', t(data.catalog[id])), el('dd', t('Expected {expected}, observed {observed}',
					{expected:fact(id, finding.expected, true), observed:fact(id, finding.observed, false)})));
			}
			details.append(list);
			return details;
		}
		const params = new URLSearchParams(location.search);
		const controls = [];
		function filter(key, title, labels) {
			const holder = el('div');
			const current = Object.hasOwn(labels, params.get(key)) ? params.get(key) : '';
			const select = choices({choices:Object.keys(labels)}, current, labels);
			labeled(holder, title, select);
			controls.push(holder);
			select.addEventListener('change', () => {
				const url = new URL(location.href);
				if (select.value) url.searchParams.set(key, select.value);
				else url.searchParams.delete(key);
				url.searchParams.delete('firewallPage');
				history.replaceState(history.state, '', url.pathname + url.search);
				draw();
			}, {signal:active.signal});
			return current;
		}
		const state = filter('state', t('State'), {'':t('Any state'), ...Object.fromEntries(Object.keys(data.totals).map(key=>[key,t(key)]))});
		const rule = filter('rule', t('Rule'), {'':t('Any failing rule'), ...Object.fromEntries(Object.entries(data.catalog).map(([key,title])=>[key,t(title)]))});
		const group = filter('group', t('Group'), {'':t('Any group'), ...Object.fromEntries(Object.entries(data.targets).filter(([key])=>key.startsWith('g:')))});
		const nodes = data.nodes.filter(n => (!state || n.state === state) && (!group || n.groups?.includes(group))
			&& (!rule || ['Fails','Conflict'].includes(n.checks[rule])));
		recordList(body, {signal:active.signal, pageKey:'firewallPage', rows:nodes, buttons:controls, title:t('Firewalls'), search:t('Search firewall or rule'),
			noun:t('firewall'), nouns:t('firewalls'), empty:t('No enrolled firewalls.'), text:n=>[n.label,t(n.state),results(n)].join(' '),
			columns:[{title:t('Firewall'), cell:n=>n.label}, {title:t('State'), cell:n=>badge(t(n.state), tone[n.state] ?? 'neutral')},
				{title:t('Rules'), cell:report}], actions:operations[op('exception')] && (n=>[iconButton('add',t('Add an exception'),
					()=>except(n.node, Object.keys(n.checks).find(id=>n.checks[id] === 'Fails')))])});
	}

	function policies() {
		const targets = p => p.targets.map(key => data.targets[key] ?? t('Removed firewall or group')).join(', ');
		recordList(body, {rows:data.policies, pageKey:'page', signal:active.signal, title:t('Policies'), search:t('Search policies'), noun:t('policy'), nouns:t('policies'),
			empty:t('No policies.'), text:p=>[p.name,p.description,targets(p)].join(' '),
			columns:[{title:t('Name'),cell:p=>p.name},{title:t('Description'),cell:p=>p.description},{title:t('For'),cell:targets},
				{title:t('Rules'),cell:p=>Object.keys(p.rules).map(key=>t(data.catalog[key])).join(', ')},
				{title:t('State'),cell:p=>p.enabled?t('On'):t('Off')}],
			create:operations[op('save')] && {label:t('Add policy'),open:()=>policyForm(null)},
			actions:(operations[op('save')] || operations[op('delete')]) && (p=>[
				...(operations[op('save')] ? [iconButton('edit',t('Change {name}',{name:p.name}),()=>policyForm(p))] : []),
				...(operations[op('delete')] ? [command('delete',{id:p.id},t('Delete policy {name}?',{name:p.name}))] : [])
			])});
	}

	function exceptions() {
		recordList(body,{rows:data.exceptions,pageKey:'page',signal:active.signal,title:t('Exceptions'),search:t('Search firewall, rule or reason'),
			noun:t('exception'),nouns:t('exceptions'),empty:t('No exceptions.'),
			text:e=>[nodes[e.node],t(data.catalog[e.rule]),e.reason,e.until].join(' '),
			columns:[{title:t('Firewall'),cell:e=>nodes[e.node]??t('Removed firewall')},{title:t('Rule'),cell:e=>t(data.catalog[e.rule])},
				{title:t('Reason'),cell:e=>e.reason},{title:t('Through date (UTC)'),cell:e=>e.until},
				{title:t('State'),cell:e=>e.expires*1000>Date.now()?t('Active'):t('Expired')}],
			create:operations[op('exception')] && data.nodes.length>0 && {label:t('Add an exception'),open:()=>except()},
			actions:operations[op('end')] && (e=>[command('end',{node:e.node,rule:e.rule},t('End this exception now?'))])});
	}

	function draw() {
		active?.abort();
		active = new AbortController();
		const section = new URLSearchParams(location.search).get('view');
		const current = Object.hasOwn(sections, section) ? section : 'compliance';
		selector.value = current;
		body.replaceChildren();
		({compliance, policies, exceptions})[current]();
	}
	signal.addEventListener('abort',()=>active?.abort(),{once:true});
	window.addEventListener('popstate',draw,{signal});
	draw();
}
