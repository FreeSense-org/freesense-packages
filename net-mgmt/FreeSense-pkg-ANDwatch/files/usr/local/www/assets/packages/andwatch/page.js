/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {registerForm, runRegisteredForm} from '/assets/shared/commands.js';
import {button, card, choices, el, errorOutput, formActions, hint, labeled, linkTabs, multiselect, panel, pillTabs, style} from '/assets/shared/settings-form.js';
import {sortableHeaders} from '/assets/shared/diagnostic-filters.js';
import {message as translated} from '/assets/shared/language.js';

const modes = {none:'None', 'link-local':'Ignore link-local addresses (169.254.0.0/16, fe80::/10)',
	'link-local-unique':'Ignore link-local and unique local addresses (169.254.0.0/16, fe80::/10, fc00::/7)', custom:'Custom filter'};

function section(title) {
	return panel(title);
}

function interfaceSettings(row, label, fields) {
	const panel = section(label + ' Settings');
	const notifications = el('input'); notifications.type = 'checkbox'; notifications.checked = row.notifications === true;
	labeled(panel,fields.notifications.label,notifications);
	panel.append(hint(translated('Notifications require the System notification service. Leave this off to apply the monitor while that service is unavailable.')));
	const days = choices(fields.retentionDays,row.retentionDays ?? '30',Object.fromEntries(fields.retentionDays.choices.map(day =>
		[day,day + (day === '30' ? ' days (default)' : ' days')])));
	labeled(panel,fields.retentionDays.label,days);
	panel.append(hint(translated('Records expire after this many days without an update.')));
	const mode = choices(fields.filterMode,row.filterMode ?? 'link-local-unique',modes);
	labeled(panel,fields.filterMode.label,mode);
	panel.append(hint(translated('Apply this additional capture filter to ARP and IPv6 Neighbor Discovery packets.')));
	const custom = el('input'); custom.type = 'text'; custom.value = row.customFilter ?? '';
	custom.maxLength = fields.customFilter.maxBytes; custom.spellcheck = false;
	custom.placeholder = 'not net 169.254.0.0/16 and not net fe80::/10 and not net fc00::/7';
	labeled(panel,fields.customFilter.label,custom);
	const reveal = () => {
		custom.parentElement.hidden = mode.value !== 'custom'; custom.disabled = mode.value !== 'custom';
	};
	mode.addEventListener('change',reveal); reveal();
	return {panel, read:() => {
		const result = {role:row.role,notifications:notifications.checked,retentionDays:days.value,filterMode:mode.value};
		if (mode.value === 'custom') result.customFilter = custom.value;
		return result;
	}};
}

function settings({target, detail, operations, api, signal, settingsForm, facts, saved}) {
	const values = detail.values, operation = 'package.andwatch.save', descriptor = operations[operation];
	const available = new Map(values.availableInterfaces.map(item => [item.role,item]));
	const runtime = values.runtime;
	if (runtime) {
		const states = {running:'Running',stopped:'Stopped',disabled:'Disabled',unavailable:'Unavailable'};
		const overview = card('Monitor status');
		overview.append(facts([['Monitor status',states[runtime.state] ?? 'Unavailable']]));
		target.append(overview);
		if (runtime.state !== 'unavailable' && (values.enabled || runtime.revision !== null) && runtime.revision !== values.revision) {
			overview.append(el('p',translated('The saved settings are awaiting application.')));
		}
	}
	if (!descriptor) {
		target.append(el('h2',translated('General Settings')),facts([['Enable',values.enabled ? 'Enabled' : 'Disabled'],
			['Interfaces',values.interfaces.map(row => available.get(row.role)?.label ?? row.role).join(', ') || 'None']]));
		for (const row of values.interfaces) {
			const label = available.get(row.role)?.label ?? row.role;
			const entries = [['Interface',row.device],['Notifications',row.notifications ? 'Enabled' : 'Disabled'],
				['Record Expiration',row.retentionDays + ' days'],['PCAP Filter',modes[row.filterMode]]];
			if (row.filterMode === 'custom') entries.push(['Custom Filter',row.customFilter]);
			target.append(el('h2',label + ' Settings'),facts(entries));
		}
		return;
	}
	const form = el('form'), general = section('General Settings'), panels = el('div');
	const enabled = el('input'); enabled.type = 'checkbox'; enabled.checked = values.enabled;
	enabled.dataset.computed = 'enabled'; labeled(general,translated('Enable the ANDwatch daemon(s)'),enabled);
	const choicesList = [];
	const editors = new Map();
	const savedRows = new Map(values.interfaces.map(row => [row.role,row]));
	const previousRows = new Map(values.inactiveInterfaces.map(row => [row.role,row]));
	for (const row of values.interfaces) if (!available.has(row.role)) available.set(row.role,{role:row.role,label:row.role,device:null});
	for (const [role, item] of available) {
		const row = savedRows.get(role), label = item.label || role.toUpperCase();
		choicesList.push([role,item.device ? label + ' (' + item.device + ')' : label + ' (unavailable)']);
		const editor = interfaceSettings(row ?? previousRows.get(role) ?? {role},label,descriptor.fields.interfaces.items.fields);
		if (row?.current === false) editor.panel.append(el('p',item.device
			? 'Previously saved on ' + row.device + '. Saving this selection approves ' + item.device + '.'
			: 'This interface is unavailable. Remove it from the selection before saving.'));
		editors.set(role,editor); panels.append(editor.panel);
	}
	// The shared picker; the order in which interfaces were chosen is the order they are saved in.
	const selected = multiselect('Interfaces',choicesList,[...savedRows.keys()],{help:'Select the interfaces that ANDwatch will monitor.'});
	selected.group.dataset.computed = 'interfaces';
	general.append(selected.group,errorOutput('interfaces'));
	let ordered = [...savedRows.keys()];
	const reveal = () => {
		const chosen = selected.read();
		for (const [role, editor] of editors) editor.panel.hidden = !chosen.includes(role);
		ordered = [...ordered.filter(role => chosen.includes(role)), ...chosen.filter(role => !ordered.includes(role))];
	};
	selected.group.addEventListener('change',reveal);
	selected.group.addEventListener('click',() => queueMicrotask(reveal));
	reveal();
	const submit = el('button',translated('Save')); submit.type = 'submit'; submit.disabled = true;
	form.append(general,panels,formActions(submit)); target.append(form);
	registerForm(form,{descriptor,signal,computed:{
		revision:() => values.revision, enabled:() => enabled.checked,
		interfaces:() => ordered.map(role => editors.get(role).read())
	}, async execute(body) {
		await api.request(descriptor.path,{method:descriptor.method,command:operation,body,signal});
		if (!signal.aborted) await saved('ANDwatch settings saved.');
	}});
	const apply = 'package.andwatch.apply';
	if (operations[apply]) settingsForm(target,{operation:apply,descriptor:operations[apply],values,title:'Apply saved settings',
		submit:'Apply',api,signal,saved:() => saved('ANDwatch settings applied.')});
}

const columns = [['datetime','DateTime'],['age','Age'],['hostname','Hostname'],
	['ipAddress','IP Address'],['macAddress','MAC Address'],['organization','MAC Organization']];
const fieldLabels = {any:'Any Field', ...Object.fromEntries(columns)};

function recordTable(target, result, table) {
	target.replaceChildren(el('h2',result.historical ? 'Historical Address Records' : 'Current Address Records'));
	if (result.truncated) target.append(el('p',translated('The result contains a limited portion of the address database.')));
	if (!result.records.length) { target.append(el('p',translated('No entries to display'))); return; }
	const grid = table(columns.map(([,label]) => label),[]);
	const element = grid.querySelector('table'), body = element.tBodies[0], sort = {key:null,direction:1};
	function draw() {
		let rows = result.records;
		if (sort.key) rows = [...rows].sort((a,b) => sort.direction * String(a[sort.key] ?? '').localeCompare(String(b[sort.key] ?? ''),undefined,{numeric:true}));
		body.replaceChildren();
		for (const row of rows) {
			const line = body.insertRow();
			for (const [name] of columns) line.insertCell().textContent = row[name] ?? '';
		}
	}
	sortableHeaders(element,columns,sort,draw);
	draw(); target.append(grid);
}

function database({target,detail,api,signal,table}) {
	let result = detail.values, role = result.role, history = result.historical ? 'historical' : 'current';
	const fields = detail.queryFields;
	if (!result.availableInterfaces.length) { target.append(el('p',translated('No monitored interfaces are available.'))); return; }
	const nav = style(el('div'),'actions'); nav.setAttribute('role','group'); nav.setAttribute('aria-label',translated('Monitored interfaces'));
	const records = el('section'), form = el('form'), filters = section('Search');
	form.dataset.diagnosticFilters = 'andwatch';
	const term = el('input'); term.type = 'search'; term.maxLength = fields.search.maxBytes; term.dataset.computed = 'search';
	labeled(filters,translated('Search Term'),term);
	const field = labeled(filters,translated('Search in'),choices(fields.field,'any',fieldLabels));
	const mode = labeled(filters,translated('Match'),choices(fields.mode,'text',{text:'Text',regex:'Regular expression'}));
	const find = el('button',translated('Search')); find.type = 'submit'; find.disabled = true;
	const clear = button(translated('Clear'),() => { term.value = ''; field.value = 'any'; mode.value = 'text'; runRegisteredForm(form); });
	const termError = errorOutput('search'); termError.id = 'andwatch-search-error'; term.setAttribute('aria-describedby',termError.id);
	filters.append(find,clear); form.append(filters,termError,errorOutput());
	const go = async () => {
		try { await runRegisteredForm(form); }
		finally { role = result.role; history = result.historical ? 'historical' : 'current'; }
	};
	const toggle = button('',() => { history = result.historical ? 'current' : 'historical'; go(); });
	const draw = () => {
		role = result.role; history = result.historical ? 'historical' : 'current'; nav.replaceChildren();
		for (const link of result.availableInterfaces) {
			const tab = button(link.label || link.role,() => { role = link.role; go(); },result.role === link.role ? '' : 'secondary');
			tab.setAttribute('aria-pressed',String(result.role === link.role)); nav.append(tab);
		}
		toggle.textContent = result.historical ? 'Show Current Records Only' : 'Show Historical Records';
		recordTable(records,result,table);
	};
	draw();
	target.append(nav,form,records,toggle);
	registerForm(form,{descriptor:{encoding:'json',fields},signal,computed:{
		role:() => role || undefined, history:() => history, field:() => field.value, mode:() => mode.value, search:() => term.value || undefined
	}, async execute(criteria) {
		filters.disabled = toggle.disabled = true;
		for (const tab of nav.children) tab.disabled = true;
		try {
			const data = await api.request('/api/v1/packages/andwatch-status',{query:new URLSearchParams(criteria),signal});
			if (signal.aborted) return;
			result = data.values; draw();
		} finally {
			role = result.role; history = result.historical ? 'historical' : 'current';
			filters.disabled = toggle.disabled = false;
			for (const tab of nav.children) tab.disabled = false;
		}
	}});
}

export function renderPage(context) {
	const {target, detail, pages} = context;
	if (pages.length > 1) target.append(linkTabs('ANDwatch pages', pages.map(page => ({title: page.id === 'andwatch' ? 'Settings' : 'ANDwatch Database',
		href: page.path, current: page.id === detail.id, icon: page.id === 'andwatch' ? 'sliders' : 'table'}))));
	if (detail.id === 'andwatch') settings(context);
	else if (detail.id === 'andwatch-status') database(context);
}
