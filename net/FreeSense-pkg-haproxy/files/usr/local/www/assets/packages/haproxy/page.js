/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {addButton, toolbar, toolbarFill, emptyState} from '/assets/shared/ui.js';
import {editorDialog, gateRawFields, iconButton, pillTabs, rowActions, rowCommand} from '/assets/shared/settings-form.js';
import {message as translated} from '/assets/shared/language.js';

const SAVED = 'Changes saved. Apply the saved settings to restart HAProxy with them.';

function element(tag, text, className) {
	const node = document.createElement(tag);
	if (text !== undefined) node.textContent = text;
	if (className) node.className = className;
	return node;
}

// Stored values are text as in the pinned package: `yes` for a checked box. The form works with booleans and strings.
function toForm(fields, data, rows = false, defaults = {}) {
	const result = {};
	for (const [name, spec] of Object.entries(fields)) {
		const stored = data?.[name];
		if (spec.type === 'b' || spec.type === 'f') result[name] = stored === 'yes';
		else if (spec.type === 'rows') result[name] = (stored ?? []).map(row => toForm(spec.fields, row, true));
		else result[name] = stored ?? (rows ? '' : (defaults[name] ?? ''));
	}
	return result;
}

function cell(spec, value) {
	if (spec?.type === 'b' || spec?.type === 'f') return translated(value === 'yes' ? 'Yes' : 'No');
	if (spec?.type === 'e') return translated(spec.choices[value] ?? value ?? '');
	if (spec?.type === 'x') return String(value ?? '').split('\n', 1)[0].slice(0, 60);
	return value ?? '';
}

// A reference to an existing object is picked from a list, never typed: it becomes an enum with the names the page offers.
function asEnum(spec, offered, required) {
	const keys = Object.keys(offered);
	return {...spec, type: 'enum', choices: required ? keys : ['', ...keys]};
}

function labelsOf(entries) {
	return Object.fromEntries(entries.map(([key, member]) => [key, member.choices]));
}

// The descriptor of the registered command plus what only this page knows: labels of choices and the names a reference can take.
function descriptorFor(descriptor, layout, suggestions, keep) {
	const choiceLabels = {};
	const fields = {...descriptor.fields};
	for (const [name, spec] of Object.entries(layout.fields)) {
		if (!fields[name]) continue;
		if (spec.type === 'e') choiceLabels[name] = spec.choices;
		else if (spec.type === 'r') {
			const offered = suggestions[spec.kind] ?? {};
			fields[name] = asEnum(fields[name], offered, false);
			choiceLabels[name] = {'': '', ...offered};
		} else if (spec.type === 'rows') {
			const members = {...fields[name].items.fields};
			const labels = {};
			for (const [key, member] of Object.entries(spec.fields)) {
				if (member.type === 'e') labels[key] = member.choices;
				else if (member.type === 'r') {
					const offered = suggestions[member.kind] ?? {};
					members[key] = asEnum(members[key], offered, false);
					labels[key] = {'': '', ...offered};
				}
			}
			fields[name] = {...fields[name], items: {...fields[name].items, fields: members}};
			choiceLabels[name] = labels;
		}
	}
	if (!keep.includes('id')) delete fields.id;
	return {...descriptor, fields, choiceLabels};
}

function sections(layout, descriptor, withId) {
	return layout.sections.map(([title, names], index) => ({title, fields: [...(index === 0 ? ['revision', ...(withId ? ['id'] : [])] : []),
		...names.filter(name => Object.hasOwn(descriptor.fields, name))]})).filter(entry => entry.fields.length);
}

function hideId(host) {
	const id = host.querySelector('[data-computed="id"], input[name="id"]');
	if (!id) return;
	if ('readOnly' in id) id.readOnly = true;
	id.closest('[data-field]')?.setAttribute('hidden', '');
}

function textareasOf(layout) {
	return Object.entries(layout.fields).filter(([, spec]) => spec.type === 'x' && !spec.single).map(([name]) => name);
}

function recordForm(context, layout, revision, suggestions, host) {
	const command = 'package.' + context.detail.id + '.' + layout.save;
	const descriptor = context.operations[command];
	if (!descriptor) return;
	const tuned = descriptorFor(descriptor, layout, suggestions, []);
	context.settingsForm(host, {operation: command, descriptor: tuned, values: {revision, ...toForm(layout.fields, layout.data, false, layout.defaults)}, title: layout.title,
		submit: descriptor.label, api: context.api, signal: context.signal, sections: sections(layout, tuned, false),
		alwaysSubmit: Object.keys(tuned.fields).filter(name => name !== 'revision'), textareas: textareasOf(layout),
		saved: () => context.saved(SAVED)});
	gateRawFields(host, context.detail.values.advanced, tuned, false);
}

function listForm(context, layout, revision, suggestions, host) {
	const id = context.detail.id;
	const operation = name => name ? context.operations['package.' + id + '.' + name] : null;
	const descriptor = operation(layout.save);
	const removal = operation(layout.remove);
	const copy = operation(layout.copy);
	const move = operation(layout.move);
	const toggle = operation(layout.toggle);
	const item = translated(layout.item);
	const done = () => context.saved(SAVED);
	const edit = (entry, index) => editorDialog({host, signal: context.signal}, body => {
		const tuned = descriptorFor(descriptor, layout, suggestions, entry ? ['id'] : []);
		const values = {revision, ...(entry ? {id: index} : {}), ...toForm(layout.fields, entry ?? {}, false, layout.defaults)};
		context.settingsForm(body, {operation: 'package.' + id + '.' + layout.save, descriptor: tuned, values, title: translated(entry ? 'Edit ' : 'Add ') + item,
			submit: descriptor.label, api: context.api, signal: context.signal, sections: sections(layout, tuned, Boolean(entry)),
			alwaysSubmit: Object.keys(tuned.fields).filter(name => name !== 'revision'), textareas: textareasOf(layout), saved: done});
		gateRawFields(body, context.detail.values.advanced, tuned, false);
		if (entry) hideId(body);
	});
	const section = element('section');
	section.append(element('h2', translated(layout.title)));
	host.append(section);
	const entries = layout.data;
	const columns = Object.entries(layout.columns);
	if (entries.length) {
		const headings = [...columns.map(([, label]) => translated(label)), translated('Actions')];
		const grid = context.table(headings, entries.map(entry => columns.map(([key]) => cell(layout.fields[key], entry[key]))));
		[...grid.querySelector('tbody').rows].forEach((row, index) => {
			const buttons = [];
			const command = (icon, label, name, spec, extra = {}, danger = false) => rowCommand({icon, label: translated(label) + ' ' + item, command: 'package.' + id + '.' + name,
				descriptor: spec, values: {revision, id: index, ...extra}, confirmation: spec.confirmation ?? '', api: context.api, signal: context.signal, danger, done});
			if (toggle) buttons.push(command(entries[index].status === 'disabled' ? 'play' : 'pause', entries[index].status === 'disabled' ? 'Turn on' : 'Turn off', layout.toggle, toggle));
			if (move && index > 0) buttons.push(command('arrow-up', 'Move up', layout.move, move, {direction: 'up'}));
			if (move && index < entries.length - 1) buttons.push(command('arrow-down', 'Move down', layout.move, move, {direction: 'down'}));
			if (descriptor) buttons.push(iconButton('edit', translated('Edit ') + item, () => edit(entries[index], index)));
			if (copy) buttons.push(command('copy', 'Copy', layout.copy, copy));
			if (removal) buttons.push(command('delete', 'Delete', layout.remove, removal, {}, true));
			row.insertCell().append(rowActions(...buttons));
		});
		section.append(grid);
	} else {
		section.append(emptyState(translated('No entries configured.'), undefined, descriptor ? addButton(translated('Add ') + item, () => edit(null), 'secondary') : undefined));
	}
	if (descriptor && entries.length) section.append(toolbar(toolbarFill(), addButton(translated('Add ') + item, () => edit(null))));
}

function applyForms(context, values, footer, withRestart) {
	const id = context.detail.id;
	const apply = context.operations['package.' + id + '.apply'];
	if (apply) {
		context.settingsForm(footer, {operation: 'package.' + id + '.apply', descriptor: apply, values: {revision: values.revision}, title: translated('Apply saved settings'),
			submit: apply.label, api: context.api, signal: context.signal, saved: receipt => context.saved(receipt?.message ?? 'Settings applied.')});
	}
	const confirm = context.operations['package.' + id + '.confirmAdvanced'];
	if (confirm && values.advanced?.held && values.advanced.present && !values.advanced.confirmed) {
		context.settingsForm(footer, {operation: 'package.' + id + '.confirmAdvanced', descriptor: confirm, values: {revision: values.revision}, title: translated('Confirm advanced content'),
			submit: confirm.label, api: context.api, signal: context.signal, danger: true, saved: () => context.saved('The advanced content is confirmed. Apply the saved settings to use it.')});
	}
	const restart = context.operations['package.' + id + '.restart'];
	if (restart && withRestart) {
		context.settingsForm(footer, {operation: 'package.' + id + '.restart', descriptor: restart, values: {revision: values.revision}, title: translated('Force Service Restart'),
			submit: restart.label, api: context.api, signal: context.signal, danger: true, saved: receipt => context.saved(receipt?.message ?? 'Settings applied.')});
	}
}

function configuration(context) {
	const {target, detail} = context;
	const values = detail.values;
	if (values.issues?.length) {
		const list = element('ul', undefined, 'quiet');
		for (const issue of values.issues) list.append(element('li', translated(issue)));
		target.append(list);
	}
	if (values.advanced && !values.advanced.held) {
		target.append(element('p', translated('Raw directives and Lua scripts are read-only without the HAProxy advanced privilege.'), 'quiet'));
	}
	const ids = Object.keys(values.forms);
	const chosen = ids.includes(location.hash.slice(1)) ? location.hash.slice(1) : ids[0];
	const host = element('div');
	target.append(host);
	const layout = values.forms[chosen];
	if (layout.kind === 'record') recordForm(context, layout, values.revision, values.suggestions, host);
	else listForm(context, layout, values.revision, values.suggestions, host);
	const footer = element('div');
	target.append(footer);
	applyForms(context, values, footer, detail.id === 'haproxy');
}

// The Templates tab: one small form per example; each only adds entries to the saved forms.
function templates(context) {
	const {target, detail} = context;
	const values = detail.values;
	const offered = Object.fromEntries(Object.entries(values.interfaces));
	const certificates = values.certificates ?? {};
	for (const template of values.templates) {
		const section = element('section');
		section.append(element('h2', translated(template.title)), element('p', translated(template.description), 'quiet'));
		target.append(section);
		const name = 'package.' + detail.id + '.' + ({domains: 'createDomains', stats: 'createStats', errorfile: 'createErrorfile'})[template.id];
		const descriptor = context.operations[name];
		if (!descriptor) continue;
		const fields = {...descriptor.fields};
		const labels = {};
		if (fields.interface) {
			fields.interface = asEnum(fields.interface, offered, true);
			labels.interface = offered;
		}
		if (fields.certificate) {
			fields.certificate = asEnum(fields.certificate, certificates, true);
			labels.certificate = certificates;
		}
		const initial = {revision: values.revision, ...(fields.interface ? {interface: values.defaults[template.id] ?? ''} : {}), ...(fields.port ? {port: '444'} : {}),
			...(fields.certificate ? {certificate: Object.keys(certificates)[0] ?? ''} : {})};
		context.settingsForm(section, {operation: name, descriptor: {...descriptor, fields, choiceLabels: labels}, values: initial, title: translated(template.title),
			submit: descriptor.label, api: context.api, signal: context.signal, alwaysSubmit: Object.keys(fields).filter(key => key !== 'revision'),
			saved: receipt => context.saved(receipt?.message ?? 'The example was added.')});
	}
}

function numbers(row, keys) {
	return keys.map(key => row[key] ?? '');
}

function section(target, title, headings, rows, context) {
	const box = element('section');
	box.append(element('h2', translated(title)));
	if (rows.length) box.append(context.table(headings.map(label => translated(label)), rows));
	else box.append(element('p', translated('Nothing to show.'), 'quiet'));
	target.append(box);
	return box;
}

async function stats(context) {
	const {target, detail, api, signal} = context;
	const query = new URLSearchParams(location.search);
	const params = new URLSearchParams();
	for (const key of ['view', 'table']) if (query.get(key)) params.set(key, query.get(key));
	const values = params.size ? await api.request('/api/v1/packages/haproxy-stats', {query: params, signal}) : detail.values;
	if (signal.aborted) return;
	const view = values.view ?? '';
	const navigation = pillTabs(translated('HAProxy statistics'));
	const link = (label, search) => {
		const anchor = element('a', label, 'tab');
		anchor.href = location.pathname + search;
		anchor.dataset.page = '';
		if ((search === '' && view === '') || (view !== '' && search.includes('view=' + view) && (view !== 'table' || search.includes('table=' + encodeURIComponent(values.table))))) anchor.setAttribute('aria-current', 'page');
		return anchor;
	};
	navigation.append(link(translated('Overview'), ''), link(translated('DNS resolvers'), '?view=resolvers'));
	for (const name of Object.keys(values.tables ?? {})) navigation.append(link(name, '?view=table&table=' + encodeURIComponent(name)));
	target.append(navigation);
	if (values.message) target.append(element('p', translated(values.message), 'quiet'));
	if (view === 'resolvers' || view === 'table') {
		if (values.lines.length) target.append(element('pre', values.lines.join('\n')));
		return;
	}
	const setServer = context.operations['package.' + detail.id + '.setServer'];
	const proxy = ['pxname', 'qcur', 'scur', 'smax', 'slim', 'stot', 'bin', 'bout', 'dreq', 'ereq', 'status'];
	const headings = ['Name', 'Queue', 'Sessions', 'Max', 'Limit', 'Total', 'Bytes in', 'Bytes out', 'Denied', 'Errors', 'Status'];
	section(target, 'Frontends', headings, values.frontends.map(row => numbers(row, proxy)), context);
	section(target, 'Backends', headings, values.backends.map(row => numbers(row, proxy)), context);
	const columns = ['pxname', 'svname', 'qcur', 'scur', 'smax', 'stot', 'bin', 'bout', 'econ', 'eresp', 'status', 'weight', 'check_status', 'lastchg'];
	const box = section(target, 'Servers', ['Backend', 'Server', 'Queue', 'Sessions', 'Max', 'Total', 'Bytes in', 'Bytes out', 'Connection errors', 'Response errors', 'Status', 'Weight', 'Check', 'Last change (s)', 'Actions'],
		values.servers.map(row => numbers(row, columns)), context);
	const body = box.querySelector('tbody');
	if (setServer && body) {
		[...body.rows].forEach((row, index) => {
			const server = values.servers[index];
			if (server.svname === 'BACKEND' || server.svname === 'FRONTEND') return;
			const enabled = !String(server.status).startsWith('MAINT');
			const action = enabled ? 'disable' : 'enable';
			row.insertCell().append(rowActions(rowCommand({icon: enabled ? 'pause' : 'play', label: translated(enabled ? 'Disable server' : 'Enable server') + ' ' + server.svname,
				command: 'package.' + detail.id + '.setServer', descriptor: setServer, values: {backend: server.pxname, server: server.svname, action},
				confirmation: '', api, signal, done: () => context.saved(enabled ? 'The server is disabled.' : 'The server is enabled.')})));
		});
	}
}

export function renderPage(context) {
	if (context.detail.id === 'haproxy-stats') return stats(context);
	if (context.detail.id === 'haproxy-templates') return templates(context);
	return configuration(context);
}
