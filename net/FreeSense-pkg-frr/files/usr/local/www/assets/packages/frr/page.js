/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {addButton, tab, toolbar, toolbarFill, emptyState, tabs} from '/assets/shared/ui.js';
import {editorDialog, gateRawFields, iconButton, linkTabs, pillTabs, rowActions, rowCommand} from '/assets/shared/settings-form.js';
import {message as translated} from '/assets/shared/language.js';

const glyphs = {frr: 'routing', 'frr-bgp': 'routing', 'frr-ospf': 'routing', 'frr-ospf6': 'routing', 'frr-rip': 'routing', 'frr-bfd': 'routing', 'frr-status': 'status'};

function element(tag, text, className) {
	const node = document.createElement(tag);
	if (text !== undefined) node.textContent = text;
	if (className) node.className = className;
	return node;
}

// Stored values are text as in the pinned package: `on` for a checked box. The form works with booleans and strings.
function toForm(layout, data, rows = false) {
	const fields = rows ? layout : layout.fields;
	const result = {};
	for (const [name, spec] of Object.entries(fields)) {
		const stored = data?.[name];
		if (spec.type === 'b') result[name] = stored === 'on';
		else if (spec.type === 'rows') result[name] = (stored ?? []).map(row => toForm(spec.fields, row, true));
		else result[name] = stored ?? (rows ? '' : (layout.defaults?.[name] ?? ''));
	}
	return result;
}

function cell(spec, value) {
	if (spec?.type === 'b' || value === 'on') return translated(value === 'on' ? 'Yes' : 'No');
	if (spec?.type === 'e') return translated(spec.choices[value] ?? value ?? '');
	return value ?? '';
}

// The descriptor of the registered command plus what only this page knows: labels of choices and the names a reference can take.
function descriptorFor(descriptor, layout, suggestions, keep) {
	const choiceLabels = {};
	const offered = {};
	for (const [name, spec] of Object.entries(layout.fields)) {
		if (spec.type === 'e') choiceLabels[name] = spec.choices;
		else if (spec.type === 'r') offered[name] = suggestions[spec.kind] ?? {};
		else if (spec.type === 'rows') {
			choiceLabels[name] = Object.fromEntries(Object.entries(spec.fields).filter(([, member]) => member.type === 'e').map(([key, member]) => [key, member.choices]));
		}
	}
	const fields = {...descriptor.fields};
	if (!keep.includes('id')) delete fields.id;
	return {...descriptor, fields, choiceLabels, suggestions: offered};
}

function sections(layout, descriptor, withId) {
	const list = layout.sections.map(([title, names], index) => ({title, fields: [...(index === 0 ? ['revision', ...(withId ? ['id'] : [])] : []),
		...names.filter(name => Object.hasOwn(descriptor.fields, name))]})).filter(entry => entry.fields.length);
	return list;
}

function hideId(host) {
	const id = host.querySelector('[data-computed="id"], input[name="id"]');
	if (!id) return;
	if ('readOnly' in id) id.readOnly = true;
	id.closest('[data-field]')?.setAttribute('hidden', '');
}

function recordForm(context, id, layout, revision, suggestions, host, advanced) {
	const command = 'package.' + context.detail.id + '.' + layout.save;
	const descriptor = context.operations[command];
	if (!descriptor) return;
	const tuned = descriptorFor(descriptor, layout, suggestions, []);
	context.settingsForm(host, {operation: command, descriptor: tuned, values: {revision, ...toForm(layout, layout.data)}, title: layout.title,
		submit: descriptor.label, api: context.api, signal: context.signal, sections: sections(layout, tuned, false),
		alwaysSubmit: Object.keys(tuned.fields).filter(name => name !== 'revision'), textareas: ['frr'],
		saved: () => context.saved('Changes saved. Apply the saved settings to update the running routing daemons.')});
	gateRawFields(host, advanced, tuned);
}

function listForm(context, id, layout, revision, suggestions, host) {
	const command = 'package.' + context.detail.id + '.' + layout.save;
	const descriptor = context.operations[command];
	const removal = layout.remove ? context.operations['package.' + context.detail.id + '.' + layout.remove] : null;
	const item = translated(layout.item);
	const edit = (entry, index) => editorDialog({host, signal: context.signal}, body => {
		const tuned = descriptorFor(descriptor, layout, suggestions, entry ? ['id'] : []);
		const values = {revision, ...(entry ? {id: index} : {}), ...toForm(layout, entry ?? {})};
		context.settingsForm(body, {operation: command, descriptor: tuned, values, title: translated(entry ? 'Edit ' : 'Add ') + item, submit: descriptor.label,
			api: context.api, signal: context.signal, sections: sections(layout, tuned, Boolean(entry)),
			alwaysSubmit: Object.keys(tuned.fields).filter(name => name !== 'revision'),
			saved: () => context.saved('Changes saved. Apply the saved settings to update the running routing daemons.')});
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
			if (descriptor) buttons.push(iconButton('edit', translated('Edit ') + item, () => edit(entries[index], index)));
			if (removal) {
				buttons.push(rowCommand({icon: 'delete', label: translated('Delete ') + item, command: 'package.' + context.detail.id + '.' + layout.remove, descriptor: removal,
					values: {revision, id: index}, confirmation: removal.confirmation ?? '', api: context.api, signal: context.signal, danger: true,
					done: () => context.saved('Changes saved. Apply the saved settings to update the running routing daemons.')}));
			}
			row.insertCell().append(rowActions(...buttons));
		});
		section.append(grid);
	} else {
		section.append(emptyState(translated('No entries configured.'), undefined, descriptor ? addButton(translated('Add ') + item, () => edit(null), 'secondary') : undefined));
	}
	if (descriptor && entries.length) section.append(toolbar(toolbarFill(), addButton(translated('Add ') + item, () => edit(null))));
}

function configuration(context) {
	const {target, detail, pages} = context;
	const values = detail.values;
	target.append(linkTabs('FRR', pages.filter(page => glyphs[page.id]).map(page => ({title: page.menuTitle ?? page.title, href: page.path, current: page.id === detail.id, icon: glyphs[page.id]}))));
	const ids = Object.keys(values.forms);
	const chosen = ids.includes(location.hash.slice(1)) ? location.hash.slice(1) : ids[0];
	if (ids.length > 1) {
		const navigation = pillTabs(translated('FRR sections'));
		for (const id of ids) {
			const link = tab(values.forms[id].tab, '#' + id);
			if (id === chosen) link.setAttribute('aria-current', 'page');
			navigation.append(link);
		}
		target.append(navigation);
	}
	const host = element('div');
	target.append(host);
	const layout = values.forms[chosen];
	if (layout.kind === 'record') recordForm(context, chosen, layout, values.revision, values.suggestions, host, values.advanced);
	else listForm(context, chosen, layout, values.revision, values.suggestions, host);
	const apply = context.operations['package.' + detail.id + '.apply'];
	const footer = element('div');
	target.append(footer);
	if (apply) {
		context.settingsForm(footer, {operation: 'package.' + detail.id + '.apply', descriptor: apply, values: {revision: values.revision}, title: translated('Apply saved settings'),
			submit: apply.label, api: context.api, signal: context.signal, saved: receipt => context.saved(receipt?.message ?? 'Settings applied.')});
	}
	const confirm = context.operations['package.' + detail.id + '.confirmAdvanced'];
	if (confirm && values.advanced?.held && values.advanced.present && !values.advanced.confirmed) {
		context.settingsForm(footer, {operation: 'package.' + detail.id + '.confirmAdvanced', descriptor: confirm, values: {revision: values.revision}, title: translated('Confirm advanced content'),
			submit: confirm.label, api: context.api, signal: context.signal, danger: true, saved: () => context.saved('The advanced content is confirmed. Apply the saved settings to use it.')});
	}
	for (const issue of values.issues ?? []) footer.append(element('p', translated(issue), 'quiet'));
	const restart = context.operations['package.' + detail.id + '.restart'];
	if (restart && chosen === 'global') {
		context.settingsForm(footer, {operation: 'package.' + detail.id + '.restart', descriptor: restart, values: {revision: values.revision}, title: translated('Force Service Restart'),
			submit: restart.label, api: context.api, signal: context.signal, danger: true, saved: receipt => context.saved(receipt?.message ?? 'Settings applied.')});
	}
}

async function status(context) {
	const {target, detail, pages, api, signal} = context;
	target.append(linkTabs('FRR', pages.filter(page => glyphs[page.id]).map(page => ({title: page.menuTitle ?? page.title, href: page.path, current: page.id === detail.id, icon: glyphs[page.id]}))));
	const query = new URLSearchParams(location.search);
	const protocol = query.get('protocol') ?? '';
	const params = new URLSearchParams();
	for (const key of ['protocol', 'filter', 'limit']) if (query.get(key)) params.set(key, query.get(key));
	const values = params.size ? await api.request('/api/v1/packages/frr-status', {query: params, signal}) : detail.values;
	if (signal.aborted) return;
	const navigation = pillTabs(translated('FRR protocols'));
	const link = (id, label) => {
		const item = tab(label, location.pathname + (id ? '?protocol=' + id : ''));
		item.dataset.page = '';
		if (id === protocol) item.setAttribute('aria-current', 'page');
		return item;
	};
	navigation.append(link('', translated('Overview')));
	for (const [id, view] of Object.entries(values.views)) if (view.enabled) navigation.append(link(id, translated(view.label)));
	target.append(navigation);
	const form = element('form');
	form.method = 'get';
	const filter = element('input');
	filter.type = 'search';
	filter.name = 'filter';
	filter.value = query.get('filter') ?? '';
	filter.maxLength = 64;
	filter.setAttribute('aria-label', translated('Filter'));
	const limit = element('select');
	limit.name = 'limit';
	limit.setAttribute('aria-label', translated('Limit'));
	for (const value of ['0', '10', '50', '100', '200']) limit.add(new Option(value === '0' ? translated('All lines') : value, value));
	limit.value = query.get('limit') ?? '0';
	const go = element('button', translated('Show'), 'secondary');
	go.type = 'submit';
	form.append(filter, limit, go);
	form.addEventListener('submit', event => {
		event.preventDefault();
		const next = new URLSearchParams();
		if (protocol) next.set('protocol', protocol);
		if (filter.value) next.set('filter', filter.value);
		if (limit.value !== '0') next.set('limit', limit.value);
		const anchor = element('a');
		anchor.href = location.pathname + (next.size ? '?' + next : '');
		anchor.dataset.page = '';
		target.append(anchor);
		anchor.click();
		anchor.remove();
	});
	target.append(form);
	if (values.message) target.append(element('p', translated(values.message), 'quiet'));
	if (!values.sections.length && !values.message) target.append(element('p', translated('No routing protocol is enabled.'), 'quiet'));
	for (const entry of values.sections) {
		const box = element('details');
		box.open = entry.open;
		box.append(element('summary', translated(entry.title)));
		box.append(element('pre', entry.output));
		target.append(box);
	}
	void tabs;
}

export function renderPage(context) {
	return context.detail.id === 'frr-status' ? status(context) : configuration(context);
}
