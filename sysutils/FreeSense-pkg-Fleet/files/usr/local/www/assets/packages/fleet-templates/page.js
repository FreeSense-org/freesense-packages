/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {message as t} from '/assets/shared/language.js';
import {recordList} from '/assets/shared/record-list.js';
import {editorDialog, multiselectField, rowCommand} from '/assets/shared/settings-form.js';
import {actionLink, badge, el, iconButton} from '/assets/shared/ui.js';

export function renderPage({target, detail, settingsForm, operations, saved, api, signal}) {
	const params = new URLSearchParams(location.search);
	const time = params.get('kind') === 'time';
	const listPath = location.pathname + (time ? '?kind=time' : '');
	const {templates, nodes, targets, revision, zones = []} = time ? (detail.values.time ?? detail.values) : detail.values;
	const operation = name => 'package.fleet-templates.' + name + (time ? 'Time' : '');
	const text = (dns, ntp) => t(time ? ntp : dns);
	const domainLinks = el('nav');
	domainLinks.setAttribute('aria-label', t('Template type'));
	for (const [label, href, active] of [[t('DNS templates'),location.pathname,!time],[t('Time templates'),location.pathname + '?kind=time',time]]) {
		const link = actionLink(label, href, active ? 'check' : 'table');
		if (active) link.setAttribute('aria-current','page');
		domainLinks.append(link);
	}
	target.append(domainLinks);
	const byId = new Map(templates.map(template => [template.id, template]));
	const choices = targets.map(({value, label}) => [value, value === 'all' ? t('All firewalls') : label]);
	const targetLabels = new Map(choices);
	const save = operation('save'), remove = operation('delete');
	function edit(template) {
		const editor = editorDialog({host: target, signal}, body => {
			const descriptor = operations[save];
			const fields = {...descriptor.fields};
			if (time) fields.timezone = {...fields.timezone,type:'enum',choices:zones};
			settingsForm(body, {operation: save, descriptor: {...descriptor,fields}, api, signal,
				title: template ? t('Edit {name}', {name: template.name}) : text('Add DNS template', 'Add time template'), submit: text('Save DNS template', 'Save time template'),
				values: {revision, name: '', dnsservers: [], dnsallowoverride: false, timezone: 'Etc/UTC', timeservers: [], targets: [], ...template},
				hidden: {template: () => template?.id}, fieldEditors: {byName: {targets: multiselectField(choices)}},
				saved: () => { editor.close(); saved(text('DNS template saved.', 'Time template saved.')); }});
		});
	}
	const targetNames = template => template.targets.map(target => targetLabels.get(target) ?? target).join(', ');
	const selected = byId.get(new URLSearchParams(location.search).get('template'));
	const summary = snapshot => time ? [snapshot.timezone, ...(snapshot.timeservers ?? [])].filter(Boolean).join(' · ') || '—' : snapshot.dnsservers.join(', ') + ' · ' + (snapshot.dnsallowoverride ? t('WAN DNS allowed') : t('WAN DNS disabled'));
	const assigned = id => nodes.filter(node => node.templates.includes(id));
	const templateLink = item => {
		const link = el('a', item.name);
		link.href = listPath + (time ? '&template=' : '?template=') + encodeURIComponent(item.id);
		link.dataset.page = '';
		return link;
	};
	if (!selected) {
		recordList(target, {pageKey: 'page', rows: templates, headingIcon: time ? 'clock' : 'dns', title: text('DNS templates', 'Time templates'), search: t('Find templates'), noun: t('template'), nouns: t('templates'),
			signal, empty: text('No DNS templates.', 'No time templates.'), text: item => [item.name, ...(time ? [item.timezone, ...item.timeservers] : item.dnsservers), targetNames(item)].join(' '),
			columns: [{title: t('Name'), cell: templateLink}, {title: t('Targets'), cell: targetNames},
				{title: text('Desired DNS', 'Desired time settings'), cell: summary}, {title: t('Firewalls'), cell: item => String(assigned(item.id).length)}],
			create: operations[save] && {label: text('Add DNS template', 'Add time template'), open: () => edit(null)},
			actions: operations[save] && (item => [
				iconButton('edit', t('Edit {name}', {name: item.name}), () => edit(item)),
				...(operations[remove] ? [rowCommand({command: remove, descriptor: operations[remove], icon: 'delete', label: t('Delete {name}', {name: item.name}),
					values: {revision, template: item.id}, api, signal, danger: true, confirmation: text('Delete this DNS template?', 'Delete this time template?'), done: () => saved(text('DNS template deleted.', 'Time template deleted.'))})] : [])
			])});
		return;
	}

	target.append(actionLink(t('All templates'), listPath, 'table'), el('h2', selected.name), el('p', summary(selected)));
	const command = (op, node, template, label, icon) => {
		const key = operation(op);
		return rowCommand({command: key, descriptor: operations[key], icon, label,
			values: {node: node.node, template, revision, ...(op === 'apply' ? {token: node.preview.token} : {})}, api, signal,
			confirmation: op === 'apply' ? t(time ? 'Apply these time settings to {name}?' : 'Apply these DNS settings to {name}?', {name: node.label}) : '',
			done: () => saved(text('DNS operation finished.', 'Time operation finished.'))});
	};
	// Each row shows exactly the observation used for this node's apply button.
	const panel = el('section');
	target.append(panel);
	const rows = nodes.filter(node => node.templates.includes(selected.id) || node.claims.includes(selected.id));
	const outcome = node => {
		if (node.templates.length > 1) return badge(t('Conflicting assignments'), 'warn');
		if (!node.result || node.lastTemplate !== selected.id) return '—';
		const tone = ['In sync', 'Applied','Released'].includes(node.result) ? 'pass'
			: ['Different', 'Unclaimed','Delivery unconfirmed','Ownership conflict','Refused','Release required'].includes(node.result) ? 'warn' : 'neutral';
		return badge(t(node.result), tone);
	};
	recordList(panel, {pageKey: 'page', rows, headingIcon: time ? 'clock' : 'dns', title: text('DNS synchronization', 'Time synchronization'), search: t('Search firewalls'), noun: t('firewall'), nouns: t('firewalls'),
		signal, empty: t('No managed firewalls.'), text: node => [node.label, node.result].join(' '),
		columns: [{title: t('Firewall'), cell: node => node.label},
			{title: text('Observed DNS', 'Observed time settings'), cell: node => node.preview && node.lastTemplate === selected.id ? summary(node.preview) : '—'},
			{title: text('Desired DNS', 'Desired time settings'), cell: node => node.templates.includes(selected.id) ? summary(selected) : '—'},
			{title: t('Last result'), cell: outcome},
			{title: t('Last checked'), cell: node => node.at && node.lastTemplate === selected.id ? new Date(node.at * 1000).toLocaleString(document.documentElement.lang) : '—'}],
		actions: operations[operation('preview')] && (node => {
			const template = selected.id, actions = [];
			if (node.templates.length !== 1 || node.templates[0] !== template) {
				if (node.claims.includes(template)) actions.push(command('preview', node, template, t('Check release of {name}', {name: selected.name}), 'search'));
				return actions;
			}
			actions.push(command('preview', node, template, t('Preview {name}', {name: node.label}), 'search'));
			if (node.preview && ['Different', 'Unclaimed'].includes(node.result) && operations[operation('apply')]) {
				actions.push(command('apply', node, template, t('Apply to {name}', {name: node.label}), 'apply'));
			}
			return actions;
		})});
}
