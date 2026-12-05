/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {registerForm} from '/assets/shared/commands.js';
import {certificateField, choices, el, errorOutput, gateRawFields, labeled, linkTabs} from '/assets/shared/settings-form.js';
import {message as translated} from '/assets/shared/language.js';

function tabs(active) {
	return linkTabs('Syslog-ng', [
		{title: 'General', href: '/services/syslog-ng', current: active === 'syslog-ng', icon: 'sliders'},
		{title: 'Log Viewer', href: '/services/syslog-ng/log-viewer', current: active === 'syslog-ng-log', icon: 'table'},
	]);
}

export function renderPage({target, detail, operations, api, signal, settingsForm, facts, table, saved}) {
	target.append(tabs(detail.id));
	if (detail.id === 'syslog-ng-log') {
		renderLogViewer({target, detail, api, signal});
		return;
	}
	const {values} = detail;
	const status = values.status;
	if (status) {
		const states = {running: 'Running', stopped: 'Stopped', disabled: 'Disabled', unavailable: 'Unavailable'};
		target.append(el('h2', translated('Receiver status')), facts([['State', states[status.state] ?? 'Unavailable']]));
		if (status.listeners?.length) {
			target.append(table(['Interface', 'Address'], status.listeners.map(row => [row.role.toUpperCase(), row.address])));
		}
		if ((status.revision || values.enabled) && status.revision !== values.revision) {
			target.append(el('p', translated('Saved settings are awaiting approval.')));
		}
	} else target.append(el('p', translated('Settings are saved as a draft. Service activation is pending.')));
	const save = operations['package.syslog-ng.save'];
	if (!save) {
		target.append(el('h2', translated('Saved settings')), facts([
			['Receiver', values.enabled ? 'Enabled in draft' : 'Disabled'],
			['Interfaces', values.roles.map(role => role.toUpperCase()).join(', ') || 'None'],
			['Transport', values.protocol.toUpperCase() + ' / ' + values.port],
			['Log file', values.logDirectory + '/' + values.logFile],
			['Archive interval', values.archiveFrequency],
			['Compression', values.compress ? values.compression : 'Off'],
		]));
		return;
	}
	const roles = new Map(values.availableBindings.map(row => [row.role, row]));
	const descriptor = {...save, choiceLabels: {
		protocol: {udp: 'UDP', tcp: 'TCP', tls: 'TLS'},
		objects: {type: {options: 'Options', source: 'Source', destination: 'Destination', log: 'Log', filter: 'Filter', parser: 'Parser', rewrite: 'Rewrite', template: 'Template'}},
		archiveFrequency: {daily: 'Daily', weekly: 'Weekly', monthly: 'Monthly'},
		compression: {gz: 'Gzip', bz2: 'Bzip2'},
	}};
	const certificates = values.availableCertificates ?? {};
	const none = translated('None');
	const pick = (rows, kind) => Object.entries(rows ?? {}).map(([refid, descr]) => ({refid, descr, kind}));
	// An unselected authority or certificate is left out of the request (the server allows them only for TLS).
	const optional = editor => (value, spec, name, form) => {
		const built = editor(value, spec, name, form);
		const read = built.read;
		return {...built, read: () => read() || undefined};
	};
	const host = el('div');
	target.append(host);
	settingsForm(host, {operation: 'package.syslog-ng.save', descriptor, fieldEditors: {byName: {
			dca: optional(certificateField(pick(certificates.ca, 'ca'), {none, manage: '/system/certificates'})),
			certificate: optional(certificateField(pick(certificates.cert, 'cert'), {none, manage: '/system/certificates'}))
		}},
		values: {...values, availableRoles: [...roles.keys()],
			roleLabels: Object.fromEntries([...roles].map(([role, row]) => [role, row.label + ' (' + row.address + ')']))},
		title: 'General settings', submit: 'Save', api, signal,
		sections: [
			{title: 'Receiver', fields: ['enabled', 'roles', 'protocol', 'dca', 'certificate', 'port']},
			{title: 'Log storage', fields: ['logDirectory', 'logFile']},
			{title: 'Archives', fields: ['archiveFrequency', 'compress', 'compression', 'maxArchives']},
			{title: 'Configuration', fields: ['includeScl']},
			{title: 'Objects', fields: ['objects']},
		],
		saved: () => saved('Syslog-ng draft saved.')
	});
	gateRawFields(host, values.advanced, descriptor);
	if (values.advanced && !values.advanced.held) target.append(el('p', translated('Custom objects are read-only without the Syslog-ng advanced privilege.')));
	if (values.issues?.length) for (const issue of values.issues) target.append(el('p', translated(issue)));
	const confirm = operations['package.syslog-ng.confirmAdvanced'];
	if (confirm && values.advanced?.held && values.advanced.present && !values.advanced.confirmed) {
		settingsForm(target, {operation: 'package.syslog-ng.confirmAdvanced', descriptor: confirm, values: {revision: values.revision}, title: translated('Confirm advanced content'),
			submit: confirm.label, api, signal, danger: true, saved: () => saved('The advanced content is confirmed. Apply the saved settings to use it.')});
	}
	const apply = operations['package.syslog-ng.apply'];
	if (apply) settingsForm(target, {operation: 'package.syslog-ng.apply', descriptor: apply, values,
		title: 'Apply saved settings', submit: 'Apply', api, signal, saved: () => saved('Syslog-ng settings applied.')});
}

function renderLogViewer({target, detail, api, signal}) {
	const fields = detail.queryFields;
	const form = el('form');
	const filter = el('input');
	filter.type = 'search';
	filter.maxLength = fields.filter.maxBytes;
	labeled(form, fields.filter.label, filter);
	const filterError = errorOutput('filter');
	filterError.id = 'syslog-ng-log-filter-error';
	filter.setAttribute('aria-describedby', filterError.id);
	form.append(filterError);

	const mode = choices(fields.mode, 'include', {include: 'Include matches', exclude: 'Exclude matches'});
	labeled(form, fields.mode.label, mode);
	const archives = choices(fields.archives, 'current', {current: 'Current log', include: 'Include archives'});
	labeled(form, fields.archives.label, archives);
	const limit = el('input');
	limit.type = 'number';
	limit.value = '50';
	limit.min = fields.limit.min;
	limit.max = fields.limit.max;
	labeled(form, fields.limit.label, limit);
	form.append(errorOutput('limit'), errorOutput());
	const submit = el('button', translated('Filter logs'));
	submit.type = 'submit';
	submit.disabled = true;
	form.append(submit);
	const results = el('section');
	results.setAttribute('aria-live', 'polite');
	target.append(form, results);

	function show(values) {
		results.replaceChildren();
		if (values.state !== 'ready') {
			results.append(el('p', translated('No approved log file is available.')));
			return;
		}
		if (values.partial || values.reasons.length) results.append(el('p', translated('Showing part of the selected logs.')));
		results.append(values.rows.length ? el('pre', values.rows.join('\n')) : el('p', translated('No matching log entries.')));
	}

	show(detail.values);
	registerForm(form, {descriptor: {encoding: 'json', fields}, signal, computed: {
		filter: () => filter.value || undefined, mode: () => mode.value, archives: () => archives.value, limit: () => limit.valueAsNumber
	}, async execute(criteria) {
		const reply = await api.request('/api/v1/packages/syslog-ng-log', {query: new URLSearchParams(criteria), signal});
		if (!signal.aborted) show(reply.values);
	}});
}
