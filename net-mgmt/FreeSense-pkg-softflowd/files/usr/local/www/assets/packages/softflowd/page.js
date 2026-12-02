/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {registerForm} from '/assets/shared/commands.js';
import {card, choices, el, errorOutput, formActions, hint, labeled, listEditor, panel} from '/assets/shared/settings-form.js';
import {message as translated} from '/assets/shared/language.js';

const names = {
	version: {psamp: 'PSAMP', '10': '10 (IPFIX)'},
	flowtracking: {ether: 'MAC Address', vlan: 'VLAN', full: 'Full', proto: 'Proto', ip: 'IP'},
	flowtimestamp: {sec: 'Seconds', milli: 'Milliseconds', micro: 'Microseconds', nano: 'Nanoseconds', omit: 'None'}
};
const timeoutLabels = {general: 'General', maxlife: 'Maximum Lifetime', expint: 'Expire Interval', tcp: 'TCP',
	tcp_rst: 'TCP RST', tcp_fin: 'TCP FIN', udp: 'UDP'};

function group(form, title) {
	const box = panel(title);
	form.append(box);
	return box;
}

function settings(target, descriptor, values, api, signal, saved) {
	const form = el('form'), computed = {}, controls = {};
	const main = group(form, 'General Settings'), timeouts = group(form, 'Timeout Values');
	timeouts.append(hint(translated('Enter seconds, or leave a timeout empty to use the daemon default. Zero disables Maximum Lifetime or Expire Interval.')));
	for (const [name, spec] of Object.entries(descriptor.fields)) {
		if (name === 'revision') { computed.revision = () => values.revision; continue; }
		const parent = name.startsWith('timeout_') ? timeouts : main;
		const output = errorOutput(name); output.id = 'softflowd-error-' + name;
		if (name === 'roles') {
			const editor = listEditor(name, spec, values.roles, values.availableRoles, values.roleDevices, values.roleLabels);
			parent.append(editor.group, hint(translated('Each selected interface gets its own capture index, starting at 1 in the order shown.')), output);
			computed.roles = editor.read;
			continue;
		}
		const control = spec.type === 'enum' ? choices(spec, values[name], names[name]) : el('input');
		if (spec.type === 'boolean') {
			control.type = 'checkbox'; control.checked = name === 'enabled' && !values.configured ? true : Boolean(values[name]);
		} else if (spec.type !== 'enum') {
			control.type = spec.type === 'integer' ? 'number' : 'text'; control.value = values[name] ?? '';
			if (spec.min !== undefined) control.min = spec.min;
			if (spec.max !== undefined) control.max = spec.max;
			if (name === 'maxflows') control.placeholder = '8192';
		}
		control.dataset.computed = name; control.setAttribute('aria-describedby', output.id);
		controls[name] = labeled(parent, spec.label, control);
		computed[name] = () => {
			if (control.disabled || (!spec.required && control.value === '')) return undefined;
			if (spec.type === 'boolean') return control.checked;
			return spec.type === 'integer' ? control.valueAsNumber : control.value;
		};
		parent.append(output);
		if (name === 'version') parent.append(hint(translated('PSAMP exports packet samples to the selected collector.')));
	}
	const sync = () => {
		controls.biflows.disabled = controls.version.value !== '10';
		controls.biflows.parentElement.hidden = controls.biflows.disabled;
	};
	controls.version.addEventListener('change', sync); sync();
	const submit = el('button', translated('Save')); submit.type = 'submit'; submit.disabled = true;
	form.append(formActions(submit)); target.append(form);
	registerForm(form, {descriptor, computed, signal, async execute(body) {
		await api.request(descriptor.path, {method: descriptor.method, command: 'package.softflowd.save', body, signal});
		if (!signal.aborted) await saved('softflowd settings saved.');
	}});
}

export function renderPage({target, detail, operations, api, signal, settingsForm, facts, saved}) {
	const values = detail.values;
	const status = values.status;
	const overview = card('Service status');
	overview.append(facts([['Exporter', {
		running:'Running',stopped:'Stopped',disabled:'Disabled',unavailable:'Unavailable'}[status.state] ?? 'Unavailable']]));
	target.append(overview);
	if (values.configured && status.state !== 'unavailable' && status.revision !== values.revision) {
		overview.append(el('p', translated('Saved settings are awaiting approval. Review the collector and capture indices before applying.')));
	}
	if (status.workers.length) overview.append(facts(status.workers.map(worker => ['Active index ' + worker.index, worker.role + ' (' + worker.device + ')'])));
	if (values.indices.length) {
		const indices = card('Configured interface indices');
		indices.append(facts(values.indices.map(row => [String(row.index),
			(values.roleLabels[row.role] ?? row.role) + ' (' + row.device + ')' + (row.current ? '' : ' — assignment changed')])));
		target.append(indices);
	}
	if (operations['package.softflowd.save']) settings(target, operations['package.softflowd.save'], values, api, signal, saved);
	else {
		target.append(el('h2', translated('General Settings')), facts([
			['Enable softflowd', values.enabled ? 'Enabled' : 'Disabled'], ['Interface', values.roles.join(', ') || 'None'],
			['Host', values.host ?? 'Unconfigured'], ['Port', values.port ?? 'Unconfigured'], ['Sample', values.sample],
			['Max Flows', values.maxflows ?? '8192 (default)'], ['Hop Limit', values.hoplimit ?? 'Default'],
			['NetFlow version', names.version[values.version] ?? values.version], ['Bidirectional Flow', values.biflows ? 'Yes' : 'No'],
			['Flow Tracking Level', names.flowtracking[values.flowtracking]], ['Flow Timestamp Precision', names.flowtimestamp[values.flowtimestamp]]
		]), el('h2', translated('Timeout Values')), facts(Object.entries(timeoutLabels).map(([name,label]) => [label, values['timeout_'+name] ?? 'Default'])));
	}
	if (operations['package.softflowd.apply']) settingsForm(target, {operation:'package.softflowd.apply', descriptor:operations['package.softflowd.apply'],
		values, title:'Apply saved settings', submit:'Apply', api, signal, saved:() => saved('softflowd settings applied.')});
}
