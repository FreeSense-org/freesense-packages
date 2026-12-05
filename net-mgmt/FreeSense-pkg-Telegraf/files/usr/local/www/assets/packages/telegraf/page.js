/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {registerForm} from '/assets/shared/commands.js';
import {card, choices, el, errorOutput, formActions, gateRawFields, hint, labeled, panel} from '/assets/shared/settings-form.js';
import {message as translated} from '/assets/shared/language.js';

const labels = {
	output: {influxdb: 'InfluxDB', elasticsearch: 'Elasticsearch', graphite: 'Graphite'},
	transport: {http: 'HTTP', https: 'HTTPS'},
	elasticsearchTransport: {http: 'HTTP', https: 'HTTPS'}
};
const defaults = {influxdb: 8086, elasticsearch: 9200, graphite: 2003};
// Text areas: one entry per line (hosts) or the directives as typed.
const textareas = ['pingHosts', 'rawConfig'];
const statusLabels = {running: 'Running', stopped: 'Stopped', disabled: 'Disabled', degraded: 'Degraded', unavailable: 'Unavailable'};

function group(form, title) {
	const fieldset = panel(title);
	form.append(fieldset);
	return fieldset;
}

function editor(target, values, descriptor, api, signal, saved) {
	const form = el('form');
	const general = group(form, 'Agent Settings');
	const destination = group(form, 'Output');
	const influx = group(form, 'InfluxDB');
	const elastic = group(form, 'Elasticsearch');
	const graphite = group(form, 'Graphite');
	const monitors = group(form, 'Monitors');
	const extra = group(form, 'Additional configuration');
	const controls = {};
	const computed = {revision: () => values.revision};
	const fields = {
		enabled: general, interval: general, shortHostname: general,
		output: destination, host: destination, port: destination, insecureSkipVerify: destination,
		transport: influx, database: influx, username: influx, password: influx,
		elasticsearchTransport: elastic, prefix: graphite, timeout: graphite,
		haproxy: monitors, haproxyPort: monitors, netstat: monitors, ping: monitors, pingHosts: monitors, rawConfig: extra
	};
	for (const [name, spec] of Object.entries(descriptor.fields)) {
		if (name === 'revision') continue;
		const current = values[name];
		const input = spec.type === 'enum' ? choices(spec, current, labels[name]) : el(textareas.includes(name) ? 'textarea' : 'input');
		if (textareas.includes(name)) {
			input.value = Array.isArray(current) ? current.join('\n') : current ?? '';
			input.rows = name === 'rawConfig' ? 8 : 4;
			input.spellcheck = false;
			input.autocomplete = 'off';
		} else if (spec.type === 'boolean') {
			input.type = 'checkbox';
			input.checked = current === true;
		} else if (spec.sensitive) {
			input.type = 'password';
			input.autocomplete = 'new-password';
			input.spellcheck = false;
		} else if (spec.type !== 'enum') {
			input.type = spec.type === 'integer' ? 'number' : 'text';
			input.value = current ?? '';
			if (spec.min !== undefined) input.min = spec.min;
			if (spec.max !== undefined) input.max = spec.max;
			if (spec.maxChars !== undefined) input.maxLength = spec.maxChars;
		}
		const error = errorOutput(name);
		error.id = 'telegraf-' + name + '-error';
		input.setAttribute('aria-describedby', error.id);
		input.dataset.computed = name;
		controls[name] = labeled(fields[name], spec.label, input);
		fields[name].append(error);
		computed[name] = () => {
			if (input.matches(':disabled') || (!spec.required && spec.type !== 'boolean' && input.value === '')) return undefined;
			if (name === 'pingHosts') {
				const hosts = input.value.split(/\s+/).filter(Boolean);
				return hosts.length ? hosts : undefined;
			}
			if (spec.type === 'integer') return input.valueAsNumber;
			if (spec.type === 'boolean') return input.checked;
			return input.value;
		};
	}
	const credential = hint(translated('InfluxDB credentials require HTTPS with certificate verification.'));
	influx.append(credential);
	if (values.hasPassword) influx.append(hint(translated('Leave Password blank to retain it for the same collector and user.')));
	let output = controls.output.value;
	const sync = () => {
		const selected = controls.output.value;
		if (selected !== output && (controls.port.value === '' || controls.port.valueAsNumber === defaults[output])) {
			controls.port.value = defaults[selected];
		}
		output = selected;
		if (selected === 'influxdb') {
			controls.transport.value ||= 'http';
			controls.database.value ||= 'telegraf';
		}
		influx.disabled = influx.hidden = selected !== 'influxdb';
		elastic.disabled = elastic.hidden = selected !== 'elasticsearch';
		if (selected === 'elasticsearch') controls.elasticsearchTransport.value ||= 'http';
		const secure = selected === 'graphite' ? false : (selected === 'influxdb' ? controls.transport : controls.elasticsearchTransport).value === 'https';
		controls.insecureSkipVerify.disabled = controls.insecureSkipVerify.parentElement.hidden = !secure;
		if (!secure) controls.insecureSkipVerify.checked = false;
		controls.haproxyPort.disabled = controls.haproxyPort.parentElement.hidden = !controls.haproxy.checked;
		controls.pingHosts.disabled = controls.pingHosts.parentElement.hidden = !controls.ping.checked;
		graphite.disabled = graphite.hidden = selected !== 'graphite';
		const tls = selected === 'influxdb' && controls.transport.value === 'https';
		for (const name of ['username', 'password']) {
			controls[name].disabled = !tls;
			controls[name].parentElement.hidden = !tls;
		}
		if (!tls) controls.password.value = '';
	};
	controls.output.addEventListener('change', sync);
	for (const name of ['transport', 'elasticsearchTransport', 'haproxy', 'ping']) controls[name].addEventListener('change', sync);
	sync();
	const submit = el('button', translated('Save'));
	submit.type = 'submit';
	submit.disabled = true;
	form.append(formActions(submit));
	target.append(form);
	gateRawFields(form, values.advanced, descriptor);
	registerForm(form, {descriptor, computed, signal, async execute(body) {
		await api.request(descriptor.path, {method: descriptor.method, command: 'package.telegraf.save', body, signal});
		if (!signal.aborted) await saved('Telegraf draft saved.');
	}});
}

export function renderPage({target, detail, operations, api, signal, settingsForm, facts, saved}) {
	const values = detail.values;
	const status = values.status ?? {};
	const rows = [['State', statusLabels[status.state] ?? 'Unavailable']];
	if (status.output) {
		const host = status.output.host.includes(':') ? '[' + status.output.host + ']' : status.output.host;
		rows.push(['Approved collector', host + ':' + status.output.port], ['Transport', status.output.transport.toUpperCase()]);
	}
	if (status.inputs?.length) rows.push(['Active inputs', status.inputs.join(', ')]);
	const overview = card('Telegraf status');
	overview.append(facts(rows));
	target.append(overview);
	if (status.state !== 'unavailable' && (status.revision || values.enabled) && status.revision !== values.revision) {
		overview.append(el('p', translated('Saved settings are awaiting approval.')));
	}
	const command = operations['package.telegraf.save'];
	if (command) editor(target, values, command, api, signal, saved);
	else target.append(el('h2', translated('Saved settings')), facts([
		['Agent', values.enabled ? 'Enabled' : 'Disabled'],
		['Update interval', values.interval + ' seconds'],
		['Short hostname', values.shortHostname ? 'Enabled' : 'Disabled'],
		['Netstat monitor', values.netstat ? 'Enabled' : 'Disabled'],
		['HAProxy', values.haproxy ? 'Enabled' : 'Disabled'], ['Ping monitor', values.ping ? values.pingHosts.join(', ') : 'Disabled'],
		['Output', labels.output[values.output] ?? values.output],
		['Collector', values.host || 'Unconfigured'], ['Port', values.port],
		...(values.output === 'influxdb' ? [['Database', values.database], ['Transport', labels.transport[values.transport]]]
			: [['Prefix', values.prefix], ['Timeout', values.timeout + ' seconds']])
	]));
	if (values.advanced && !values.advanced.held) {
		target.append(el('p', translated('The additional configuration is read-only without the Telegraf advanced privilege.')));
	}
	for (const issue of values.issues ?? []) target.append(el('p', translated(issue)));
	const confirm = operations['package.telegraf.confirmAdvanced'];
	if (confirm && values.advanced?.held && values.advanced.present && !values.advanced.confirmed) {
		settingsForm(target, {operation: 'package.telegraf.confirmAdvanced', descriptor: confirm, values: {revision: values.revision}, title: 'Confirm advanced content',
			submit: confirm.label, api, signal, danger: true, saved: () => saved('The advanced content is confirmed. Apply the saved settings to use it.')});
	}
	const apply = operations['package.telegraf.apply'];
	if (apply) settingsForm(target, {operation: 'package.telegraf.apply', descriptor: apply, values,
		title: 'Apply saved settings', submit: 'Apply', api, signal, saved: () => saved('Telegraf settings applied.')});
}
