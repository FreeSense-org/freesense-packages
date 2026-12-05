/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {formatDateTime, message} from '/assets/shared/language.js';
import {editorDialog, withHelp} from '/assets/shared/settings-form.js';
import {button, el} from '/assets/shared/ui.js';
import {facts} from '/assets/shared/page-parts.js';

const help = {
	enable: 'Runs the CrowdSec engine and blocks inbound traffic from every address with an active decision. The list is refreshed every minute.',
	community: 'Also blocks the addresses of the CrowdSec community blocklist. Leave off to block only what this engine decided itself.'
};

const sections = [{title: 'Protection', icon: 'firewall', fields: ['enable', 'community']}];

function count(value) {
	return new Intl.NumberFormat(document.documentElement.lang).format(value);
}

/** The outcome of a background job as one line: when it ran and whether it worked. */
function jobLine(job, ok, failed) {
	if (!job) return message('Not run yet');
	const when = formatDateTime(job.time);
	return job.ok ? message(ok, {time: when, count: job.count ?? 0}) : message(failed, {time: when, reason: job.message ? message(job.message) : ''});
}

export function renderPage({target, detail, operations, settingsForm, serviceToggle, saved, api, signal}) {
	const values = detail.values, status = values.status, p = 'package.crowdsec.';
	const enrolled = operations[p + 'enroll'];
	if (values.enable && status.state === 'stopped') {
		target.append(el('p', message('CrowdSec is enabled but not running. Check its log, or start it again with Save.')));
	}
	if (status.state === 'unavailable') target.append(el('p', message('CrowdSec runs on the firewall only; its state is not available here.')));
	if (values.firewall && !values.firewall.ok) {
		target.append(el('p', message('The firewall could not load the CrowdSec block rule: {reason}', {reason: values.firewall.message})));
	}
	const summary = el('section');
	summary.append(el('h2', message('CrowdSec summary')), facts([
		['Engine', values.engine || message('Unavailable')],
		['Enforcement', message('Block inbound traffic from decision addresses') + ' (' + message('Table {name}', {name: values.table}) + ')'],
		['Active decisions', values.decisions === null ? (status.running ? message('Could not be read') : message('Not running')) : count(values.decisions)],
		['Blocklist refresh', jobLine(values.sync, 'Refreshed at {time}: {count} addresses blocked', 'Failed at {time}. {reason}')]
	]));
	target.append(summary);
	const save = operations[p + 'save'];
	if (save) {
		const {form} = settingsForm(target, {operation: p + 'save', descriptor: withHelp(save, help), values, title: 'Settings', submit: 'Save', api, signal,
			sections, saved: () => saved(message('CrowdSec settings saved and applied.'))});
		serviceToggle(signal, {form, field: 'enable', name: 'CrowdSec', enabled: values.enable, running: {running: true, stopped: false}[status.state] ?? null});
	} else {
		target.append(el('h2', message('Saved settings')), facts([['Enable', values.enable ? message('Enabled') : message('Disabled')]]));
	}
	const metrics = el('section');
	metrics.append(el('h2', message('Metrics')));
	if (values.metrics.length) {
		const text = el('pre', values.metrics.join('\n'));
		text.tabIndex = 0;
		metrics.append(text);
	} else {
		metrics.append(el('p', status.running ? message('CrowdSec returned no metrics yet.') : message('Metrics are shown while CrowdSec is running.')));
	}
	target.append(metrics);
	if (enrolled) {
		const row = el('p');
		row.append(button(message('Enroll in console'), () => {
			const editor = editorDialog({host: target, signal}, body => {
				body.append(el('p', message('Links this engine to your account at app.crowdsec.net, so its alerts and decisions show up there.')));
				settingsForm(body, {operation: p + 'enroll', descriptor: enrolled, values: {token: ''}, api, signal, title: 'Enroll in the CrowdSec console', submit: 'Enroll',
					saved: () => { editor.close(); saved(message('Enrollment requested. Accept the engine in the CrowdSec console to finish.')); }});
			});
		}));
		target.append(row);
	}
}
