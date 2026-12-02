/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {registerForm} from '/assets/shared/commands.js';
import {choices, el, errorOutput, labeled} from '/assets/shared/settings-form.js';
import {message as translated} from '/assets/shared/language.js';

export function renderLogViewer({target, detail, api, signal}) {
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
	const limit = el('input');
	limit.type = 'number';
	limit.value = '50';
	limit.min = fields.limit.min;
	limit.max = fields.limit.max;
	labeled(form, fields.limit.label, limit);
	form.append(errorOutput('limit'), errorOutput());
	const submit = el('button', translated('Refresh'));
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
		if (values.partial || values.reasons.length) results.append(el('p', translated('Showing part of the current log.')));
		results.append(values.rows.length ? el('pre', values.rows.join('\n')) : el('p', translated('No matching log entries.')));
	}

	show(detail.values);
	registerForm(form, {descriptor: {encoding: 'json', fields}, signal, computed: {
		filter: () => filter.value || undefined, mode: () => mode.value, limit: () => limit.valueAsNumber
	}, async execute(criteria) {
		const reply = await api.request('/api/v1/packages/syslog-ng-log', {query: new URLSearchParams(criteria), signal});
		if (!signal.aborted) show(reply.values);
	}});
}
