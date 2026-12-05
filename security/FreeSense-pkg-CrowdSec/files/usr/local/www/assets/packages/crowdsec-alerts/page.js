/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {message} from '/assets/shared/language.js';
import {recordList} from '/assets/shared/record-list.js';
import {badge, el} from '/assets/shared/ui.js';

export function renderPage({target, detail, signal}) {
	const values = detail.values;
	if (!values.running) {
		target.append(el('p', message('CrowdSec is not running, so no alerts can be shown.')));
	} else if (values.failed) {
		target.append(el('p', message('Could not read the CrowdSec alerts.')));
	}
	recordList(target, {rows: values.rows, title: message('Latest alerts'), headingIcon: 'warning', search: message('Search sources, scenarios'), noun: message('alert'),
		nouns: message('alerts'), signal, text: a => [a.source, a.scenario, a.country, a.asn].join(' '),
		empty: values.running ? message('No alerts yet.') : message('No alerts while CrowdSec is not running.'),
		columns: [
			{title: message('Source'), cell: a => a.source, sort: true},
			{title: message('Scenario'), cell: a => a.scenario, sort: true},
			{title: message('Country'), cell: a => a.country},
			{title: message('Network'), cell: a => a.asn},
			{title: message('Events'), cell: a => String(a.events)},
			{title: message('Decisions'), cell: a => a.simulated ? badge(message('Simulated'), 'warn') : String(a.decisions)},
			{title: message('Created'), cell: a => a.created ? new Date(a.created).toLocaleString(document.documentElement.lang) : ''}
		]});
}
