/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {message} from '/assets/shared/language.js';
import {recordList} from '/assets/shared/record-list.js';
import {editorDialog, rowCommand} from '/assets/shared/settings-form.js';
import {badge, el, iconButton} from '/assets/shared/ui.js';
import {table} from '/assets/shared/page-parts.js';

const examples = [
	['||example.org^', 'Blocks example.org and all its subdomains.'],
	['||example.org^$client=192.168.1.20', 'Blocks it for one client only.'],
	['||example.org^$dnstype=AAAA', 'Blocks only its IPv6 answers.'],
	['/^ads?[0-9]*\\./', 'Blocks domains matching the regular expression (ad1.server.com, ads42.net).'],
	['@@||trusted.com^', 'Allows trusted.com and its subdomains, even when a list blocks them.'],
	['127.0.0.1 tracker.com', 'Hosts-file format: answers tracker.com with the given address.'],
	['! comment', 'A comment; ignored.']
];

export function renderPage({target, detail, operations, settingsForm, saved, api, signal}) {
	const values = detail.values, p = 'package.threatshield-rules.';
	const rules = p + 'rulesSave', save = p + 'rewriteSave', toggle = p + 'rewriteToggle', remove = p + 'rewriteDelete';
	const done = text => () => saved(message(text));
	const counts = values.counts;
	target.append(el('p', message('{block} block rules, {allow} allow rules, {hosts} hosts lines, {comment} comments', counts)));
	if (operations[rules]) {
		settingsForm(target, {operation: rules, title: 'Custom rules', submit: 'Save rules', api, signal, values, textareas: ['custom_rules'],
			descriptor: operations[rules], saved: done('Custom rules saved and applied.')});
	}
	target.append(el('h2', message('Syntax examples')), table(['Rule', 'Effect'], examples.map(([rule, effect]) => [rule, message(effect)])));
	function edit(rewrite) {
		const editor = editorDialog({host: target, signal}, body => {
			settingsForm(body, {operation: save, descriptor: operations[save], api, signal, title: 'DNS rewrite', submit: 'Save rewrite',
				values: {revision: values.revision, domain: '', answer: '', ...rewrite}, hidden: {index: () => rewrite?.index},
				saved: () => { editor.close(); done('Rewrite saved.')(); }});
		});
	}
	recordList(target, {rows: values.rewrites, title: message('DNS rewrites'), headingIcon: 'dns', search: message('Search rewrites'), noun: message('rewrite'), nouns: message('rewrites'),
		empty: message('No DNS rewrites yet.'), signal, text: r => r.domain + ' ' + r.answer,
		footnote: message('Threat Shield answers these names itself. *.example.lan matches every subdomain; an IP address answers A or AAAA, a host name answers as an alias (CNAME).'),
		columns: [{title: message('Domain'), cell: r => r.domain, sort: true}, {title: message('Type'), cell: r => r.type},
			{title: message('Answer'), cell: r => r.answer}, {title: message('Status'), cell: r => badge(r.enabled ? 'On' : 'Off', r.enabled ? 'pass' : 'neutral')}],
		create: operations[save] && {label: message('Add rewrite'), open: () => edit(null)},
		actions: r => [
			...(operations[toggle] ? [rowCommand({icon: r.enabled ? 'pause' : 'play', label: message(r.enabled ? 'Turn off {name}' : 'Turn on {name}', {name: r.domain}), command: toggle,
				descriptor: operations[toggle], values: {revision: values.revision, index: r.index}, api, signal, done: done('Rewrite saved.')})] : []),
			...(operations[save] ? [iconButton('edit', message('Edit {name}', {name: r.domain}), () => edit(r))] : []),
			...(operations[remove] ? [rowCommand({icon: 'delete', label: message('Remove {name}', {name: r.domain}), command: remove, descriptor: operations[remove],
				values: {revision: values.revision, index: r.index}, confirmation: message('Remove the rewrite for {name}?', {name: r.domain}), api, signal,
				done: done('Rewrite saved.'), danger: true})] : [])
		]});
}
