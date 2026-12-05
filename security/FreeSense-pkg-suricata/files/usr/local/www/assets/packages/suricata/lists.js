/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {message} from '/assets/shared/language.js';
import {recordList} from '/assets/shared/record-list.js';
import {editorDialog, rowCommand} from '/assets/shared/settings-form.js';
import {el, iconButton} from '/assets/shared/ui.js';
import {done} from './common.js';

/** Pass lists and suppress lists: the same page of name, description and a text body. */
export function renderPage({target, detail, operations, settingsForm, saved, api, signal}) {
	const values = detail.values, pass = detail.id === 'suricata-passlist', p = 'package.' + detail.id + '.';
	const save = p + 'listSave', remove = p + 'listDelete';
	const body = pass ? 'addresses' : 'rules';
	if (pass) {
		target.append(el('p', message('Hosts on a pass list are never blocked. A pass list also sets the home net or the external net of an interface. The default list covers the local networks, the WAN addresses, gateways, DNS servers and virtual IPs ({count} addresses).', {count: values.default.count})));
	} else {
		target.append(el('p', message('One entry per line: suppress gen_id 1, sig_id 2000, or event_filter, rate_filter and threshold lines. Lines starting with # are comments.')));
	}
	function edit(list) {
		const editor = editorDialog({host: target, signal}, form => {
			settingsForm(form, {operation: save, descriptor: operations[save], api, signal, title: pass ? 'Pass list' : 'Suppress list', submit: 'Save', textareas: [body],
				alwaysSubmit: ['descr'], values: {revision: values.revision, name: '', descr: '', [body]: '', ...(list ? {...list, [body]: pass ? list.addresses.join('\n') : list.rules} : {}),
					...(pass && !list ? {localnets: true, wanips: true, wangateips: true, wandnsips: true, vips: true, vpnips: true} : {})},
				hidden: {index: () => list?.index}, saved: () => { editor.close(); done(saved, message('The list was saved.'))(); }});
		});
	}
	recordList(target, {rows: values.lists, title: pass ? message('Pass lists') : message('Suppress lists'), headingIcon: pass ? 'pass' : 'block', search: message('Search the lists'),
		noun: message('Suricata list'), nouns: message('Suricata lists'), empty: message('No lists yet.'), signal, text: l => l.name + ' ' + l.descr,
		columns: [{title: message('Name'), cell: l => l.name, sort: true}, {title: message('Description'), cell: l => l.descr},
			{title: pass ? message('Addresses') : message('Entries'), cell: l => String(pass ? l.resolved : l.entries)}, {title: message('Used by'), cell: l => String(l.usedBy)}],
		create: operations[save] && {label: message('Add a list'), open: () => edit(null)},
		actions: l => [...(operations[save] ? [iconButton('edit', message('Edit {name}', {name: l.name}), () => edit(l))] : []),
			...(operations[remove] ? [rowCommand({icon: 'delete', label: message('Remove {name}', {name: l.name}), command: remove, descriptor: operations[remove],
				values: {revision: values.revision, index: l.index}, confirmation: operations[remove].confirmation, api, signal, done: done(saved, message('List removed.')), danger: true})] : [])]});
}
