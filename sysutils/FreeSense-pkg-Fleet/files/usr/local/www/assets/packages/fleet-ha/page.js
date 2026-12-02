/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {message as t} from '/assets/shared/language.js';
import {recordList} from '/assets/shared/record-list.js';
import {editorDialog, rowCommand} from '/assets/shared/settings-form.js';
import {badge, el} from '/assets/shared/ui.js';

export function renderPage({target, detail, operations, settingsForm, api, signal, saved}) {
	const {pairs, available, revision} = detail.values;
	const create = 'package.fleet-ha.pair', remove = 'package.fleet-ha.unpair';
	const choices = Object.keys(available);
	const done = () => saved(t('Fleet HA pairs updated.'));
	function pair() {
		const dialog = editorDialog({host:target, signal}, body => {
			const op = operations[create];
			const fields = {...op.fields};
			for (const name of ['left','right']) fields[name] = {...fields[name], type:'enum', choices};
			settingsForm(body, {operation:create, descriptor:{...op, fields, choiceLabels:{left:available,right:available}},
				api, signal, title:t('Pair firewalls'), submit:t('Pair firewalls'), values:{revision,left:choices[0],right:choices[1]},
				saved:() => { dialog.close(); done(); }});
		});
	}
	function readings(pair) {
		const cell = el('div');
		if (!pair.addresses.length) return t('No observations');
		for (const row of pair.addresses) {
			cell.append(el('div', t('{address} (VHID {vhid})', row)), el('small',
				t('{first}: {left} / {second}: {right}', {first:pair.left, left:t(row.left ?? 'Unknown'), second:pair.right, right:t(row.right ?? 'Unknown')})));
			if (pair.addresses.length > 1) cell.append(el('small', t(row.state)));
		}
		return cell;
	}
	function observed(pair) {
		const cell = el('div');
		for (const [member, at] of [[pair.left,pair.leftAt],[pair.right,pair.rightAt]]) {
			cell.append(el('div', t('{member}: {when}', {member,when:at ? new Date(at * 1000).toLocaleString() : t('Unknown')})));
		}
		return cell;
	}
	recordList(target, {pageKey:'page', headingIcon:'network', title:t('HA pairs'), search:t('Search HA pairs'), signal, rows:pairs,
		noun:t('pair'), nouns:t('pairs'), empty:t('No HA pairs.'), text:p => [p.left,p.right,p.status,...p.addresses.map(a=>a.address)].join(' '),
		columns:[{title:t('Firewalls'), cell:p => [p.left,p.right].join(' / ')},
			{title:t('Status'), cell:p => badge(t(p.status),p.status === 'Healthy' ? 'pass' : p.status === 'Dual masters' || p.status === 'No master' ? 'block' : 'warn')},
			{title:t('Shared addresses'),cell:readings}, {title:t('Observed'),cell:observed}],
		create:operations[create] && choices.length >= 2 && {label:t('Pair firewalls'), open:pair},
		actions:operations[remove] && (p => [rowCommand({command:remove, descriptor:operations[remove], values:{revision,id:p.id}, api, signal,
			icon:'delete', label:t('Remove pair'), confirmation:t('Remove the HA pair for {left} and {right}?',p), done, danger:true})])
	});
}
