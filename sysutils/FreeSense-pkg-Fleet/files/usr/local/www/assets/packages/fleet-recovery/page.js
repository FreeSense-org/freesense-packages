/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {message as t} from '/assets/shared/language.js';
import {recordList} from '/assets/shared/record-list.js';
import {editorDialog, multiselectField, rowCommand} from '/assets/shared/settings-form.js';
import {badge, button, el, modal, modalFooter} from '/assets/shared/ui.js';

const date = value => new Date(value * 1000).toLocaleString(document.documentElement.lang);
const megabytes = value => (value / 1048576).toFixed(1) + ' MB';

export function renderPage({target, detail, operations, settingsForm, saved, api, signal}) {
	const {peers, targets, replicaTargets, recoveryCreated, replicaRevision: revision, selfBackup, fresh} = detail.values;
	const cmd = op => 'package.fleet-recovery.' + op;
	const labels = new Map(targets.map(item => [item.value, item.value === 'all' ? t('All firewalls') : item.label]));
	const refresh = () => saved(t('Recovery settings refreshed.'));

	function showKey(key) {
		const dialog = modal({host: target, signal});
		const heading = el('h2', t('Your recovery key'));
		const output = el('code', key);
		output.setAttribute('data-fs-recovery-key', '');
		dialog.dialog.append(heading, el('p', t('Write this key down and keep it away from the controller. It is shown once and cannot be recovered.')), output,
			modalFooter(button(t('Close'), () => {dialog.close(); refresh();})));
		dialog.labelBy(heading);
		dialog.open();
	}

	if (fresh && operations[cmd('recover')]) settingsForm(target, {title: t('Recover this controller'), submit: t('Recover this controller'), operation: cmd('recover'),
		descriptor: operations[cmd('recover')], api, signal, values: {key: ''}, saved: () => saved(t('The controller was recovered. Firewalls reconnect on their next poll.'))});
	const status = el('p', recoveryCreated
		? t('A recovery key was created on {date}.', {date: date(recoveryCreated)})
		: t('There is no recovery key yet. Without one, copies on other firewalls cannot rebuild a lost controller.'));
	const backup = el('p', selfBackup ? t('Latest controller backup: {date}.', {date: date(selfBackup)}) : t('The controller has not made a backup of itself yet.'));
	target.append(status, backup);
	const keyAction = operations[cmd('key')] && rowCommand({command: cmd('key'), descriptor: operations[cmd('key')], values: {revision}, icon: 'edit',
		label: t(recoveryCreated ? 'Create a new recovery key' : 'Create recovery key'), api, signal, confirmation: operations[cmd('key')].confirmation,
		done: receipt => showKey(receipt.key)});
	if (keyAction) target.append(keyAction);

	function edit() {
		const editor = editorDialog({host: target, signal}, body => settingsForm(body, {
			title: t('Firewalls that hold copies'), submit: t('Save copy targets'), operation: cmd('targets'), descriptor: operations[cmd('targets')], api, signal,
			values: {revision, targets: replicaTargets}, fieldEditors: {byName: {targets: multiselectField([...labels])}},
			saved: () => {editor.close(); refresh();}
		}));
	}
	const result = row => row.result ? badge(t(row.result), row.result === 'Synced' ? 'pass' : 'warn') : '—';
	recordList(target, {pageKey: 'page', rows: peers, signal, headingIcon: 'backup', title: t('Copies on other firewalls'), search: t('Search firewalls'),
		noun: t('firewall'), nouns: t('firewalls'), empty: t('No firewall holds copies.'),
		emptyDetail: t('Choose managed firewalls that have allowed controller copies with freesense-fleet replicas-enable.'),
		text: row => [row.label, row.result ?? ''].join(' '),
		create: operations[cmd('targets')] && {label: t('Choose firewalls'), open: edit},
		columns: [{title: t('Firewall'), cell: row => row.label}, {title: t('Last sync'), cell: row => row.time ? date(row.time) : '—'},
			{title: t('Result'), cell: result}, {title: t('Used'), cell: row => row.used === null ? '—' : megabytes(row.used) + (row.quota ? ' / ' + megabytes(row.quota) : '')}]});
}
