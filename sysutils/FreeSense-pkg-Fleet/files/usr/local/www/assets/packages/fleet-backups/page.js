/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {message as t} from '/assets/shared/language.js';
import {recordList} from '/assets/shared/record-list.js';
import {editorDialog, multiselectField, rowCommand} from '/assets/shared/settings-form.js';
import {actionLink, badge, button, choices, el, iconButton, labeled, modal, modalFooter} from '/assets/shared/ui.js';

export function renderPage({target, detail, settingsForm, table, operations, saved, api, signal}) {
	const {policy, nodes, archives, revision, sets, targets} = detail.values;
	const view = new URLSearchParams(location.search).get('view');
	const cmd = op => 'package.fleet-backups.' + op;
	const time = value => new Date(value * 1000).toLocaleString(document.documentElement.lang);
	const act = (op, values, icon, label, confirmation = '') => rowCommand({
		command: cmd(op), descriptor: operations[cmd(op)], values, icon, label, api, signal, confirmation,
		danger: op === 'delete' || op === 'deleteSet', done: () => saved(t('Backup archive refreshed.'))
	});
	if (view === 'sets') {
		const labels = new Map(targets.map(item => [item.value,item.value === 'all' ? t('All firewalls') : item.label]));
		const names = set => set.targets.map(id => labels.get(id)).filter(Boolean).join(', ');
		const edit = set => {
			const editor = editorDialog({host:target, signal},body => settingsForm(body,{
				title:set ? t('Edit {name}',{name:set.name}) : t('Add a backup set'), submit:t('Save backup set'),
				operation:cmd('saveSet'), descriptor:operations[cmd('saveSet')], api, signal,
				values:{revision,name:set?.name ?? '',targets:set?.targets ?? [],...(set?.policy ?? policy)},
				hidden:{set:() => set?.id},fieldEditors:{byName:{targets:multiselectField([...labels])}},
				saved:() => {editor.close();saved(t('Backup sets updated.'));}
			}));
		};
		recordList(target,{pageKey:'page', headingIcon:'backup', title:t('Backup sets'), rows:sets, signal, search:t('Search backup sets'),
			noun:t('set'), nouns:t('sets'), empty:t('No backup sets.'), text:set => [set.name,names(set)].join(' '),
			buttons:[actionLink(t('Archived configurations'),location.pathname,'table')],
			create:operations[cmd('saveSet')] && {label:t('Add a backup set'),open:() => edit(null)},
			columns:[{title:t('Name'),cell:set => set.name},{title:t('Targets'),cell:names},
				{title:t('Keep the newest'),cell:set => String(set.policy.last)},
				{title:t('Days'),cell:set => String(set.policy.daily)},{title:t('Weeks'),cell:set => String(set.policy.weekly)},
				{title:t('Months'),cell:set => String(set.policy.monthly)}],
			actions:operations[cmd('saveSet')] && (set => [
				iconButton('edit',t('Edit {name}',{name:set.name}),() => edit(set)),
				...(operations[cmd('deleteSet')] ? [act('deleteSet',{revision,set:set.id},'delete',t('Delete {name}',{name:set.name}),t('Delete this set and apply the remaining retention rules?'))] : [])
			])});
		return;
	}
	if (view === 'collection') {
		recordList(target, {pageKey: 'page', rows:nodes, signal, headingIcon:'backup', title:t('Backup collection'), search:t('Search firewalls'), noun:t('firewall'), nouns:t('firewalls'),
			empty:t('No managed firewalls.'), emptyDetail:t('Allow configuration backup on each managed firewall before collecting its configuration.'),
			buttons:[actionLink(t('Archived configurations'),location.pathname,'table')],
			text:n => [n.label,n.last ? t(n.last.result) : ''].join(' '),
			columns:[{title:t('Firewall'),cell:n => n.label},{title:t('Last collection'),cell:n => n.last ? time(n.last.time) : '—'},
				{title:t('Last result'),cell:n => n.last ? badge(t(n.last.result),['Collected','Unchanged'].includes(n.last.result) ? 'pass' : 'warn') : '—'}],
			actions:operations[cmd('collect')] && (n => [act('collect',{node:n.node},'download',t('Collect backup for {name}',{name:n.label}))])});
		return;
	}
	const buttons = [actionLink(t('Backup collection'),location.pathname+'?view=collection','download'),
		actionLink(t('Backup sets'),location.pathname+'?view=sets','backup')];
	if (operations[cmd('retention')]) buttons.push(button(t('Edit retention'),() => {
		const editor = editorDialog({host:target, signal},body => settingsForm(body,{
			title:t('Backup retention'), submit:t('Save retention'), operation:cmd('retention'),descriptor:operations[cmd('retention')], values:{revision,...policy}, api, signal,
			saved:() => {editor.close();saved(t('Backup archive refreshed.'));}
		}));
	}));
	const feedback = el('p');
	feedback.setAttribute('role','status');
	function compare(row, versions) {
		const dialog = modal({host:target, signal, className:'is-wide'});
		const heading = el('h2',t('Compare backups for {name}',{name:row.label}));
		dialog.dialog.append(heading);
		dialog.labelBy(heading);
		const filenames = versions.map(item => item.filename);
		const labels = Object.fromEntries(versions.map(item => [item.filename,time(item.time)+' · '+item.bytes+' '+t('bytes')+' · '+item.filename.slice(7,15)]));
		const previous = versions.find(item => item.time <= row.time) ?? versions[0];
		const other = choices({choices:filenames},previous.filename,labels);
		dialog.dialog.append(el('p',t('Selected version: {date}',{date:time(row.time)})));
		labeled(dialog.dialog,t('Compare against'),other);
		const output = el('div'), status = el('p');
		status.setAttribute('role','status');
		const compareButton = button(t('Compare versions'),async () => {
			compareButton.disabled = true;
			other.disabled = true;
			output.replaceChildren();
			status.textContent = t('Comparing configurations…');
			try {
				const query = new URLSearchParams({first:other.value,second:row.filename});
				const response = await api.request('/api/v1/packages/fleet-backups',{query,signal});
				if (signal.aborted || !dialog.isOpen) return;
				const changes = response.values.changes;
				status.textContent = changes.length ? t('Changed configuration areas') : t('The configurations are identical.');
				if (changes.length) output.append(table([t('Configuration area'),t('Change')],changes.map(item => [t(item.area),t(item.change)])));
			} catch(e) { if (!signal.aborted && dialog.isOpen) status.textContent = e.message; }
			finally {compareButton.disabled = false;other.disabled = false;}
		},'');
		dialog.dialog.append(status,output,modalFooter(button(t('Close'),() => dialog.close()),compareButton));
		dialog.open();
	}
	async function restorePreview(row) {
		const dialog = modal({host:target, signal, className:'is-wide'});
		const heading = el('h2',t('Restore preview for {name}',{name:row.label}));
		const status = el('p'), output = el('div');
		status.setAttribute('role','status');
		status.textContent = t('Reading the current configuration from the enrolled firewall…');
		dialog.dialog.append(heading,el('p',t('Full configuration · archived {date}',{date:time(row.time)})),status,output,
			el('p',t('This preview compares configuration areas. Interface availability, service startup and recovery after reboot require separate checks.')),
			modalFooter(button(t('Close'),() => dialog.close())));
		dialog.labelBy(heading);
		dialog.open();
		try {
			const query = new URLSearchParams({preview:row.filename,node:row.node});
			const {values} = await api.request('/api/v1/packages/fleet-backups',{query,signal});
			if (signal.aborted || !dialog.isOpen) return;
			status.textContent = t('Archive integrity and active enrollment verified at {date}.',{date:time(values.checked)});
			output.append(el('h3',t('Changes from the current configuration')));
			if (values.changes.length) output.append(table([t('Configuration area'),t('Change')],values.changes.map(c => [t(c.area),t(c.change)])));
			else output.append(el('p',t('The configurations are identical.')));
		} catch(e) { if (!signal.aborted && dialog.isOpen) status.textContent = e.message; }
	}
	function rowActions(row) {
		const actions = [], fields = {revision, filename:row.filename};
		if (detail.download) actions.push(iconButton('download',t('Download configuration for {name}',{name:row.label}),async () => {
			try { await api.download(detail.download,row.filename,signal); feedback.textContent=''; }
			catch(e) { if (!signal.aborted) feedback.textContent=e.message; }
		}));
		if (detail.download) {
			if (nodes.some(n => n.node===row.node)) actions.push(iconButton('backup',t('Preview restore for {name}',{name:row.label}),() => restorePreview(row)));
			const versions = archives.filter(item => item.node === row.node && item.filename !== row.filename);
			if (versions.length) actions.push(iconButton('search',t('Compare backups for {name}',{name:row.label}),() => compare(row,versions)));
		}
		if (operations[cmd('pin')]) actions.push(act('pin',fields,'edit',
			t(row.pinned ? 'Unpin backup for {name}' : 'Pin backup for {name}',{name:row.label})));
		if (row.deletable && operations[cmd('delete')]) actions.push(act('delete',fields,'delete',t('Delete backup for {name}',{name:row.label}),t('Delete this archived configuration?')));
		return actions;
	}
	const retention = row => row.pinned ? t('Pinned') : t('Retention policy');
	recordList(target, {pageKey: 'page', rows:archives, signal, buttons, headingIcon:'backup', title:t('Archived configurations'), search:t('Search backups'), noun:t('backup'), nouns:t('backups'),
		empty:t('No archived configurations.'), text:row => [row.label,time(row.time),retention(row)].join(' '),
		columns:[{title:t('Firewall'),cell:row => row.label},{title:t('Collected at'),cell:row => time(row.time)},
			{title:t('Bytes'),cell:row => String(row.bytes)},{title:t('Retention'),cell:row => row.pinned ? badge(retention(row),'info') : retention(row)}],
		actions:(detail.download || operations[cmd('pin')] || operations[cmd('delete')]) && rowActions});
	target.append(el('p',t('Keep the newest {last} per firewall and the latest per day for {daily} days, per week for {weekly} weeks and per month for {monthly} months.',policy)), feedback);
}
