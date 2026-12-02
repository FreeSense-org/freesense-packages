/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {message as t} from '/assets/shared/language.js';
import {recordList} from '/assets/shared/record-list.js';
import {editorDialog, rowCommand} from '/assets/shared/settings-form.js';
import {addButton, button, el, helpNote, iconButton, labeled} from '/assets/shared/ui.js';
import {table} from '/assets/shared/page-parts.js';

const files = {'fleet-join.conf':'Installer seed', 'user-data':'Cloud-init', 'fleet.img':'FAT image', 'operator-code':'Operator code'};

export function renderPage({target, detail, operations, api, signal, settingsForm, saved}) {
	const {peers, exports, revision} = detail.values;
	const operation = 'package.fleet-factory.create';
	const descriptor = operations[operation];
	const feedback = el('p');
	feedback.setAttribute('role','status');

	function create() {
		editorDialog({host:target, signal}, body => {
			const fields = {...descriptor.fields, peer:{...descriptor.fields.peer, type:'enum', choices:peers}};
			settingsForm(body, {
				operation, descriptor:{...descriptor, fields, choiceLabels:{role:{monitor:'Monitor',managed:'Managed'},
					mode:{attended:'Attended',pin:'PIN',unattended:'Unattended',automatic:'Automatic'}}},
				api, signal, values:{revision, peer:peers[0], hours:24, role:'monitor', mode:'attended'},
				title:t('Create Factory invitation'), submit:t('Create invitation'), saved:()=>saved(t('Factory invitation created.'))
			});
		});
	}
	const preview = 'package.fleet-factory.previewBatch', generate = 'package.fleet-factory.createBatch';
	function batch(draft = {}) {
		const editor = editorDialog({host:target, signal}, body => {
			body.append(helpNote(t('Enter up to 16 firewalls, one per line. Use the header label,peer,serial,instance. Each peer must be approved on the enrollment listener.')));
			const file = el('input');
			file.type = 'file'; file.accept = '.csv,text/csv';
			labeled(body,t('Load a CSV file'),file);
			const issue = el('p'); issue.setAttribute('role','alert'); body.append(issue);
			settingsForm(body, {operation:preview, descriptor:{...operations[preview],choiceLabels:{role:{monitor:'Monitor',managed:'Managed'},
				mode:{attended:'Attended',pin:'PIN',unattended:'Unattended',automatic:'Automatic'}}},
				values:{revision,hours:24,role:'monitor',mode:'attended',devices:'label,peer,serial,instance\n',...draft}, textareas:['devices'],api,signal,
				title:t('Create Factory batch'), submit:t('Preview batch'), saved:receipt=>{editor.close();review(receipt);}});
			file.addEventListener('change',async()=>{
				const source=file.files[0]; if (!source) return;
				if (source.size>8192) { issue.textContent=t('The CSV file exceeds 8192 bytes.'); return; }
				try {
					const csv=await source.text(); if (signal.aborted || !body.isConnected) return;
					const input=body.querySelector('textarea');input.value=csv;input.dispatchEvent(new Event('input',{bubbles:true}));issue.textContent='';
				} catch { issue.textContent=t('The CSV file could not be read.'); }
			});
		});
	}
	function review(receipt) {
		const settings=receipt.settings;
		const editor = editorDialog({host:target,signal}, body=>{
			body.append(el('p',t('Batch {name}: {role}, {mode}, {hours} hours.',{name:settings.batch,role:t(settings.role),mode:t(settings.mode),hours:settings.hours})),
				table([t('Firewall'),t('Peer'),t('Appliance serial'),t('Instance ID')],receipt.rows.map(row=>[row.label,row.peer,row.serial || '—',row.instance || '—'])));
			body.append(button(t('Edit batch'),()=>{editor.close();batch(settings);}));
			const values={...settings,review:receipt.review};
			settingsForm(body,{operation:generate,descriptor:operations[generate],api,signal,values,
				hidden:Object.fromEntries(Object.entries(values).map(([field,value])=>[field,()=>value])),
				title:t('Create reviewed batch'),submit:t('Create reviewed batch'),
				saved:result=>saved(t('Created {count} Factory invitations.',{count:result.created}))});
		});
	}
	function download(row, file) {
		const label = t('{file} for {name}', {file:t(files[file]), name:row.label});
		const action = iconButton(file === 'operator-code' ? 'key' : 'download',label,async()=>{
			action.disabled = true;
			try {
				await api.download(detail.download,row.reference+'-'+file,signal);
				feedback.textContent = '';
			} catch (error) {
				if (!signal.aborted) feedback.textContent = error.message;
			} finally { action.disabled = false; }
		});
		return action;
	}
	recordList(target, {
		pageKey:'page',
		rows:exports, title:t('Deployment Factory'), signal, search:t('Search firewalls'), noun:t('invitation'), nouns:t('invitations'),
		empty:t('No open Factory exports.'), text:r=>[r.label,r.batch,r.peer,r.role,r.mode].join(' '),
		columns:[{title:t('Firewall'),cell:r=>r.label}, {title:t('Batch'),cell:r=>r.batch || '—'}, {title:t('Peer'),cell:r=>r.peer}, {title:t('Role'),cell:r=>t(r.role)},
			{title:t('Mode'),cell:r=>t(r.mode)}, {title:t('Expires'),cell:r=>new Date(r.expires*1000).toLocaleString(document.documentElement.lang)}],
		buttons:operations[preview] && operations[generate] && peers.length ? [addButton(t('Create Factory batch'),()=>batch(),'secondary')] : [],
		create:descriptor && peers.length ? {label:t('Create invitation'),open:create} : null,
		actions:detail.download && (row=>row.files.map(file=>download(row,file)))
	});
	const withdraw = 'package.fleet-factory.withdrawBatch';
	if (detail.values.batches?.length && operations[withdraw]) {
		recordList(target,{rows:detail.values.batches,signal,pageKey:'batchPage',searchKey:'batchQ',title:t('Open batches'),
			search:t('Search batches'),noun:t('batch'),nouns:t('batches'),empty:t('No open batches.'),text:row=>[row.name,...row.labels].join(' '),
			columns:[{title:t('Batch'),cell:row=>row.name},{title:t('Firewalls'),cell:row=>row.labels.join(', ')},{title:t('Waiting invitations'),cell:row=>String(row.count)}],
			actions:row=>[rowCommand({icon:'delete',danger:true,label:t('Withdraw waiting invitations'),command:withdraw,descriptor:operations[withdraw],
				values:{id:row.id,revision:row.revision},api,signal,confirmation:t('Withdraw the {count} waiting invitations in {name}?',{count:row.count,name:row.name}),
				done:()=>saved(t('Waiting invitations withdrawn.'))})]});
	}
	if (!peers.length) target.append(el('p',t('Configure the enrollment listener and its approved peers to create invitations.')));
	if (exports.length) target.append(el('p',t('Name the installer seed fleet-join.conf. Deliver the operator code separately.')));
	target.append(feedback);
}
