/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {message as t} from '/assets/shared/language.js';
import {recordList} from '/assets/shared/record-list.js';
import {editorDialog, withHelp} from '/assets/shared/settings-form.js';
import {actionLink, badge, button, el, errorOutput, helpNote, iconButton} from '/assets/shared/ui.js';

export function renderPage({target, detail, operations, settingsForm, saved, api, signal}) {
	const preview = 'package.fleet-users.preview', apply = 'package.fleet-users.apply';
	const groups=detail.values.groups ?? [], chosen=new URLSearchParams(location.search).get('group');
	const selected=groups.find(group=>String(group.group)===chosen);
	const start='package.fleet-users.startGroup', clear='package.fleet-users.clearGroup', member='package.fleet-users.previewMember';
	const summary = profile => profile ? t('{description} ({state})', {description: profile.description || t('No description'),
		state: t(profile.disabled ? 'Disabled' : 'Enabled')}) : t('Unavailable');
	function open(node, change) {
		const review = node.review, creating = change && review.result === 'Unclaimed';
		const command = change ? apply : preview;
		const descriptor = withHelp({...operations[command], fields: {...operations[command].fields}}, {
			name: 'Use fleet-user- followed by a lowercase name. An existing local account cannot be adopted.',
			password: 'Used only to create this account. The controller does not retain the password.'
		});
		if (change) {
			if (creating) {
				for (const key of ['password','confirm']) descriptor.fields[key] = {...descriptor.fields[key], required: true};
			} else {
				delete descriptor.fields.password;
				delete descriptor.fields.confirm;
			}
		}
		const modal = editorDialog({host:target, signal}, body => {
			if (change) {
				const source=groups.find(group=>group.group===review.group);
				if (source) body.append(el('p',t('Firewall group: {name}',{name:source.label})));
				body.append(el('p',t('Account on {firewall}: {name}', {firewall:node.label,name:review.desired.name})),
					el('p', t('Current account: {value}', {value: creating ? t('Unclaimed') : summary(review.current)})),
					el('p', t('Reviewed account: {value}', {value:summary(review.desired)})));
			}
			settingsForm(body, {operation:command, descriptor, api, signal, title:t(change ? 'Apply reviewed account' : 'Preview account'),
				submit:t(change ? 'Apply reviewed account' : 'Preview account'),
				hidden:{node:() => node.node,...(change ? {approval:()=>review.approval} : {})},
				values:change ? {} : {name:review?.desired.name ?? 'fleet-user-',description:review?.desired.description ?? '',disabled:review?.desired.disabled ?? false},
				saved: receipt => { modal.close(); saved(t(receipt.result)); }});
		});
	}
	const command=(key, body)=>api.request(operations[key].path,{method:operations[key].method,command:key,body,signal});
	if (selected) {
		target.append(actionLink(t('Group comparisons'),location.pathname+'?scope=groups','table'),el('h2',selected.label));
		const progress=el('output');progress.setAttribute('aria-live','polite');const error=errorOutput();
		let running=false,stop=false;
		const cancel=button(t('Stop comparison'),()=>{stop=true;cancel.disabled=true;});
		cancel.hidden=true;
		async function compare(group,run,members) {
			if (running) return;
			running=true;stop=false;cancel.hidden=false;cancel.disabled=false;error.textContent='';
			try {
				for (const [index,node] of members.entries()) {
					if (signal.aborted || stop) break;
					progress.textContent=t('Comparing {current} of {total}',{current:index+1,total:members.length});
					await command(member,{group,run,node});
				}
				if (!signal.aborted) saved(t(stop ? 'Group comparison stopped.' : 'Group comparison updated.'));
			} catch (failure) { if (!signal.aborted) error.textContent=failure.message; }
			finally { running=false;cancel.hidden=true;progress.textContent=''; }
		}
		function begin() {
			if (running) return;
			const editor=editorDialog({host:target,signal},body=>{
				body.append(helpNote(t('Compare one account on each managed member. Review and apply changes separately for each firewall.')));
				settingsForm(body,{operation:start,descriptor:operations[start],api,signal,title:t('Compare firewall group'),submit:t('Start comparison'),
					hidden:{group:()=>selected.group,revision:()=>selected.revision},values:{name:selected.desired?.name ?? 'fleet-user-',
						description:selected.desired?.description ?? '',disabled:selected.desired?.disabled ?? false},
					saved:async receipt=>{editor.close();await compare(receipt.group,receipt.run,receipt.members);}});
			});
		}
		if (selected.desired) target.append(el('p',t('Desired account: {name}, {value}',{name:selected.desired.name,value:summary(selected.desired)})));
		if (selected.skipped) target.append(el('p',t('Monitor members skipped: {count}',{count:selected.skipped})));
		target.append(progress,cancel,error);
		const pending=selected.members.filter(id=>!selected.observations[id]);
		const buttons=[];
		if (operations[start] && operations[member] && selected.members.length) buttons.push(button(t('Compare firewall group'),begin));
		if (selected.run && pending.length && operations[member]) buttons.push(button(t('Continue comparison'),()=>compare(selected.group,selected.run,pending)));
		if (selected.desired && operations[clear]) buttons.push(button(t('Clear group comparison'),async()=>{
			if (running || !window.confirm(t('Clear this comparison and its reviewed changes?'))) return;
			try { await command(clear,{group:selected.group,revision:selected.revision});saved(t('Group comparison cleared.')); }
			catch(failure) { if (!signal.aborted) error.textContent=failure.message; }
		}));
		const ids=new Set(selected.members);
		recordList(target,{pageKey:'page',title:t('Account drift'),rows:detail.values.nodes.filter(n=>ids.has(n.node)),signal,
			search:t('Search firewalls'),noun:t('firewall'),nouns:t('firewalls'),empty:t('No enrolled managed firewalls.'),buttons,
			text:n=>[n.label,t(selected.observations[n.node]?.result ?? 'Not compared')].join(' '),
			columns:[{title:t('Firewall'),cell:n=>n.label},{title:t('Comparison'),cell:n=>t(selected.observations[n.node]?.result ?? 'Not compared')},
				{title:t('Current account'),cell:n=>selected.observations[n.node]?.current ? summary(selected.observations[n.node].current) : '—'},
				{title:t('Observed'),cell:n=>selected.observations[n.node]?.time ? new Date(selected.observations[n.node].time*1000).toLocaleString(document.documentElement.lang) : '—'}],
			actions:selected.run && operations[member] && (n=>[
				iconButton('refresh',t('Compare {name}',{name:n.label}),()=>compare(selected.group,selected.run,[n.node])),
				...(n.review?.run===selected.run && n.review?.approval && operations[apply] ?
					[iconButton('check',t('Apply account on {name}',{name:n.label}),()=>open(n,true))] : [])])});
		return;
	}
	if (new URLSearchParams(location.search).get('scope')==='groups') {
		target.append(actionLink(t('All firewall accounts'),location.pathname,'table'));
		recordList(target,{pageKey:'page',title:t('Group comparisons'),rows:groups,signal,search:t('Search firewall groups'),noun:t('group'),nouns:t('groups'),
		text:g=>[g.label,g.desired?.name].join(' '),columns:[{title:t('Firewall group'),cell:g=>{
			const link=el('a',g.label);link.href=location.pathname+'?group='+g.group;link.dataset.page='';return link;}},
			{title:t('Account name'),cell:g=>g.desired?.name ?? '—'},{title:t('Managed firewalls'),cell:g=>String(g.members.length)},
			{title:t('Compared'),cell:g=>String(Object.keys(g.observations).length)},
			{title:t('Needs attention'),cell:g=>String(Object.values(g.observations).filter(row=>!['In sync','Applied'].includes(row.result)).length)}]});
		return;
	}
	if (groups.length) target.append(actionLink(t('Group comparisons'),location.pathname+'?scope=groups','table'));
	recordList(target, {pageKey:'page', rows:detail.values.nodes, title:t('Managed firewall accounts'), search:t('Search firewalls'), signal,
		empty:t('No enrolled managed firewalls.'), noun:t('firewall'), nouns:t('firewalls'),
		text:node => [node.label,node.review?.desired.name,node.review && t(node.review.result)].join(' '),
		columns:[{title:t('Firewall'),cell:node=>node.label}, {title:t('Account name'),cell:node=>node.review?.desired.name ?? '—'},
			{title:t('Comparison'),cell:node=>node.review ? badge(t(node.review.result),'info') : '—'},
			{title:t('Reviewed account'),cell:node=>node.review ? summary(node.review.desired) : '—'}],
		actions:operations[preview] && (node=>[iconButton('edit',t('Preview account on {name}',{name:node.label}),()=>open(node,false)),
			...(node.review?.approval && operations[apply] ? [iconButton('check',t('Apply account on {name}',{name:node.label}),()=>open(node,true))] : [])])});
}
