/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {message as t} from '/assets/shared/language.js';
import {recordList} from '/assets/shared/record-list.js';
import {editorDialog, multiselectField, rowCommand} from '/assets/shared/settings-form.js';
import {actionLink, badge, button, card, choices, el, iconButton, labeled, rowActions, stepper} from '/assets/shared/ui.js';

const views = {approvals:'Pending approvals', firewalls:'Enrolled firewalls', invitations:'Open invitations', settings:'Controller settings',guide:'Setup guide'};

export function renderPage({target, detail, operations, settingsForm, table, api, signal, saved}) {
	const values = detail.values;
	const op = name => 'package.fleet-controller.' + name;
	const done = () => saved(t('Fleet settings updated.'));
	const has = name => Boolean(operations[op(name)]);
	const firstRun = !values.enabled && !values.nodes.length && !values.requests.length && !values.invitations.length && has('settings');
	const view = new URLSearchParams(location.search).get('view') ?? (firstRun ? 'guide' : 'approvals');
	const select = choices({choices:Object.keys(views)}, view, Object.fromEntries(Object.entries(views).map(([k,v])=>[k,t(v)])));
	const holder = el('div');
	labeled(holder, t('View'), select);
	target.append(holder);
	select.addEventListener('change', () => {
		const url = new URL(location.href);
		url.searchParams.set('view', select.value);
		url.searchParams.delete('q');
		url.searchParams.delete('page');
		history.pushState(null, '', url.pathname + url.search);
		window.dispatchEvent(new PopStateEvent('popstate'));
	}, {signal});

	function listenerSettings(host, setup = false) {
		settingsForm(host, {operation:op('settings'),descriptor:operations[op('settings')], alwaysSubmit:setup ? ['peer'] : [],
			values:{revision:values.endpointRevision,enabled:setup && firstRun ? true : values.enabled,peer:values.peer || undefined,
				port:values.port,overlay:values.overlay,tunnelPort:values.tunnelPort},
			title:t('Enrollment listener and management tunnel'),submit:t('Save settings'),api,signal,
			saved:() => {
				if (setup) history.replaceState(history.state,'',location.pathname+'?view=guide');
				done();
			}});
	}
	function command(name, label, icon, fields, confirmation = '') {
		return rowCommand({command:op(name), descriptor:operations[op(name)], label, icon,
			values:fields, confirmation, danger:Boolean(confirmation), api, signal, done});
	}
	function review(request) {
		const name = request.role === 'managed' ? 'approveManaged' : 'approve';
		if (!has(name)) return [];
		return [iconButton('check',t('Review {name}',{name:request.label}),()=>editorDialog({host:target, signal}, body => {
			body.append(el('p',[request.label, request.hostname, t(request.role)].join(' \u00b7 ')));
			settingsForm(body, {operation:op(name), descriptor:operations[op(name)], hidden:{reference:()=>request.reference},
				values:{revision:values.revision}, title:t('Compare the number shown on the firewall'),
				submit:t(operations[op(name)].label), api, signal, saved:done});
		}))];
	}
	function records(title, rows, columns, actions, empty) {
		recordList(target, {pageKey:'page', rows, title:t(title), signal, search:t('Search firewalls'), noun:t('firewall'), nouns:t('firewalls'),
			empty:t(empty), headingIcon:'network', text:r=>[r.label,r.hostname,r.role,r.state].filter(Boolean).join(' '),
			columns:columns.map(([title,cell])=>({title:t(title),cell})), actions});
	}
	if (view === 'guide') {
		const steps = [{label:t('Configure listener'),icon:'system'}, {label:t('Confirm firewall rules'),icon:'firewall'}, {label:t('Enroll a firewall'),icon:'network'}];
		const ready = values.enabled && !values.bindingChanged && Boolean(values.address);
		const observed = ready && values.listener === 'Listening';
		const stage = observed ? 2 : ready ? 1 : 0;
		const guide = card(t('Set up this controller'),{icon:'guide'});
		const navigation = el('div'), content = el('div');
		guide.append(navigation,content);
		target.append(guide);
		function show(index) {
			navigation.replaceChildren(stepper(steps,index,{label:t('Controller setup steps'),go:show}));
			content.replaceChildren();
			if (index === 0) {
				content.append(el('p',t('Choose the firewalls that may enroll on the assigned static LAN IPv4 address. Saving settings records the listener configuration.')));
				if (observed) content.append(el('p',t('Changing the active listener settings stops the listener until you apply the new configuration.')));
				if (values.bindingChanged) content.append(el('p',t('The assigned LAN changed. Review the listener before applying.')));
				if (has('settings')) listenerSettings(content,true);
				if (ready) content.append(button(t('Review firewall rules'),()=>show(1)));
			} else if (index === 1) {
				content.append(el('p',t('In Firewall > Rules, add an ordinary LAN IPv4 pass rule for each listed flow. Apply the rules and confirm the active policy.')));
				const peers = values.peer.split(',').map(p => p.trim()).filter(Boolean);
				const choice = choices({choices:peers},peers[0]);
				labeled(content,t('Show rules for'),choice);
				const rules = el('div');
				const display = () => {
					const flows = [['TCP',choice.value,values.address,String(values.port)]];
					if (values.overlay) flows.push(['UDP',choice.value,values.address,String(values.tunnelPort)]);
					rules.replaceChildren(table([t('Protocol'),t('Source'),t('Destination'),t('Destination port')],flows));
				};
				choice.addEventListener('change',display,{signal});display();
				content.append(rules,el('p',t('Each source and destination must be one exact host. Put the pass rule before overlapping LAN decisions and resolve overlapping inbound floating or group rules.')),
					el('p',t('Use the destination port alone. Leave source port, gateway, schedule and advanced rule options unset.')),
					el('p',t('The assigned LAN must be up and own this address exclusively. The listener checks the running PF policy when you apply.')),
					el('p',t('Enrollment listener: {state}',{state:t(values.listener)})));
				if (has('start')) content.append(rowCommand({command:op('start'),descriptor:operations[op('start')],label:t('Apply listener'),
					icon:'check',values:{revision:values.endpointRevision},api,signal,done:()=>{history.replaceState(history.state,'',location.pathname+'?view=guide');done();}}));
				if (observed) content.append(button(t('Review enrollment'),()=>show(2)));
			} else {
				content.append(el('p',t('Enrollment listener: {state}',{state:t(values.listener)})),
					el('p',t('Create a one-time invitation in Deployment Factory. On the firewall you want to enroll, open System > Central Management to join.')),
					el('p',t('After enrollment, choose the callback path under Fleet connections.')),
					el('p',t('For attended enrollment, compare the six-digit number on the firewall before approving its requested role.')),
					table([t('Enrollment check'),t('Count')],[[t('Open invitations'),String(values.invitations.length)],
						[t('Pending approvals'),String(values.requests.filter(r=>r.state==='pending').length)],[t('Enrolled firewalls'),String(values.nodes.length)],
						[t('Firewalls with a verified connection'),String(values.nodes.filter(node=>node.management==='Online').length)]]));
				const links = rowActions(actionLink(t('Pending approvals'),location.pathname+'?view=approvals','check'),
					actionLink(t('Enrolled firewalls'),location.pathname+'?view=firewalls','network'));
				content.append(links);
				api.request('/api/v1/packages',{signal}).then(items=>{
					if (!signal.aborted && links.isConnected && Array.isArray(items) && items.some(item=>item.id==='fleet-factory')) {
						links.prepend(actionLink(t('Deployment Factory'),'/system/fleet/factory','download'));
					}
				}).catch(()=>{
					if (signal.aborted || !links.isConnected) return;
					const unavailable = el('p',t('Deployment Factory availability could not be checked.'));
					unavailable.setAttribute('role','status');
					content.append(unavailable);
				});
			}
		}
		show(stage);
		return;
	}
	const label = ['Firewall', n => n.label], host = ['Hostname', n => n.hostname];
	const role = ['Role', n => badge(t(n.role), n.role === 'managed' ? 'warn' : 'neutral')];
	if (view === 'firewalls') {
		records(views.firewalls,values.nodes,[label,host,role,['Management connection',n=>t(n.management)]],
			has('remove') && (n=>[command('remove',t('Remove {name}',{name:n.label}),'delete',{revision:values.revision,node:n.node},
				t('Remove {name} from the controller? Use Leave on the firewall to clear its local membership.',{name:n.label}))]),'No enrolled firewalls.');
	} else if (view === 'invitations') {
		records(views.invitations,values.invitations,[label,role,['Expires',n=>new Date(n.expires*1000).toLocaleString(document.documentElement.lang)]],
			has('withdraw') && (r=>[command('withdraw',t('Withdraw invitation'),'delete',{revision:values.revision,reference:r.reference},
				t('Withdraw the invitation for {name}?',{name:r.label}))]),'No open invitations.');
	} else if (view === 'settings') {
		const settings = card(t('Controller settings'), {icon:'system'});
		settings.append(el('p',t('Enrollment listener: {state}',{state:t(values.listener)})));
		if (values.bindingChanged) settings.append(el('p',t('The assigned LAN changed. Review the listener before applying.')));
		if (values.address) settings.append(el('p',t('Enrollment address {address}',{address:values.address+':'+values.port})));
		if (has('settings')) listenerSettings(settings);
		settings.append(actionLink(t('Run the setup guide'),location.pathname+'?view=guide','guide'));
		const actions = [];
		if (has('start')) actions.push(command('start',t('Apply listener'),'check',{revision:values.endpointRevision}));
		if (has('stop')) actions.push(command('stop',t('Stop listener'),'power',{revision:values.endpointRevision},t('Stop the enrollment endpoint?')));
		settings.tools.append(rowActions(...actions));
		target.append(settings);
		if (has('notifications')) settingsForm(target, {
			operation:op('notifications'), descriptor:operations[op('notifications')],
			values:{revision:values.alertRevision, notify:values.notify, minSeverity:values.alertMinSeverity, report:values.alertReport,
				emailEvents:values.alertSubscriptions.email, telegramEvents:values.alertSubscriptions.telegram, webhookEvents:values.alertSubscriptions.webhook},
			fieldEditors:{byName:Object.fromEntries(['email','telegram','webhook'].map(channel => [channel + 'Events',
				multiselectField(values.alertEvents.map(event => [event.id, t(event.label)]))]))},
			title:t('Fleet notifications'), submit:t('Save Fleet notifications'), api, signal, saved:done
		});
	} else {
		records(views.approvals, values.requests, [label,host,role,['State',r=>t(r.state)]],
			(has('approve') || has('approveManaged') || has('reject')) && (r=>r.state==='pending' ? [
				...review(r), ...(has('reject') ? [command('reject',t('Reject request'),'delete',{revision:values.revision,reference:r.reference},
					t('Reject the request from {name}?',{name:r.label}))] : [])] : []), 'No firewalls await approval.');
	}
}
