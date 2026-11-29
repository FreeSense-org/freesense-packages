/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {card, el, emptyState, rowActions, rowCommand} from '/assets/shared/settings-form.js';

function group(parent,title) {
	const section=card(title); parent.append(section); return section;
}

export function renderPage(context) {
	const {detail,target,table,operations,settingsForm,api,signal}=context;
	const values=detail.values;
	const confirmations={reject:'Reject this enrollment request?',stop:'Stop the enrollment endpoint?'};
	function action(parent,name,fields,title) {
		const operation='package.fleet-controller.'+name, descriptor=operations[operation];
		if (!descriptor) return;
		settingsForm(parent,{operation,descriptor:confirmations[name] ? {...descriptor,confirmation:confirmations[name]} : descriptor,values:fields,title,submit:descriptor.label,
			danger:Boolean(confirmations[name]),api,signal,saved:()=>context.saved('Fleet settings updated.')});
		const reference=parent.lastElementChild.querySelector('input[name="reference"]');
		if (reference) { reference.readOnly=true; reference.closest('[data-field]').hidden=true; }
	}
	const pending=group(target,'Pending approvals');
	if (!values.requests.length) pending.append(emptyState('No firewalls await approval.'));
	for (const request of values.requests) {
		const row=el('section');
		row.append(el('h3',request.label),el('p',[request.hostname,request.state].filter(Boolean).join(' · ')));
		if (request.state==='pending') {
			action(row,'approve',{revision:values.revision,reference:request.reference},'Compare the number shown on the firewall');
			action(row,'reject',{revision:values.revision,reference:request.reference},'Reject request');
		}
		pending.append(row);
	}
	const nodes=group(target,'Firewalls');
	if (values.nodes.length) nodes.append(table(['Firewall','Hostname','Role','Management connection'],values.nodes.map(n=>[n.label,n.hostname,n.role,n.management])));
	else nodes.append(emptyState('No enrolled firewalls.'));
	const invites=group(target,'Invitations');
	if (!values.invitations.length) invites.append(emptyState('No open invitations.'));
	else {
		const withdraw=operations['package.fleet-controller.withdraw'];
		invites.append(table(['Firewall',...(withdraw ? ['Actions'] : [])],values.invitations.map(item => [item.label,...(withdraw ? [rowActions(rowCommand({
			icon:'delete',label:'Withdraw invitation',command:'package.fleet-controller.withdraw',descriptor:withdraw,danger:true,
			values:{revision:values.revision,reference:item.reference},confirmation:'Withdraw the invitation for '+item.label+'?',api,signal,
			done:()=>context.saved('Fleet settings updated.')}))] : [])])));
	}
	const settings=group(target,'Controller settings');
	settings.append(el('p','Enrollment listener: '+values.listener));
	if (values.bindingChanged) settings.append(el('p','The assigned LAN changed. Review the listener before applying.'));
	if (values.address) settings.append(el('p','Enrollment address '+values.address+':'+values.port));
	action(settings,'settings',{revision:values.endpointRevision,enabled:values.enabled,...(values.peer?{peer:values.peer}:{}),port:values.port},'Enrollment listener');
	action(settings,'start',{revision:values.endpointRevision},'Start or reconcile the saved endpoint');
	action(settings,'stop',{revision:values.endpointRevision},'Stop the enrollment endpoint');
}
