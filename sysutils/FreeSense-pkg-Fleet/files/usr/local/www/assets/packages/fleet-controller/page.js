/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {el} from '/assets/shared/settings-form.js';

function group(parent,title) {
	const section=el('section'); section.append(el('h2',title)); parent.append(section); return section;
}

export function renderPage(context) {
	const {detail,target,table,operations,settingsForm,api,signal}=context;
	const values=detail.values;
	function action(parent,name,fields,title) {
		const operation='package.fleet-controller.'+name, descriptor=operations[operation];
		if (!descriptor) return;
		settingsForm(parent,{operation,descriptor,values:fields,title,submit:descriptor.label,api,signal,saved:()=>context.saved('Fleet settings updated.')});
		const reference=parent.lastElementChild.querySelector('input[name="reference"]');
		if (reference) { reference.readOnly=true; reference.closest('[data-field]').hidden=true; }
	}
	const pending=group(target,'Pending approvals');
	if (!values.requests.length) pending.append(el('p','No firewalls await approval.'));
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
	else nodes.append(el('p','No enrolled firewalls.'));
	const invites=group(target,'Invitations');
	if (!values.invitations.length) invites.append(el('p','No open invitations.'));
	for (const item of values.invitations) {
		invites.append(el('p',item.label)); action(invites,'withdraw',{revision:values.revision,reference:item.reference},'Withdraw invitation');
	}
	const settings=group(target,'Controller settings');
	settings.append(el('p','Enrollment listener: '+values.listener));
	if (values.bindingChanged) settings.append(el('p','The assigned LAN changed. Review the listener before applying.'));
	if (values.address) settings.append(el('p','Enrollment address '+values.address+':'+values.port));
	action(settings,'settings',{revision:values.endpointRevision,enabled:values.enabled,...(values.peer?{peer:values.peer}:{}),port:values.port},'Enrollment listener');
	action(settings,'start',{revision:values.endpointRevision},'Start or reconcile the saved endpoint');
	action(settings,'stop',{revision:values.endpointRevision},'Stop the enrollment endpoint');
}
