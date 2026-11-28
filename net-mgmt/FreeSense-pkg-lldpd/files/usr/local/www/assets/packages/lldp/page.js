/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {el} from '../../shared/settings-form.js';

export function renderPage(context) {
	const {target, detail, pages} = context;
	const tabs = el('nav');
	tabs.className = 'page-tabs';
	tabs.setAttribute('aria-label', 'LLDP pages');
	for (const registration of pages) {
		const link = el('a', registration.id === 'lldp' ? 'LLDP Status' : 'LLDP Settings');
		link.href = registration.path;
		link.dataset.page = '';
		if (registration.id === detail.id) link.setAttribute('aria-current', 'page');
		tabs.append(link);
	}
	target.append(tabs);
	if (detail.id === 'lldp-settings') {
		settings(context);
		return;
	}
	if (detail.values.state !== 'running') {
		target.append(el('p', 'The LLDP service is stopped or its status is unavailable.'));
		return;
	}
	for (const [label, key] of [['Local chassis', 'chassis'], ['Neighbors', 'neighbors']]) {
		const section = el('section');
		section.append(el('h2', label), el('pre', detail.values[key] || 'No entries reported.'));
		target.append(section);
	}
}

function settings({target, detail, operations, settingsForm, api, signal, saved}) {
	const operation = 'package.lldp-settings.save';
	const command = operations[operation];
	const values = detail.values;
	if (values.runtime) {
		const summary = values.runtime.state === 'unavailable' ? 'LLDP service status is unavailable.' :
			values.runtime.running ? 'The LLDP service is running.' : 'The LLDP service is stopped.';
		target.append(el('p', summary));
		if (values.runtime.revision !== values.revision) target.append(el('p', 'The saved settings are pending application.'));
	}
	if (!command) {
		target.append(el('p', values.enable ? 'LLDP is enabled in the saved settings.' : 'LLDP is disabled in the saved settings.'));
		return;
	}
	const roleChoices = [...new Set([...values.availableRoles, ...values.interfaces, values.chassis, values.management])];
	const roleLabels = Object.fromEntries(roleChoices.map(role => [role,
		role.toUpperCase() + (values.roleDevices[role] ? ' (' + values.roleDevices[role] + ')' : ' (unavailable)')]));
	const simple = {disabled:'Disabled', passive:'Passive', active:'Active'};
	const descriptor = {...command, fields:{...command.fields},
		choiceLabels:{lldp_proto:simple, edp_proto:simple, fdp_proto:simple, ndp_proto:simple, cdp_proto:{
			disabled:'Disabled', passive:'Passive CDP v1 and v2', passive_v2_only:'Passive CDP v2 only',
			active_v1_passive_v2:'Active v1, passive v2', active_v2_passive_v1:'Active v2, passive v1', active_v2_only:'Active v2 only',
		}}};
	for (const field of ['chassis','management']) {
		descriptor.fields[field] = {...command.fields[field], type:'enum', choices:roleChoices};
		descriptor.choiceLabels[field] = roleLabels;
	}
	settingsForm(target, {operation, descriptor, values:{...values, roleLabels}, title:'LLDP settings', submit:'Save LLDP settings',
		api, signal, saved:() => saved('LLDP settings saved.')});
	const receiveOnly = target.querySelector('[data-computed=receiveonly]');
	const protocols = target.querySelectorAll('select[name$="_proto"]');
	const sync = () => {
		for (const select of protocols) {
			if (receiveOnly.checked && select.value.startsWith('active')) {
				select.value = select.value === 'active_v2_only' ? 'passive_v2_only' : 'passive';
			}
			for (const option of select.options) {
				option.disabled = receiveOnly.checked && option.value.startsWith('active');
			}
		}
	};
	receiveOnly.addEventListener('change', sync, {signal});
	sync();
	const apply = 'package.lldp-settings.apply';
	if (operations[apply] && values.runtime?.revision !== values.revision) {
		settingsForm(target, {operation:apply, descriptor:operations[apply], values:{revision:values.revision},
			title:'Apply LLDP settings', submit:'Apply saved settings', api, signal,
			saved:() => saved('LLDP settings applied.')});
	}
}
