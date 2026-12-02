/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {el, linkTabs} from '/assets/shared/settings-form.js';
import {message as translated} from '/assets/shared/language.js';

function formatRuntime(value) {
	if (typeof value!=='string' || !/^[0-9]{1,10}$/.test(value)) return null;
	const seconds=Number(value);
	const padded=number=>String(number).padStart(2,'0');
	return Math.floor(seconds/3600)+':'+padded(Math.floor(seconds/60)%60)+':'+padded(seconds%60);
}

function measurement(value) {
	if (typeof value!=='string' || !/^[0-9]+(?:\.[0-9]+)?$/.test(value)) return null;
	const number=Number(value);
	return Number.isFinite(number) ? number : null;
}

export function renderWidget(state) {
	const region=el('div');
	region.append(el('strong',state.summary));
	const fields=state.variables ?? {};
	const model=[fields['ups.mfr'] || fields['device.mfr'],fields['ups.model'] || fields['device.model']].filter(Boolean).join(' ');
	if (model) region.append(el('p',model));
	if (state.state==='alert') region.append(el('strong',translated('The UPS requires attention')));
	const readings=el('dl'); readings.className='dashboard-readings';
	function reading(name,value) {
		readings.append(el('dt',name),el('dd',value));
	}
	if (fields['ups.alarm']) reading('Alarm',fields['ups.alarm']);
	const runtime=formatRuntime(fields['battery.runtime']);
	if (runtime!==null) reading('Runtime',runtime+' (H:M:S)');
	for (const [key,label,inverse] of [['ups.load','Load',false],['battery.charge','Battery',true]]) {
		const value=measurement(fields[key]);
		if (value===null) continue;
		const metric=el('dd'), meter=el('meter');
		meter.min=0; meter.max=100; meter.low=inverse ? 50 : 95; meter.high=inverse ? 75 : 99;
		meter.optimum=inverse ? 100 : 0; meter.value=Math.min(value,100); meter.setAttribute('aria-label',label);
		metric.append(meter,document.createTextNode(' '+value+'%')); readings.append(el('dt',label),metric);
	}
	for (const [key,label] of [['input.voltage','Input voltage'],['output.voltage','Output voltage'],['battery.voltage','Battery voltage']]) {
		const value=measurement(fields[key]);
		if (value!==null) reading(label,value+' V');
	}
	if (readings.childElementCount) region.append(readings);
	return region;
}

export function renderPage({target, detail, operations, settingsForm, table, saved, api, signal}) {
	const settings = detail.id === 'nut-settings';
	target.append(linkTabs('UPS pages', [
		{title: 'UPS Status', href: '/services/ups', current: !settings, icon: 'status'},
		{title: 'UPS Settings', href: '/services/ups/settings', current: settings, icon: 'sliders'},
	]));
	const value = detail.values;
	if (!settings) {
		const region = el('section');
		const render = state => {
			region.replaceChildren(el('h2',translated('UPS Status')),el('p',state.summary));
			const fields = state.variables;
			const summary = [];
			if (fields['ups.alarm']) summary.push(['Alarm',fields['ups.alarm']]);
			const runtime=formatRuntime(fields['battery.runtime']);
			if (runtime!==null) summary.push(['Runtime (H:M:S)',runtime]);
			for (const [key,label] of [['ups.load','UPS Load'],['battery.charge','Battery charge']]) {
				if (fields[key] !== undefined) summary.push([label,fields[key]+'%']);
			}
			if (summary.length) region.append(table(['Reading','Value'],summary));
			if (Object.keys(fields).length) region.append(el('h3',translated('UPS Detail')),table(['Variable','Value'],Object.entries(fields)));
		};
		render(value);
		const refresh = el('button',translated('Refresh status')); refresh.type='button';
		refresh.addEventListener('click',async () => {
			refresh.disabled=true;
			try { const data = await api.request('/api/v1/packages/nut',{signal}); if (!signal.aborted) render(data.values); }
			catch { if (!signal.aborted) region.replaceChildren(el('p',translated('Unable to refresh UPS status.'))); }
			finally { if (!signal.aborted) refresh.disabled=false; }
		},{signal});
		target.append(region,refresh);
		return;
	}
	const form = operations['package.nut-settings.save'];
	if (!form) {
		const entries = Object.entries(value).filter(([key]) => !['revision','hasPassword','previous'].includes(key));
		target.append(table(['Setting','Value'],entries.map(([key,v]) => [key,String(v)])));
		return;
	}
	target.append(
		el(
		'p',
		translated('Apply saved settings to connect the monitor. Monitoring only records critical events. Power off enables a graceful FreeBSD shutdown on a confirmed critical battery.')));
	if (value.previous) target.append(el('p',translated('Retained connection: ')+value.previous.name+' ('+value.previous.mode+'). Select this type again to reuse its settings.'));
	settingsForm(target,{operation:'package.nut-settings.save',descriptor:form,values:{...value.previous,...value},title:'General Settings',
		submit:'Save UPS settings',api,signal,saved:()=>saved('UPS settings saved. Apply to update the monitor.')});
	const edit = target.lastElementChild.querySelector('form');
	const mode = edit.querySelector('[name=mode]');
	const choices = {usbDriver:['local_usb'],serialDriver:['local_serial'],serialPort:['local_serial','local_generic'],genericType:['local_generic'],
		host:['remote_nut','remote_apcupsd','remote_netxml','remote_snmp'],port:['remote_nut','remote_apcupsd','remote_netxml'],
		protocol:['remote_netxml'],username:['remote_nut','remote_netxml'],password:['remote_nut','remote_netxml','remote_snmp']};
	const power = edit.querySelector('[name=shutdown]');
	function sync() {
		const simulation = ['disabled','dummy'].includes(mode.value);
		power.querySelector('option[value=poweroff]').disabled = simulation;
		if (simulation) power.value='monitor';
		for (const [name,modes] of Object.entries(choices)) {
			const control = edit.querySelector('[name='+name+']');
			const box = control?.closest('fieldset');
			if (!box) continue;
			const toggle = box.previousElementSibling?.querySelector('input[type=checkbox]');
			const allowed = modes.includes(mode.value);
			if (toggle) {
				if (!allowed && toggle.checked) { toggle.checked=false; toggle.dispatchEvent(new Event('change',{bubbles:true})); }
				toggle.parentElement.hidden=!allowed;
			}
			box.hidden=!allowed;
		}
	}
	mode.addEventListener('change',sync,{signal}); sync();
	const apply=operations['package.nut-settings.apply'];
	if (apply) settingsForm(target,{operation:'package.nut-settings.apply',descriptor:apply,values:value,title:'Service',submit:'Apply UPS settings',
		api,signal,saved:()=>saved('UPS settings applied.')});
}
