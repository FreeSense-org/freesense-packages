/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {message as t} from '/assets/shared/language.js';
import {recordList} from '/assets/shared/record-list.js';
import {editorDialog, multiselectField, rowCommand} from '/assets/shared/settings-form.js';
import {choices, el, iconButton, labeled} from '/assets/shared/ui.js';

const weekdays = ['Mon','Tue','Wed','Thu','Fri','Sat','Sun'];
const labels = {backup:'Collect configuration backup',dns:'Check DNS template',time:'Check time template'};
const when = item => (item.days.length === 7 ? t('Daily') : item.days.map(day=>t(day)).join(', ')) + ' ' + item.clock + ' ' + item.zone;
const date = value => new Date(value * 1000).toLocaleString(document.documentElement.lang);

export function renderPage({target,detail,operations,settingsForm,api,signal,saved}) {
	const {schedules,targets,revision,zone,windows = [],windowRevision} = detail.values;
	const op = name => 'package.fleet-schedules.' + name;
	const targetNames = {...targets,all:t('All firewalls')};
	const windowNames = Object.fromEntries(windows.map(window=>[window.id,window.name]));
	const showWindows = new URLSearchParams(location.search).get('view') === 'windows';
	const choice = choices({choices:['schedules','windows']},showWindows ? 'windows' : 'schedules',
		{schedules:t('Scheduled jobs'),windows:t('Maintenance windows')});
	const holder = el('div');
	labeled(holder,t('View'),choice);
	target.append(holder);
	choice.addEventListener('change',()=>{
		const url = new URL(location.href);
		url.searchParams.set('view',choice.value);
		url.searchParams.delete('q');
		url.searchParams.delete('page');
		history.pushState(null,'',url.pathname + url.search);
		window.dispatchEvent(new PopStateEvent('popstate'));
	},{signal});

	function edit(row) {
		const action = showWindows ? 'saveWindow' : 'save';
		const descriptor = operations[op(action)];
		const fields = {...descriptor.fields,clock:{...descriptor.fields.clock,label:t('Time ({zone}, HH:MM)',{zone})}};
		if (!showWindows) {
			fields.target = {...fields.target,type:'enum',choices:Object.keys(targets)};
			fields.window = {...fields.window,type:'enum',choices:['',...Object.keys(windowNames)]};
		}
		const base = showWindows ? {minutes:60,revision:windowRevision} : {job:'backup',target:'all',window:'',revision};
		const title = showWindows ? (row ? 'Edit maintenance window' : 'Add maintenance window') : (row ? 'Edit schedule' : 'Add schedule');
		editorDialog({host:target,signal},body=>{
			settingsForm(body,{
				operation:op(action),descriptor:{...descriptor,fields,choiceLabels:{job:labels,target:targetNames,window:{'':'Any time',...windowNames}}},
				fieldEditors:{byName:{days:multiselectField(weekdays.map(day=>[day,t(day)]))}},hidden:{id:()=>row?.id},
				api,signal,title:t(title),submit:t(showWindows ? 'Save maintenance window' : 'Save schedule'),
				values:{name:'',days:weekdays,clock:'06:00',...base,...row},
				saved:()=>saved(t(showWindows ? 'Maintenance window saved.' : 'Schedule saved.'))
			});
		});
	}
	function command(action,row,icon,label,confirmation='') {
		return rowCommand({command:op(action),descriptor:operations[op(action)],values:{revision:showWindows ? windowRevision : revision,id:row.id},
			icon,label,api,signal,confirmation,danger:action==='delete' || action==='deleteWindow',done:()=>saved(t('Schedule updated.'))});
	}
	if (showWindows) {
		recordList(target,{pageKey:'page',rows:windows,title:t('Maintenance windows'),search:t('Search windows'),signal,
			noun:t('window'),nouns:t('windows'),empty:t('No maintenance windows.'),text:w=>[w.name,when(w)].join(' '),
			columns:[{title:t('Name'),cell:w=>w.name},{title:t('When'),cell:when},{title:t('Duration (minutes)'),cell:w=>String(w.minutes)},
				{title:t('Status'),cell:w=>t(w.closes ? 'Open' : 'Closed')},{title:t('Next opening'),cell:w=>date(w.next)}],
			create:operations[op('saveWindow')] && {label:t('Add maintenance window'),open:()=>edit(null)},
			actions:operations[op('saveWindow')] && (w=>[iconButton('edit',t('Edit {name}',{name:w.name}),()=>edit(w)),
				command('deleteWindow',w,'delete',t('Delete {name}',{name:w.name}),t('Delete {name}?',{name:w.name}))])});
		return;
	}
	recordList(target,{pageKey:'page',rows:schedules,title:t('Schedules'),signal,search:t('Search name, group or firewall'),
		noun:t('schedule'),nouns:t('schedules'),empty:t('No schedules.'),text:s=>[s.name,targetNames[s.target],t(labels[s.job]),t(s.result)].join(' '),
		columns:[{title:t('Name'),cell:s=>s.name},{title:t('Job'),cell:s=>t(labels[s.job])},{title:t('Target'),cell:s=>targetNames[s.target] ?? t('Removed')},
			{title:t('When'),cell:s=>[when(s),windowNames[s.window]].filter(Boolean).join(' · ')},{title:t('Next'),cell:s=>s.paused ? t('Paused') : date(s.next)},
			{title:t('Last result'),cell:s=>s.result ? t(s.result)+(s.done ? ' ('+s.done+')' : '') : t('Never')}],
		create:operations[op('save')] && {label:t('Add schedule'),open:()=>edit(null)},
		actions:operations[op('save')] && (s=>[
			...(!s.paused && !s.running ? [command('run',s,'refresh',t('Run now'),t('Run {name} now?',{name:s.name}))] : []),
			s.paused ? command('resume',s,'check',t('Resume')) : command('pause',s,'power',t('Pause')),
			...(!s.running ? [iconButton('edit',t('Edit {name}',{name:s.name}),()=>edit(s))] : []),
			command('delete',s,'delete',t('Delete {name}',{name:s.name}),t('Delete {name}?',{name:s.name}))])});
}
