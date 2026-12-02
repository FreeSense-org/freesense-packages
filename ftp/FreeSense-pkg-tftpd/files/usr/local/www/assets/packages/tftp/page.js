/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {el} from '/assets/shared/settings-form.js';
import {message as translated} from '/assets/shared/language.js';

export function renderPage({target,detail,operations,api,signal,settingsForm,saved,facts}) {
	const values=detail.values;
	const section=el('section');
	section.append(el('h2',translated('Files')));
	const list=el('ul'); list.className='package-list';
	const feedback=el('p'); feedback.setAttribute('role','status');
	function downloadButton(descriptor, filename, label, accessibleName) {
		const button=el('button',label);
		button.type='button';
		if (accessibleName) button.setAttribute('aria-label',accessibleName);
		button.addEventListener('click',async () => {
			button.disabled=true;
			feedback.textContent='';
			try {
				await api.download(descriptor,filename,signal);
			} catch (error) {
				if (!signal.aborted) feedback.textContent=error.message;
			} finally {
				button.disabled=false;
			}
		});
		return button;
	}
	for (const file of values.files) {
		const item=el('li');
		item.append(el('span',file));
		if (detail.download) item.append(' ',downloadButton(detail.download,file,'Download','Download '+file));
		list.append(item);
	}
	section.append(list.children.length ? list : el('p',translated('No files available.')));
	if (detail.archive) section.append(downloadButton(detail.archive,detail.archive.filename,'Download archive'));
	section.append(feedback);
	target.append(section);

	function command(name,message) {
		const operation='package.tftp.'+name;
		const descriptor=operations[operation];
		if (!descriptor) return;
		settingsForm(target,{operation,descriptor,values,title:descriptor.label,submit:descriptor.label,api,signal,
			saved:()=>saved(message)});
	}
	command('remove','File removed.');
	command('upload','Upload complete.');
	target.append(el('h2',translated('Local backup')));
	if (values.backupUnavailable) {
		target.append(el('p',translated('The local backup is unavailable. Check its storage and permissions.')));
		return;
	}
	if (values.backup) {
		const {created,files,bytes}=values.backup;
		target.append(facts([['Created',new Date(created*1000).toLocaleString()],['Files',files],['Bytes',bytes]]));
	} else target.append(el('p',translated('No local backup has been created.')));
	command('backup','Local backup created.');
	if (values.backup) command('restore','Saved files restored.');
}
