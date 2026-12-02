/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {message as t} from '/assets/shared/language.js';
import {recordList} from '/assets/shared/record-list.js';
import {actionLink, badge} from '/assets/shared/ui.js';

export function renderPage({target, detail, signal}) {
	const query = new URLSearchParams(location.search);
	const attention = query.get('state') === 'attention';
	const selection = flag => {
		const params = new URLSearchParams(query);
		if (flag) params.set('state', 'attention'); else params.delete('state');
		return location.pathname + (params.size ? '?' + params : '');
	};
	const filter = actionLink(attention ? t('All activity') : t('Needs attention'),selection(!attention),attention ? 'table' : 'warning');
	const selectedNode = query.get('node');
	const rows = detail.values.events.filter(event => (!selectedNode || event.node === selectedNode) && (!attention || event.attention));
	recordList(target, {pageKey: 'page', rows, buttons: [filter], headingIcon: 'logs', title: attention ? t('Needs attention') : t('Activity'), search: t('Search activity'), noun: t('event'), nouns: t('events'),
		signal, empty: t('No matching Fleet activity.'), text: e => [t(e.action), e.subject, e.template, t(e.result)].join(' '),
		columns: [{title: t('Time'), cell: e => new Date(e.time * 1000).toLocaleString(document.documentElement.lang)},
			{title: t('Action'), cell: e => t(e.action)}, {title: t('Target'), cell: e => e.subject},
			{title: t('Template'), cell: e => e.template ?? '—'}, {title: t('Result'), cell: e => badge(t(e.result), e.attention ? 'warn' : 'neutral')}]});
}
