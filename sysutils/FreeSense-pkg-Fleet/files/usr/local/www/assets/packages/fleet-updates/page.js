/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {message as t} from '/assets/shared/language.js';
import {recordList} from '/assets/shared/record-list.js';
import {facts} from '/assets/shared/page-parts.js';
import {actionLink, badge, card, el, emptyState} from '/assets/shared/ui.js';

export function renderPage({target,detail,signal}) {
	const url = new URL(location.href);
	const selected = url.searchParams.get('node');
	if (selected) {
		const row = detail.values.nodes.find(node => node.node === selected);
		url.searchParams.delete('node');
		target.append(actionLink(t('System updates'), url.pathname + url.search, 'updates'));
		if (!row) {
			target.append(emptyState(t('Firewall is no longer enrolled.')));
			return;
		}
		const panel = card(row.label, {icon:'updates'});
		panel.append(facts([[t('Installed'),row.installed ?? t('Unknown')],[t('Offered'),row.offered ?? t('Unknown')],
			[t('Catalog observed'),row.checked ? new Date(row.checked * 1000).toLocaleString(document.documentElement.lang) : t('Never')]]));
		target.append(panel);
		const preview = card(t('Package transaction preview'), {icon:'review'});
		target.append(preview);
		const plan = row.plan;
		if (!plan) {
			preview.append(emptyState(t('No recent package plan.')));
			return;
		}
		const yes = value => t(value ? 'Yes' : 'No');
		preview.append(facts([[t('Packages to install'),plan.install],[t('Packages to change'),plan.change],[t('Packages to remove'),plan.remove],
			[t('Downgrade planned'),yes(plan.downgrade || row.state === 'Ahead of repository')],[t('Removes System package'),yes(plan.removesSystem)],
			[t('Channel offered'),yes(plan.channelOffered)],[t('Automatic boot environment'),yes(plan.bootEnvironment)],
			[t('Automatic rollback'),yes(plan.automaticRollback)],[t('Restart expected'),yes(plan.reboot)]]));
		return;
	}
	function firewall(row) {
		const destination = new URL(location.href);
		destination.searchParams.set('node',row.node);
		const link = el('a',row.label);
		link.href = destination.pathname + destination.search;
		link.dataset.page = '';
		return link;
	}
	const tones = {'Up to date':'pass','Update available':'warn'};
	recordList(target,{
		pageKey:'page',
		title:t('System updates'), rows:detail.values.nodes, signal, search:t('Search firewalls'), noun:t('firewall'), nouns:t('firewalls'),
		empty:t('No enrolled firewalls.'), text:n=>[n.label,n.channel,n.installed,n.offered,t(n.state)].join(' '),
		columns:[
			{title:t('Firewall'),cell:firewall}, {title:t('Management'),cell:n=>t(n.status)},
			{title:t('Installed'),cell:n=>n.installed ?? t('Unknown')}, {title:t('Offered'),cell:n=>n.offered ?? t('Unknown')},
			{title:t('Channel'),cell:n=>n.channel ?? t('Unknown')},
			{title:t('Update status'),cell:n=>badge(t(n.state),tones[n.state] ?? 'neutral')},
			{title:t('Catalog observed'),cell:n=>n.checked ? new Date(n.checked * 1000).toLocaleString(document.documentElement.lang) : t('Never')}
		]
	});
}
