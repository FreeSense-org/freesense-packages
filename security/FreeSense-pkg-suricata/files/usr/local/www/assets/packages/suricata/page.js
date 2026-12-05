/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
const pages = {
	'suricata': 'overview', 'suricata-interfaces': 'interfaces', 'suricata-categories': 'categories', 'suricata-rules': 'rules', 'suricata-advanced': 'advanced',
	'suricata-updates': 'updates', 'suricata-sid': 'sid', 'suricata-passlist': 'lists', 'suricata-suppress': 'lists', 'suricata-alerts': 'alerts',
	'suricata-blocked': 'blocked', 'suricata-logs': 'logs'
};

export async function renderWidget() {
	return null;
}

export async function renderPage(context) {
	const name = pages[context.detail.id];
	if (!name) throw new Error('Unknown Suricata page.');
	const module = await import('/assets/packages/suricata/' + name + '.js');
	return module.renderPage(context);
}
