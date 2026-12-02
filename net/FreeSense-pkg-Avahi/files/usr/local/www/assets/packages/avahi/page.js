/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
export function renderPage({target, detail, operations, api, signal, settingsForm, serviceToggle, facts, saved}) {
	const values = detail.values;
	const yes = flag => flag ? 'Yes' : 'No';
	const sections = [
		{title: 'General Settings', fields: ['enabled', 'carp', 'action', 'roles', 'disable_ipv4', 'disable_ipv6', 'reflection'],
			help: 'Allow and deny apply to assigned internal interfaces. Save again after changing an approved device. CARP Status VIP currently supports standalone operation only.'},
		{title: 'Reflection Filtering', fields: ['filters'], visibleWhen: 'reflection',
			help: 'Enter service names such as _ipp._tcp.local. The list filters answers. Queries still cross the selected links. An empty list allows all services.'},
		{title: 'Publishing', fields: ['publishing', 'publish_addresses', 'publish_hinfo', 'publish_workstation', 'publish_domain'],
			visibleWhen: 'publishing', alwaysVisible: ['publishing'],
			help: 'Publishing advertises host information and installed Avahi service definitions.'},
		{title: 'Advanced settings', fields: ['hostname', 'domain', 'publish_ipv4_aaaa', 'publish_ipv6_a'], disclosure: true,
			open: Boolean(values.hostname || values.domain || values.publish_ipv4_aaaa || values.publish_ipv6_a)}
	];
	if (operations['package.avahi.save']) {
		const form = settingsForm(target, {operation: 'package.avahi.save', descriptor: operations['package.avahi.save'], values,
			title: 'Avahi settings', submit: 'Save', sections, api, signal, saved: () => saved('Avahi settings saved.')});
		serviceToggle(signal, {...form, field: 'enabled', name: 'Avahi', enabled: values.enabled === true, staged: true});
	} else {
		target.append(facts([['Enable', values.enabled ? 'Yes' : 'No'], ['Interface Action', values.action],
			['Interfaces', values.roles.join(', ') || 'None'], ['Approved devices', Object.values(values.approvedDevices).join(', ') || 'None'],
			['Address families', values.disable_ipv4 ? 'IPv6' : values.disable_ipv6 ? 'IPv4' : 'IPv4 and IPv6'],
			['Enable reflection', values.reflection ? 'Yes' : 'No'], ['Services', values.filters.join(', ') || 'All'],
			['Enable publishing', yes(values.publishing)], ['Publish addresses', yes(values.publish_addresses)],
			['Publish host info', yes(values.publish_hinfo)], ['Publish workstation', yes(values.publish_workstation)],
			['Publish domain', yes(values.publish_domain)], ['IPv4 AAAA records', yes(values.publish_ipv4_aaaa)],
			['IPv6 A records', yes(values.publish_ipv6_a)], ['Override host name', values.hostname ?? 'System default'],
			['Override domain', values.domain ?? 'local']]));
	}
	if (operations['package.avahi.apply']) {
		settingsForm(target, {operation: 'package.avahi.apply', descriptor: operations['package.avahi.apply'], values,
			title: 'Apply saved settings', submit: 'Apply', api, signal, saved: () => saved('Avahi settings applied.')});
	}
}
