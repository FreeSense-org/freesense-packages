/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
const states = {
	running:'Running',
	stopped:'Stopped',
	disabled:'Disabled',
	not_vmware:'VMware guest not detected',
	unavailable:'Unavailable',
};

export function renderPage({target, detail, facts, operations, settingsForm, api, signal, saved}) {
	target.append(facts([['VMware guest daemon', states[detail.values.state] ?? states.unavailable]]));
	const enabled = {running:['restart','stop'], stopped:['start']};
	for (const action of enabled[detail.values.state] ?? []) {
		const operation = 'package.open-vm-tools.' + action;
		const descriptor = operations[operation];
		if (!descriptor) continue;
		settingsForm(target, {operation, descriptor, values:{revision:detail.values.revision},
			title:descriptor.label + ' VMware Guest Tools', submit:descriptor.label, api, signal,
			saved:() => saved('VMware Guest Tools state updated.')});
	}
}
