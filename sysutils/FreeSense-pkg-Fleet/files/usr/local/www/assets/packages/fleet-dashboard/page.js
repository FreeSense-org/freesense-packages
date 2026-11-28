/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {el,button} from '/assets/shared/settings-form.js';

export function renderPage({target,detail,table,api,signal}) {
	const section=el('section'), list=el('div');
	function draw(nodes) {
		list.replaceChildren(nodes.length?table(['Firewall','Hostname','Role','Management connection'],
			nodes.map(n=>[n.label,n.hostname,n.role,n.management])):el('p','No enrolled firewalls.'));
	}
	const refresh=button('Refresh status',async()=>{
		refresh.disabled=true;
		try { const result=await api.request('/api/v1/packages/fleet-dashboard',{signal}); if (!signal.aborted) draw(result.values.nodes); }
		catch(error) { if (!signal.aborted) list.replaceChildren(el('p',error.message)); }
		finally { refresh.disabled=false; }
	});
	section.append(el('h2','Firewalls'),list,refresh); target.append(section);draw(detail.values.nodes);
}
