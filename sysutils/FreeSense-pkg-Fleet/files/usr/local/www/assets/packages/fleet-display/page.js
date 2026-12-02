/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {button, card, el, statTile, style} from '/assets/shared/ui.js';
import {icon} from '/assets/shared/icons.js';
import {message as t} from '/assets/shared/language.js';

const states = [
	['Online', 'pass', 'check'], ['Unreachable', 'block', 'firewall'],
	['Status stale', 'warn', 'status'], ['Transport pending', 'neutral', 'exchange']
];

export function renderPage({target, detail, api, signal}) {
	const display = card(t('Fleet health'), {icon:'monitor'});
	display.dataset.fsFleetDisplay = '';
	const tiles = el('div');
	tiles.className = 'fs-kpis';
	const observed = style(el('p'), 'quiet');
	const feedback = el('p');
	feedback.setAttribute('role','status');
	display.append(tiles, observed, feedback);
	target.append(display);

	function draw(values) {
		tiles.replaceChildren(...states.map(([state,tone,name]) =>
			statTile(t(state), values.counts[state], {tone, icon:icon(name)})));
		observed.textContent = t('Last poll') + ' · ' + (values.lastPoll
			? new Date(values.lastPoll * 1000).toLocaleString(document.documentElement.lang) : t('Never'));
		feedback.textContent = '';
	}
	draw(detail.values);
	if (document.fullscreenEnabled) {
		const toggle = button(t('Full screen'), async () => {
			try {
				if (document.fullscreenElement === display) await document.exitFullscreen();
				else await display.requestFullscreen();
			} catch { feedback.textContent = t('Full screen is unavailable.'); }
		});
		display.addEventListener('fullscreenchange', () => {
			toggle.textContent = t(document.fullscreenElement === display ? 'Exit full screen' : 'Full screen');
		}, {signal});
		display.tools.append(toggle);
	}

	let pending = false;
	async function refresh() {
		if (pending || signal.aborted || document.hidden) return;
		pending = true;
		try {
			const next = await api.request('/api/v1/packages/fleet-display', {signal});
			if (!signal.aborted) draw(next.values);
		} catch {
			if (!signal.aborted) {
				tiles.replaceChildren();
				feedback.textContent = t('Fleet status could not be refreshed.');
			}
		} finally { pending = false; }
	}
	const timer = setInterval(refresh, 60000);
	document.addEventListener('visibilitychange', refresh, {signal});
	signal.addEventListener('abort', () => clearInterval(timer), {once:true});
}
