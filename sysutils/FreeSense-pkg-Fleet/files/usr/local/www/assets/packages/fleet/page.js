/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// System > Central Management on the node: membership status, the "Add to fleet" stepper (paste, check, join key, review, join,
// approve, done) with the manual link-and-key path, and leaving the fleet. The browser checks the same formats as the appliance
// (fleetInvitation, fleetJoinKeyOrEmpty); the invitation and the key are write-only and are never shown again.
import {fleetInvitation, validFormat} from '/assets/shared/formats.js';
import {message as t} from '/assets/shared/language.js';
import {notify} from '/assets/shared/notify.js';
import {actions, badge, button, el, errorOutput, helpNote, labeled, panel} from '/assets/shared/ui.js';

const STATES = {
	'not enrolled': ['Not enrolled', 'neutral'], 'seed ready': ['Factory seed ready', 'info'], 'awaiting approval': ['Awaiting controller approval', 'warn'],
	'completing': ['Completing enrollment', 'warn'], 'enrolled': ['Enrolled', 'pass'], 'needs attention': ['Needs attention', 'block']
};
const TRANSPORTS = {tunnel: 'Fleet tunnel', tailscale: 'Tailscale', direct: 'Direct'};
const STEPS = ['paste', 'check', 'key', 'review', 'join', 'approve', 'done'];
const STEP_LABELS = {paste: 'Paste', check: 'Check', key: 'Join key', review: 'Review', join: 'Join', approve: 'Approve', done: 'Done'};
const HELP = {
	'seed ready': 'The installer staged an invitation. Enter its join key, review and join.',
	'awaiting approval': 'Ask the controller administrator to approve this firewall when the controller shows the same number.',
	'completing': 'The controller approved this firewall. Select Check approval to finish.',
	'needs attention': 'Check the Factory handoff, the private identity and the local Fleet monitor credential at the console (freesense-fleet status).'
};

export function renderPage({target, detail, api, signal, operations}) {
	const wizard = {view: 'guided', step: 'paste', invitation: '', key: '', checked: null, done: false};
	let values = detail.values;

	async function call(name, body = {}) {
		const command = 'package.fleet.' + name;
		const descriptor = operations[command];
		if (!descriptor) throw new Error(t('Your key does not allow this Fleet action.'));
		return api.request(descriptor.path, {method: descriptor.method, command, body, signal});
	}

	async function refresh() {
		const result = await api.request('/api/v1/packages/fleet', {signal});
		if (!signal.aborted) { values = result.values; draw(); }
	}

	// One action button with its own busy state and error line. `run` returns the follow-up (usually a refresh).
	function action(label, run, {kind = 'secondary', confirmation = '', busy = '', error} = {}) {
		const control = button(t(label), async () => {
			if (confirmation && !window.confirm(t(confirmation))) return;
			control.disabled = true;
			const idle = control.textContent;
			if (busy) control.textContent = t(busy);
			error.textContent = '';
			try { await run(); } catch (failure) {
				if (!signal.aborted) error.textContent = failure.fields && Object.values(failure.fields)[0] || failure.message;
			} finally {
				if (control.isConnected) { control.disabled = false; control.textContent = idle; }
			}
		}, kind);
		return control;
	}

	function row(parent, label, value, {mono = false} = {}) {
		const output = el('output', value);
		if (mono) output.dataset.mono = '';
		labeled(parent, t(label), output);
		return output;
	}

	function membership() {
		const [label, tone] = STATES[values.state] ?? STATES['needs attention'];
		const box = panel(t('Fleet membership'));
		box.dataset.fleetMembership = '';
		const state = el('output');
		state.append(badge(t(label), tone));
		labeled(box, t('Status'), state);
		for (const [name, value, mono] of [['Controller', values.controller], ['Node ID', values.node, true], ['Role', values.role],
			['Management connection', values.management ? t(values.management) : ''], ['Controller fingerprint', values.fingerprint, true],
			['Factory mode', values.mode], ['Invitation transport', values.transport ? t(TRANSPORTS[values.transport] ?? values.transport) : '']]) {
			if (value) row(box, name, value, {mono});
		}
		if (HELP[values.state]) box.append(helpNote(t(HELP[values.state])));
		return box;
	}

	// ---- The stepper -------------------------------------------------------------------------------------------------------------

	function startStep() {
		if (values.state === 'seed ready') {
			if (values.mode === 'unattended') return 'review';
			return ['key', 'review'].includes(wizard.step) ? wizard.step : 'key';
		}
		if (values.state === 'awaiting approval' || values.state === 'completing') return 'approve';
		return wizard.done ? 'done' : ['approve', 'done'].includes(wizard.step) ? 'paste' : wizard.step;
	}

	// The key step is not needed when the invitation brought the key (or a Factory seed carries it).
	function keySkipped() {
		return values.state === 'seed ready' ? values.mode === 'unattended' : Boolean(wizard.checked?.keyInInvitation) && wizard.key === '';
	}

	function stepper(current) {
		const list = el('ol');
		list.dataset.stepper = '';
		list.setAttribute('aria-label', t('Add to fleet'));
		const index = STEPS.indexOf(current);
		STEPS.forEach((name, position) => {
			const item = el('li', t(STEP_LABELS[name]));
			item.dataset.step = name;
			item.dataset.state = name === current ? 'current' : position < index ? 'done' : 'todo';
			if (name === 'key' && keySkipped()) item.dataset.state = 'skipped';
			if (name === current) item.setAttribute('aria-current', 'step');
			list.append(item);
		});
		return list;
	}

	function navigation(...controls) {
		const bar = actions();
		bar.dataset.stepNav = '';
		bar.append(...controls);
		return bar;
	}

	function goto(step) { wizard.step = step; draw(); }

	function invitationField(box, error) {
		const input = el('textarea');
		input.rows = 4;
		input.name = 'invitation';
		input.autocomplete = 'off';
		input.spellcheck = false;
		input.placeholder = 'FreeSense Fleet invitation\nhttps://fleet.example.net:8443/fleet/join#...\nKey: FLT-XXXX-XXXX-XXXX-XXXX-XXXX';
		input.value = wizard.invitation;
		labeled(box, t('Invitation'), input);
		box.append(helpNote(t('On the controller, create an invitation and copy it for the firewall. A link alone works too; you then type the key in a later step.')));
		return input;
	}

	function pasteStep() {
		const box = panel(t('1. Paste the invitation'));
		const error = errorOutput();
		const input = invitationField(box, error);
		box.append(error);
		const next = action('Next: check it', async () => {
			wizard.invitation = input.value.trim();
			if (!fleetInvitation(wizard.invitation)) throw new Error(t('This is not a Fleet invitation. Paste the link and key the controller showed.'));
			wizard.checked = await call('check', {invitation: wizard.invitation});
			wizard.step = 'check';
			draw();
		}, {kind: '', error});
		box.append(navigation(next));
		return box;
	}

	function checkStep() {
		const box = panel(t('2. Check'));
		const c = wizard.checked;
		row(box, 'Controller', c.controller, {mono: true});
		row(box, 'Connection', t(c.transportLabel));
		row(box, 'Controller fingerprint', c.fingerprint, {mono: true});
		row(box, 'Join key', c.keyInInvitation ? t('In the invitation') : t('Typed in the next step'));
		box.append(helpNote(t('The invitation names the controller certificate. This firewall compares it when it connects. Nothing was changed yet.')));
		box.append(navigation(button(t('Back'), () => goto('paste')), button(t('Next'), () => goto(keySkipped() ? 'review' : 'key'), '')));
		return box;
	}

	function keyField(box) {
		const input = el('input');
		input.type = 'password';
		input.name = 'join_key';
		input.autocomplete = 'off';
		input.spellcheck = false;
		input.placeholder = 'FLT-XXXX-XXXX-XXXX-XXXX-XXXX';
		input.value = wizard.key;
		labeled(box, t('Join key'), input);
		return input;
	}

	function keyStep() {
		const box = panel(t('3. Join key'));
		const error = errorOutput();
		const input = keyField(box);
		box.append(helpNote(t('The administrator gives you the join key separately from the link, so the link alone cannot add a firewall.')), error);
		const next = action('Next: review', async () => {
			wizard.key = input.value.trim();
			if (wizard.key === '' ? !wizard.checked?.keyInInvitation : !validFormat(wizard.key, 'fleetJoinKeyOrEmpty')) {
				throw new Error(wizard.key === '' ? t('Enter the join key.') : t('The join key is not valid. Check it for typing mistakes.'));
			}
			goto('review');
		}, {kind: '', error});
		const back = button(t('Back'), () => { wizard.key = input.value.trim(); goto('check'); });
		box.append(navigation(...(values.state === 'seed ready' ? [next] : [back, next])));
		return box;
	}

	function reviewStep() {
		const box = panel(t('4. Review'));
		const seed = values.state === 'seed ready';
		row(box, 'Controller', seed ? values.controller : wizard.checked.controller, {mono: true});
		row(box, 'Connection', t(TRANSPORTS[seed ? values.transport : wizard.checked.transport] ?? ''));
		row(box, 'Join key', seed && values.mode === 'unattended' ? t('From the Factory seed') : wizard.key === '' ? t('From the invitation') : t('As typed'));
		row(box, 'Name and group', t('Set by the controller when it approves this firewall.'));
		box.append(
			helpNote(
			t(
			'This firewall asks the controller to join, shows a 6-digit number to compare, and gets read-only monitor access after approval. Nothing changes until you select Join.')));
		const error = errorOutput();
		box.append(error);
		const join = action('Join', async () => {
			const body = {};
			if (!seed) body.invitation = wizard.invitation;
			if (wizard.key !== '') body.join_key = wizard.key;
			values = await call('join', body);
			wizard.invitation = '';
			wizard.key = '';
			wizard.checked = null;
			wizard.step = 'approve';
			draw();
		}, {kind: '', busy: 'Joining...', error});
		const previous = seed ? (values.mode === 'unattended' ? null : 'key') : keySkipped() ? 'check' : 'key';
		box.append(navigation(...(previous ? [button(t('Back'), () => goto(previous)), join] : [join])));
		return box;
	}

	function approveStep() {
		const box = panel(t('5. Approve'));
		const completing = values.state === 'completing';
		const code = el('output', values.code ?? '');
		code.dataset.fleetCode = '';
		labeled(box, t('Comparison number'), code);
		box.append(helpNote(t(completing ? HELP.completing : 'Ask the controller administrator to approve this firewall when the controller shows the same number.')));
		const error = errorOutput();
		box.append(error);
		const check = action('Check approval', async () => {
			const result = await call('resume');
			if (result.settle) {
				await call('resume');
				wizard.done = true;
				notify(t('This firewall joined the fleet.'));
			}
			await refresh();
		}, {kind: '', busy: 'Checking...', error});
		const cancel = completing
			? action('Discard request', async () => { await call('discard'); await refresh(); }, {confirmation: 'Discard the local request without telling the controller?', error})
			: action('Cancel request', async () => { await call('cancel'); await refresh(); }, {confirmation: 'Cancel this join request?', error});
		box.append(navigation(cancel, check));
		return box;
	}

	function doneStep() {
		const box = panel(t('6. Done'));
		box.append(el('p', t('This firewall is now a monitor of the fleet. The controller can read its status; management connectivity needs a separate transport.')));
		return box;
	}

	function manual() {
		const box = panel(t('Join with a link and a key'));
		const link = el('input');
		link.name = 'manual_link';
		link.autocomplete = 'off';
		link.spellcheck = false;
		link.placeholder = 'https://fleet.example.net:8443/fleet/join#...';
		labeled(box, t('Join link'), link);
		const key = keyField(box);
		const error = errorOutput();
		box.append(helpNote(t('The link says how this firewall connects. On the console the same is available as freesense-fleet request.')), error);
		const join = action('Join', async () => {
			if (!fleetInvitation(link.value.trim())) throw new Error(t('This is not a Fleet invitation. Paste the link and key the controller showed.'));
			if (!validFormat(key.value.trim(), 'fleetJoinKeyOrEmpty') || key.value.trim() === '') throw new Error(t('The join key is not valid. Check it for typing mistakes.'));
			values = await call('join', {invitation: link.value.trim(), join_key: key.value.trim()});
			draw();
		}, {kind: '', busy: 'Joining...', error});
		box.append(navigation(join));
		return box;
	}

	const steps = {paste: pasteStep, check: checkStep, key: keyStep, review: reviewStep, approve: approveStep, done: doneStep};

	function join() {
		const section = el('section');
		section.dataset.fleetJoin = '';
		const waiting = values.state === 'awaiting approval' || values.state === 'completing';
		const current = startStep();
		wizard.step = current;
		if (!waiting && values.state !== 'seed ready') {
			const modes = actions();
			for (const [view, label] of [['guided', 'Guided'], ['manual', 'Manual']]) {
				const toggle = button(t(label), () => { wizard.view = view; draw(); }, wizard.view === view ? '' : 'secondary');
				toggle.setAttribute('aria-pressed', String(wizard.view === view));
				modes.append(toggle);
			}
			section.append(modes);
		}
		if (wizard.view === 'manual' && !waiting && values.state !== 'seed ready') { section.append(manual()); return section; }
		section.append(stepper(current), (steps[current] ?? pasteStep)());
		return section;
	}

	function leave() {
		const box = panel(t('Leave the fleet'));
		box.append(el('p', t('The controller loses access to this firewall. Its configuration stays as it is.')));
		const error = errorOutput();
		box.append(error, navigation(action('Leave the fleet', async () => { await call('leave'); wizard.done = false; await refresh(); },
			{kind: 'danger', confirmation: 'Leave the fleet? The controller loses access to this firewall.', error})));
		return box;
	}

	function draw() {
		const nodes = [membership()];
		if (values.state === 'enrolled') {
			if (wizard.done) nodes.push(doneStep());
			nodes.push(leave());
		} else if (values.state !== 'needs attention') nodes.push(join());
		target.replaceChildren(...nodes);
	}

	draw();
}
