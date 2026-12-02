/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {registerForm} from '/assets/shared/commands.js';
import {el, labeled, button, errorOutput, multiselect, panel, style} from '/assets/shared/settings-form.js';
import {message as translated} from '/assets/shared/language.js';

const periods = {hour: 'Hourly', day: 'Daily', month: 'Monthly', top: 'Top 10 Days'};
const graphTypes = {line: 'Line', bar: 'Bar', area: 'Line (Stacked)', stacked: 'Bar (Stacked)'};
const colors = ['#356bd4', '#087a70', '#a34062', '#7850a3', '#986129', '#507920'];

function dropdown(container, label, options, value) {
	const select = el('select');
	select.setAttribute('aria-label', label);
	for (const [key, text] of Object.entries(options)) select.add(new Option(text, key));
	select.value = value;
	return labeled(container, label, select);
}

function bytes(value) {
	const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB', 'EiB'];
	let divisor = 1n, i = 0;
	while (value >= divisor * 1024n && i + 1 < units.length) { divisor *= 1024n; i++; }
	if (i === 0) return value + ' B';
	return (value / divisor) + '.' + String((value % divisor) * 100n / divisor).padStart(2, '0') + ' ' + units[i];
}

function key(row, period) {
	return period === 'hour' ? row.date + ' ' + String(row.hour).padStart(2, '0') + ':00' :
		period === 'month' ? row.date.slice(0, 7) : row.date;
}

function report(period, roles, source, windows, cumulative) {
	const times = new Map();
	const series = roles.map(role => {
		const byTime = new Map();
		for (const row of source[role] ?? []) {
			const id = period === 'hour' ? row.at : key(row, period);
			times.set(id, {at: row.at, label: key(row, period)});
			byTime.set(id, [BigInt(row.tx), BigInt(row.rx)]);
		}
		return byTime;
	});
	if (!times.size) return [];
	const ordered = period === 'top' ? [...times].map(([id, row]) => [id, row.label]) : windows[period];
	const totals = roles.map(() => [0n, 0n]);
	return ordered.map(([id, label]) => ({label, points: series.map((map, index) => {
		const point = map.get(id) ?? [0n, 0n];
		if (!cumulative || period === 'top') return point;
		totals[index] = point.map((n, side) => n + totals[index][side]);
		return totals[index];
	})}));
}

function drawChart(container, rows, names, graph, inverse) {
	container.append(el('h3', translated('Interactive Graph')));
	const canvas = el('canvas');
	canvas.width = 900; canvas.height = 260;
	canvas.style.maxWidth = '100%';
	canvas.tabIndex = 0; canvas.setAttribute('role', 'img');
	canvas.setAttribute('aria-label', translated('Interface traffic graph. Use arrow keys to inspect an interval. Exact values follow in the summary.'));
	container.append(canvas);
	const legend = el('p');
	container.append(legend);
	const ctx = canvas.getContext('2d');
	const stacked = graph === 'area' || graph === 'stacked', bars = graph === 'bar' || graph === 'stacked';
	const series = names.flatMap((name, index) => ['TX','RX'].map((direction, side) => ({
		name: name + ' ' + direction, color: colors[(2 * index + side) % colors.length],
		values: rows.map(r => Number(r.points[index][side]) * (side === 1 && inverse && graph !== 'area' ? -1 : 1))
	})));
	const positives = rows.map(() => 0), negatives = rows.map(() => 0);
	let high = 0, low = 0;
	for (const line of series) {
		line.base = line.values.map((n, i) => stacked ? (n >= 0 ? positives[i] : negatives[i]) : 0);
		line.end = line.values.map((n, i) => {
			const y = line.base[i] + n;
			if (stacked) (n >= 0 ? positives : negatives)[i] = y;
			high = Math.max(high, y); low = Math.min(low, y);
			return y;
		});
	}
	const x = i => 66 + (i + .5) * 816 / rows.length;
	const y = v => 222 - (v - low) * 195 / (high - low || 1);
	ctx.font = '14px system-ui'; ctx.fillStyle = getComputedStyle(document.body).color;
	ctx.strokeStyle = '#8a99aa'; ctx.beginPath(); ctx.moveTo(59, y(0)); ctx.lineTo(887, y(0)); ctx.stroke();
	ctx.fillText(bytes(BigInt(Math.round(high))), 2, 20);
	if (low < 0) ctx.fillText('−' + bytes(BigInt(Math.round(-low))), 2, 229);
	ctx.fillText(rows[0].label, 65, 248); ctx.textAlign = 'right'; ctx.fillText(rows.at(-1).label, 887, 248);
	for (const [index, line] of series.entries()) {
		const item = el('span', line.name + '  '); item.style.color = line.color; legend.append(item);
		ctx.strokeStyle = ctx.fillStyle = line.color; ctx.lineWidth = 3;
		if (bars) {
			const cell = 816 / rows.length * .75, width = stacked ? cell : cell / series.length;
			line.end.forEach((v, i) => ctx.fillRect(x(i) - cell / 2 + (stacked ? 0 : index * width), y(line.base[i]), width, y(v) - y(line.base[i])));
		} else {
			ctx.beginPath(); line.end.forEach((v, i) => i ? ctx.lineTo(x(i), y(v)) : ctx.moveTo(x(i), y(v))); ctx.stroke();
			if (stacked) {
				for (let i = rows.length - 1; i >= 0; i--) ctx.lineTo(x(i), y(line.base[i]));
				ctx.closePath(); ctx.globalAlpha = .32; ctx.fill(); ctx.globalAlpha = 1;
			}
			if (rows.length === 1) ctx.fillRect(x(0) - 5, y(line.end[0]) - 5, 10, 10);
		}
	}
	const detail = el('output'); container.append(detail);
	let active = rows.length - 1;
	function inspect(index) {
		active = Math.max(0, Math.min(rows.length - 1, index));
		const row = rows[active];
		detail.textContent = [row.label, ...row.points.map(([tx, rx], i) => names[i] + ' TX ' + bytes(tx) + ', RX ' + bytes(rx))].join(' · ');
	}
	canvas.addEventListener('pointermove', event => {
		const box = canvas.getBoundingClientRect();
		inspect(Math.floor(((event.clientX - box.left) * canvas.width / box.width - 66) / 816 * rows.length));
	});
	canvas.addEventListener('focus', () => inspect(active));
	canvas.addEventListener('keydown', event => {
		const targets = {ArrowLeft:active-1, ArrowRight:active+1, Home:0, End:rows.length-1};
		if (Object.hasOwn(targets, event.key)) { event.preventDefault(); inspect(targets[event.key]); }
	});
}

function exportRows(rows) {
	const csv = rows.map(row => row.map(value => '"' + String(value).replaceAll('"', '""') + '"').join(',')).join('\r\n') + '\r\n';
	const url = URL.createObjectURL(new Blob([csv], {type: 'text/csv;charset=utf-8'}));
	const a = el('a'); a.href = url; a.download = 'traffic-totals.csv'; a.click();
	setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function renderPage({target, detail, operations, settingsForm, table, saved, api, signal, showLiveStatistics}) {
	const values = detail.values, valuesByRole = values.roleLabels;
	const saveOp = operations['package.traffic-totals.save'];
	let period = values.period;
	const tabs = style(el('div'), 'actions'); tabs.setAttribute('role', 'group'); tabs.setAttribute('aria-label', translated('Reporting period')); target.append(tabs);
	const form = el(saveOp ? 'form' : 'div'); target.append(form);
	const group = panel('Settings'); form.append(group);
	const picker = multiselect('Interface(s)', values.availableRoles.map(role => [role, valuesByRole[role] + ' (' + values.roleDevices[role] + ')']),
		values.roles.length ? values.roles : values.availableRoles);
	group.append(picker.group);
	const graph = dropdown(group, 'Type', graphTypes, values.graph);
	const inverse = dropdown(group, 'Inverse', {on:'On',off:'Off'}, values.inverse ? 'on' : 'off');
	const cumulative = dropdown(group, 'Cumulative', {on:'On',off:'Off'}, values.cumulative ? 'on' : 'off');
	const chart = el('section'); target.append(chart);
	const exportButton = button(translated('Export As CSV'), () => exportRows(csvRows));
	const refresh = button(translated('Update Graphs'), async () => {
		refresh.disabled = true;
		try {
			const next = await api.request('/api/v1/packages/traffic-totals', {signal});
			if (!signal.aborted) { history = next.values.history; draw(); }
		} catch (error) { if (!signal.aborted) chart.replaceChildren(el('p', error.message)); }
		finally { refresh.disabled = false; }
	});
	const actions = el('details'); actions.append(el('summary', translated('Display Advanced'))); form.append(actions);
	actions.append(exportButton, refresh);
	let history = values.history, csvRows = [];
	const selected = () => picker.read();
	function draw() {
		chart.replaceChildren(el('h2', periods[period]));
		for (const tab of tabs.children) tab.setAttribute('aria-pressed', String(tab.dataset.period === period));
		csvRows = []; exportButton.disabled = true;
		const roles = selected(), names = roles.map(r => valuesByRole[r]);
		if (!roles.length || (period === 'top' && roles.length !== 1)) {
			chart.append(el('p', period === 'top' ? 'Select one interface for Top 10 Days.' : 'Select an interface.')); return;
		}
		if (history.state !== 'available') {
			chart.append(el('p', history.state === 'unavailable' ? 'Traffic history is unavailable.' : 'No saved traffic totals yet.')); return;
		}
		const rows = report(period, roles, history.periods[period], history.windows, cumulative.value === 'on');
		if (!rows.length) { chart.append(el('p', translated('No traffic recorded for this period.'))); return; }
		drawChart(chart, rows, names, graph.value, inverse.value === 'on');
		const headers = ['Time', ...names.flatMap(name => [name + ' TX', name + ' RX', name + ' Ratio', name + ' Total'])];
		csvRows = [['Time', ...roles.flatMap(r => [r+' TX bytes',r+' RX bytes',r+' TX/RX',r+' Total bytes'])]];
		const body = [];
		for (const row of period === 'top' ? rows : [...rows].reverse()) {
			const text = [row.label], raw = [row.label];
			for (const [tx, rx] of row.points) {
				const ratio = rx ? (Number(tx)/Number(rx)).toFixed(2) : '—';
				text.push(bytes(tx), bytes(rx), ratio, bytes(tx + rx)); raw.push(tx, rx, ratio, tx + rx);
			}
			body.push(text); csvRows.push(raw);
		}
		chart.append(el('h2', translated('Summary')), table(headers, body)); exportButton.disabled = false;
	}
	for (const [id, title] of Object.entries(periods)) {
		const tab = button(title, () => { period = id; draw(); }); tab.dataset.period = id; tabs.append(tab);
	}
	form.addEventListener('change', draw);
	// Select all and Clear of the picker change the boxes without a change event.
	picker.group.addEventListener('click', event => { if (event.target.closest('button')) queueMicrotask(draw); });
	if (saveOp) {
		const enabled = el('input'); enabled.type = 'checkbox'; enabled.checked = values.enabled;
		labeled(actions, translated('Enable Graphing'), enabled);
		const start = el('input'); start.type = 'number'; start.min = '1'; start.max = '28'; start.value = values.startDay;
		labeled(actions, translated('Start Day'), start);
		const submit = el('button', translated('Save as Defaults')); submit.type = 'submit'; submit.disabled = true; actions.append(submit);
		const fields = {revision: () => values.revision, enabled: () => enabled.checked, period: () => period,
			roles: selected, graph: () => graph.value, inverse: () => inverse.value === 'on', cumulative: () => cumulative.value === 'on',
			startDay: () => start.valueAsNumber};
		for (const [name, control] of Object.entries({enabled, roles: picker.group, graph, inverse, cumulative, startDay: start})) {
			control.dataset.computed = name; (name === 'roles' ? control : control.closest('[data-field]')).after(errorOutput(name));
		}
		actions.append(errorOutput('period'), errorOutput());
		registerForm(form, {descriptor: saveOp, signal, computed: fields, async execute(body) {
			await api.request(saveOp.path, {method:saveOp.method, command:'package.traffic-totals.save', body, signal});
			if (!signal.aborted) saved('Traffic Totals defaults saved.');
		}});
	}
	const extras = el('section'); target.append(extras);
	for (const op of ['apply','reset']) {
		const operation = 'package.traffic-totals.' + op, descriptor = operations[operation];
		if (!descriptor) continue;
		const parent = el('details'); parent.append(el('summary', descriptor.label)); extras.append(parent);
		if (op === 'reset') parent.append(el('p', translated('Start an empty history and use Apply collector settings. The immediately preceding database is kept for local recovery.')));
		settingsForm(parent, {operation, descriptor, values, title:descriptor.label, submit:descriptor.label, api, signal,
			saved: () => saved(op === 'reset' ? 'New history selected. Apply collector settings.' : 'Collector settings applied.'),
			fieldEditors: op === 'reset' ? {enum(_value, spec) {
				const wrapper = el('fieldset'), text = el('input'); wrapper.dataset.computed = 'confirmation';
				labeled(wrapper, spec.label, text); return {group:wrapper, read:() => text.value};
			}} : undefined});
	}
	draw();
	showLiveStatistics?.();
}
