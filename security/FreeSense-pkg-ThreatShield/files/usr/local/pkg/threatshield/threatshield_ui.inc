<?php
/*
 * threatshield_ui.inc
 * FreeSense Threat Shield - helpers shared by the WebUI pages
 *
 * Copyright (c) 2025-2026 The FreeSense Project.
 * Licensed under the Apache License, Version 2.0.
 */

/* Messages survive the redirect after a POST (post/redirect/get), so a
 * reload never repeats an action. */
function threatshield_flash(string $type, $messages): void {
	$messages = array_filter(array_map('strval', (array)$messages), 'strlen');
	if (empty($messages)) return;
	phpsession_begin();
	foreach ($messages as $m) {
		$_SESSION['threatshield_flash'][$type][] = $m;
	}
	phpsession_end(true);
}

/* Takes the flashed messages while headers can still be sent (pages include
 * this file before any output). */
if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'GET' && function_exists('phpsession_begin')) {
	phpsession_begin();
	$GLOBALS['threatshield_flash_messages'] = $_SESSION['threatshield_flash'] ?? [];
	unset($_SESSION['threatshield_flash']);
	phpsession_end(!empty($GLOBALS['threatshield_flash_messages']));
}

function threatshield_redirect(string $url): void {
	header('Location: ' . $url);
	exit;
}

/* Prints the flashed and the current messages. */
function threatshield_print_messages(array $errors = [], ?string $saved = null, array $warnings = []): void {
	threatshield_print_progress_banner();
	threatshield_print_apply_dialog();
	$flash = $GLOBALS['threatshield_flash_messages'] ?? [];
	$errors = array_merge($flash['error'] ?? [], $errors);
	$warnings = array_merge($flash['warn'] ?? [], $warnings);
	$saved_list = array_merge($flash['ok'] ?? [], ($saved !== null) ? [$saved] : []);
	if (!empty($errors)) print_input_errors(array_map('htmlspecialchars', $errors));
	foreach ($saved_list as $m) print_info_box(htmlspecialchars($m), 'success');
	if (!empty($warnings)) {
		print_callout('<ul class="ts-list">' . implode('', array_map(fn($w) => '<li>' . htmlspecialchars($w) . '</li>', $warnings)) . '</ul>',
		    'warning', gettext('Check these settings'));
	}
}

/* Applies a changed configuration and flashes the outcome. */
function threatshield_apply(array $cfg, string $description, string $success): bool {
	$errors = [];
	$warnings = [];
	$ok = threatshield_save_and_apply($cfg, $description, $errors, $warnings);
	threatshield_flash('error', $errors);
	threatshield_flash('warn', $warnings);
	if ($ok) threatshield_flash('ok', $success);
	return $ok;
}

/*
 * The CSRF token field for a form built as a string. The WebUI adds the token
 * only to forms in the page's own HTML; forms that scripts insert later (the
 * health list, the map's location button) must carry it themselves, or the
 * post ends on the CSRF warning page.
 */
function threatshield_csrf_input(): string {
	if (!function_exists('csrf_get_tokens')) return '';
	return '<input type="hidden" name="__csrf_magic" value="' . htmlspecialchars(csrf_get_tokens()) . '">';
}

/* The health checklist (also served by threatshield_ajax.php). */
function threatshield_health_html(array $checks): string {
	$states = ['ok' => 'pass', 'warn' => 'warn', 'fail' => 'error', 'skip' => 'neutral'];
	$labels = ['ok' => gettext('OK'), 'warn' => gettext('Check'), 'fail' => gettext('Problem'), 'skip' => gettext('Off')];
	$fixes = [
		'restart' => gettext('Restart'), 'update_feeds' => gettext('Download lists'), 'reload_filter' => gettext('Reload firewall'),
		'resync' => gettext('Apply settings again'), 'start_dnsbl' => gettext('Start'), 'resume' => gettext('Resume'),
		'reload_unbound' => gettext('Restart DNS Resolver'),
	];
	$html = '<ul class="ts-health">';
	foreach ($checks as $c) {
		$html .= '<li class="ts-health-' . htmlspecialchars($c['state']) . '">' . fs_badge($states[$c['state']] ?? 'neutral', $labels[$c['state']] ?? '')
		    . '<span class="ts-health-text"><strong>' . htmlspecialchars($c['label']) . '</strong>'
		    . '<span class="fs-muted">' . htmlspecialchars($c['detail']) . '</span></span>';
		if ($c['fix'] === 'settings') {
			$html .= '<a class="btn btn-sm btn-outline-secondary" href="threatshield.php">' . htmlspecialchars(gettext('Settings')) . '</a>';
		} elseif (isset($fixes[$c['fix']]) && $c['state'] !== 'ok') {
			/* a form, not a usepost link: this list is loaded after the page */
			$html .= '<form method="post" action="threatshield_status.php">' . threatshield_csrf_input() . '<button type="submit" class="btn btn-sm btn-outline-secondary" name="fix" value="'
			    . htmlspecialchars($c['fix']) . '">' . htmlspecialchars($fixes[$c['fix']]) . '</button></form>';
		}
		$html .= '</li>';
	}
	return $html . '</ul>';
}

/* Runs a health-panel fix action. */
function threatshield_run_fix(string $fix): string {
	switch ($fix) {
		case 'restart':
			return threatshield_service_control('restart') ? gettext('Threat Shield restarted.') : gettext('Threat Shield did not start. Check the system log.');
		case 'update_feeds':
			mwexec_bg(THREATSHIELD_UPDATER . ' all force');
			return gettext('List downloads started in the background.');
		case 'reload_filter':
			@unlink('/tmp/rules.packages.threatshield');
			if (threatshield_register_rules()) write_config(gettext('Threat Shield: registered its firewall rules'));
			filter_configure();
			return gettext('The firewall rules are being reloaded.');
		case 'resync':
			return threatshield_sync_config() ? gettext('Settings applied again.') : gettext('The settings could not be applied. ') . threatshield_last_error();
		case 'start_dnsbl':
			return threatshield_service_control('start', 'threatshield_dnsbl') ? gettext('Reputation checks started.') : gettext('The reputation service did not start.');
		case 'resume':
			threatshield_resume();
			return gettext('Blocking resumed.');
		case 'reload_unbound':
			services_unbound_configure();
			return gettext('DNS Resolver restarted.');
	}
	return '';
}

/* Packets blocked per Threat Shield rule label, from pf's label counters. */
function threatshield_label_counters(): array {
	$cache = THREATSHIELD_CACHE_DIR . '/labels.json';
	if (is_file($cache) && time() - (int)filemtime($cache) < 30) {
		$data = json_decode((string)@file_get_contents($cache), true);
		if (is_array($data)) return $data;
	}
	$out = [];
	if (file_exists('/sbin/pfctl')) {
		exec('/sbin/pfctl -sl 2>/dev/null', $lines);
		foreach ($lines as $line) {
			if (preg_match('/^(ThreatShield .+?) (\d+) (\d+) (\d+)/', $line, $m)) {
				$out[$m[1]] = ($out[$m[1]] ?? 0) + (int)$m[3];
			}
		}
	}
	if (is_dir(THREATSHIELD_CACHE_DIR)) @file_put_contents($cache, json_encode($out), LOCK_EX);
	return $out;
}

function threatshield_label_sum(array $counters, string $needle, ?string $exclude = null): int {
	$sum = 0;
	foreach ($counters as $label => $packets) {
		if (strpos($label, $needle) !== false && ($exclude === null || strpos($label, $exclude) === false)) $sum += $packets;
	}
	return $sum;
}

/* Interface checkboxes for raw-HTML forms and modals. */
function threatshield_iface_checks(string $name, array $interfaces, array $selected): string {
	$html = '<div class="ts-ifaces">';
	foreach ($interfaces as $key => $label) {
		$id = $name . '_' . preg_replace('/[^a-z0-9_]/i', '', (string)$key);
		$html .= '<label class="form-check" for="' . $id . '"><input class="form-check-input" type="checkbox" id="' . $id . '" name="'
		    . htmlspecialchars($name) . '[]" value="' . htmlspecialchars((string)$key) . '"' . (in_array((string)$key, $selected, true) ? ' checked' : '')
		    . '> ' . htmlspecialchars($label) . '</label>';
	}
	return $html . '</div>';
}

/* Styles shared by the Threat Shield pages. */
function threatshield_ui_styles(): void {
?>
<style>
.ts-list { margin: 0; padding-left: 1.1rem; }
.ts-health { list-style: none; margin: 0; padding: 0; }
.ts-health li { display: flex; align-items: center; gap: var(--fs-sp-3); padding: var(--fs-sp-2) var(--fs-sp-4); border-top: 1px solid var(--fs-border); }
.ts-health li:first-child { border-top: 0; }
.ts-health .fs-badge { flex: 0 0 6.5rem; justify-content: center; }
.ts-health-text { display: flex; flex-direction: column; flex: 1 1 auto; min-width: 0; }
.ts-health-text .fs-muted { font-size: var(--fs-fs-sm); word-break: break-word; }
.ts-nowrap { white-space: nowrap; }
.ts-num { text-align: right; white-space: nowrap; font-variant-numeric: tabular-nums; }
.ts-break { word-break: break-all; }
.ts-col-switch { width: 3.5rem; }
.ts-col-switch .form-check { margin: 0; min-height: 0; }
.ts-ifaces { display: flex; flex-wrap: wrap; gap: 0 var(--fs-sp-4); }
.ts-ifaces .form-check { margin: 0; font-weight: 400; }
.ts-dirty { display: inline-flex; align-items: center; gap: .4rem; margin-left: var(--fs-sp-3); }
.ts-dirty > i { color: var(--fs-coral); }
.ts-pager { display: flex; align-items: center; gap: var(--fs-sp-2); justify-content: flex-end; }
@media (max-width: 575px) { .ts-health li { flex-wrap: wrap; } .ts-health .fs-badge { flex-basis: auto; } }
</style>
<?php
}

/* What the save window shows for a state from threatshield_apply_state(): steps with a label, state and note. */
function threatshield_apply_view(?array $state): array {
	if ($state === null) return ['known' => false, 'steps' => [], 'percent' => 0, 'ended' => false, 'ok' => null];
	$labels = [
		'check' => gettext('Checking the settings'),
		'save' => gettext('Saving the settings'),
		'dns' => gettext('Preparing the DNS filter'),
		'resolver' => gettext('Updating the DNS Resolver'),
		'tables' => gettext('Loading the country and IP lists'),
		'start' => gettext('Starting the DNS filter'),
		'rules' => gettext('Loading the firewall rules'),
		'restore' => gettext('Restoring the previous settings'),
	];
	$steps = [];
	$finished = 0;
	foreach ($state['steps'] as $key => $value) {
		if (!isset($labels[$key])) continue;
		$note = '';
		if ($value === 'skipped') $note = gettext('No change needed');
		if ($value === 'running' && in_array($key, ['resolver', 'start'], true)) $note = gettext('DNS pauses for a few seconds');
		if (in_array($value, ['done', 'skipped', 'failed'], true)) $finished++;
		$steps[] = ['key' => $key, 'label' => $labels[$key], 'state' => $value, 'note' => $note];
	}
	return ['known' => true, 'steps' => $steps, 'percent' => empty($steps) ? 0 : (int)round(100 * $finished / count($steps)),
	    'ended' => ((int)($state['ended'] ?? 0) > 0), 'ok' => $state['ok'] ?? null];
}

/*
 * The save window: a form of these pages posts as always, and while the
 * firewall works on it this window shows the steps. Without JavaScript the
 * form still works. The window closes itself when the next page arrives.
 */
function threatshield_print_apply_dialog(): void {
?>
<dialog id="ts-apply" class="ts-apply" aria-labelledby="ts-apply-title">
	<div class="ts-apply-head">
		<i class="fa-solid fa-shield-halved" aria-hidden="true"></i>
		<div><h2 id="ts-apply-title"><?=gettext('Applying your changes')?></h2>
		<p id="ts-apply-sub" role="status"><?=gettext('This usually takes a few seconds.')?></p></div>
		<span id="ts-apply-time" aria-hidden="true"></span>
	</div>
	<div class="ts-apply-bar" aria-hidden="true"><i id="ts-apply-bar"></i></div>
	<ol id="ts-apply-steps"></ol>
</dialog>
<style>
.ts-apply { width: min(27rem, calc(100vw - 2rem)); padding: 0; border: 1px solid var(--fs-border); border-radius: 14px; background: var(--bs-body-bg); color: var(--fs-text); box-shadow: var(--fs-shadow-overlay); overflow: hidden; }
.ts-apply::backdrop { background: rgba(8, 11, 16, .55); }
.ts-apply[open] { animation: ts-apply-in .18s ease-out; }
@keyframes ts-apply-in { from { opacity: 0; transform: translateY(8px); } }
.ts-apply-head { display: flex; align-items: flex-start; gap: .85rem; padding: 1.1rem 1.25rem .9rem; }
.ts-apply-head > i { margin-top: .15rem; font-size: 1.25rem; color: var(--fs-coral); }
.ts-apply-head > div { flex: 1 1 auto; min-width: 0; }
.ts-apply-head h2 { margin: 0; font-size: 1.05rem; font-weight: 600; color: var(--fs-text-strong); }
.ts-apply-head p { margin: .2rem 0 0; font-size: var(--fs-fs-sm); color: var(--fs-text-muted); }
#ts-apply-time { flex: none; white-space: nowrap; font-family: var(--fs-font-mono); font-size: var(--fs-fs-sm); color: var(--fs-text-muted); font-variant-numeric: tabular-nums; }
.ts-apply-bar { height: 4px; background: var(--bs-tertiary-bg); overflow: hidden; }
.ts-apply-bar > i { display: block; width: 0; height: 100%; background: var(--fs-coral); transition: width .35s ease; }
.ts-apply-bar.is-unknown > i { width: 35%; animation: ts-apply-slide 1.2s ease-in-out infinite alternate; }
@keyframes ts-apply-slide { from { transform: translateX(-20%); } to { transform: translateX(210%); } }
#ts-apply-steps { list-style: none; margin: 0; padding: .6rem 1.25rem 1.1rem; }
#ts-apply-steps:empty { display: none; }
#ts-apply-steps li { display: flex; align-items: center; gap: .75rem; padding: .42rem 0; font-size: var(--fs-fs-sm); color: var(--fs-text-muted); }
#ts-apply-steps li > i { flex: 0 0 1.1rem; text-align: center; }
#ts-apply-steps li > small { margin-left: auto; text-align: right; color: var(--fs-text-muted); }
#ts-apply-steps li.is-running { color: var(--fs-text-strong); font-weight: 600; }
#ts-apply-steps li.is-running > i { color: var(--fs-coral); }
#ts-apply-steps li.is-running > small { font-weight: 400; }
#ts-apply-steps li.is-done { color: var(--fs-text); }
#ts-apply-steps li.is-done > i { color: var(--fs-pass); }
#ts-apply-steps li.is-failed, #ts-apply-steps li.is-failed > i { color: var(--fs-block); }
@media (prefers-reduced-motion: reduce) { .ts-apply[open], .ts-apply-bar.is-unknown > i { animation: none; } }
</style>
<script>
//<![CDATA[
events.push(function () {
	var box = document.getElementById('ts-apply'), list = document.getElementById('ts-apply-steps');
	var bar = document.getElementById('ts-apply-bar'), sub = document.getElementById('ts-apply-sub'), clock = document.getElementById('ts-apply-time');
	var text = <?=json_encode(['states' => ['waiting' => gettext('waiting'), 'running' => gettext('in progress'), 'done' => gettext('done'), 'skipped' => gettext('not needed'), 'failed' => gettext('failed')],
	    'long' => gettext('This takes longer than usual. The firewall keeps working on it.'), 'undo' => gettext('That did not work, so your previous settings are coming back.'),
	    'open' => gettext('Done. Opening the page…')], JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT)?>;
	var icons = {waiting: 'fa-regular fa-circle', running: 'fa-solid fa-spinner fa-spin', done: 'fa-solid fa-circle-check', skipped: 'fa-solid fa-minus', failed: 'fa-solid fa-circle-xmark'};
	var id = null, since = 0, timers = [];
	if (!box || typeof box.showModal !== 'function') {
		return;
	}

	function draw(v) {
		bar.parentNode.classList.toggle('is-unknown', !v.known);
		if (!v.known) {
			return;
		}
		bar.style.width = Math.max(6, v.percent) + '%';
		var undo = false;
		v.steps.forEach(function (s, i) {
			var li = list.children[i];
			if (!li) {
				li = document.createElement('li');
				li.innerHTML = '<i aria-hidden="true"></i><span></span><span class="visually-hidden"></span><small></small>';
				list.appendChild(li);
			}
			undo = undo || s.key === 'restore';
			if (li.className !== 'is-' + s.state) {
				li.className = 'is-' + s.state;
				li.children[0].className = icons[s.state] || icons.waiting;
				li.children[2].textContent = ' (' + (text.states[s.state] || '') + ')';
			}
			li.children[1].textContent = s.label;
			li.children[3].textContent = s.note;
		});
		if (undo) {
			sub.textContent = text.undo;
		} else if (v.ended && v.ok) {
			sub.textContent = text.open;
		}
	}

	function poll() {
		if (!id) {
			return;
		}
		fetch('/threatshield/threatshield_ajax.php?what=apply&id=' + id, {credentials: 'same-origin', cache: 'no-store'})
			.then(function (r) { return r.ok ? r.json() : null; })
			.then(function (v) { if (v && id) { draw(v); } })
			.catch(function () { /* the web server may be busy for a moment */ })
			.then(function () { if (id) { timers.push(setTimeout(poll, 400)); } });
	}

	function close() {
		id = null;
		timers.forEach(clearTimeout);
		timers = [];
		clearInterval(clock._t);
		if (box.open) {
			box.close();
		}
	}

	document.addEventListener('submit', function (e) {
		var form = e.target;
		if (e.defaultPrevented || id || (form.method || '').toLowerCase() !== 'post' || (form.target && form.target !== '_self')) {
			return;
		}
		var bytes = new Uint8Array(12);
		window.crypto.getRandomValues(bytes);
		id = Array.prototype.map.call(bytes, function (b) { return ('0' + b.toString(16)).slice(-2); }).join('');
		var field = form.querySelector('input[name=ts_apply]') || form.appendChild(Object.assign(document.createElement('input'), {type: 'hidden', name: 'ts_apply'}));
		field.value = id;
		since = Date.now();
		list.textContent = '';
		bar.style.width = '0';
		/* a quick answer needs no window */
		timers.push(setTimeout(function () { draw({known: false}); clock.textContent = ''; box.showModal(); poll(); }, 300));
		clock._t = setInterval(function () {
			var s = Math.floor((Date.now() - since) / 1000);
			clock.textContent = s + ' s';
			if (s === 45) { sub.textContent = text.long; }
		}, 1000);
	});
	box.addEventListener('cancel', function (e) { e.preventDefault(); });
	/* back to this page from the browser's history */
	window.addEventListener('pageshow', function (e) { if (e.persisted) { close(); } });
});
//]]>
</script>
<?php
}

/*
 * The progress banner's content for a state from threatshield_progress_state():
 * a kind (hidden, running, waiting, done, warn, interrupted), a title and a
 * detail line, all translated here so the page only shows them.
 */
function threatshield_progress_view(array $s): array {
	$view = ['kind' => 'hidden', 'title' => '', 'detail' => '', 'done' => 0, 'total' => 0, 'percent' => 0];
	if (empty($s['active']) && empty($s['finished'])) {
		return $view;
	}
	$view['done'] = (int)($s['done'] ?? 0);
	$view['total'] = (int)($s['total'] ?? 0);
	$view['percent'] = (int)($s['percent'] ?? 0);
	$what = [
		'feeds' => gettext('Downloading DNS blocklists'),
		'ipfeeds' => gettext('Downloading IP threat lists'),
		'geoip' => gettext('Downloading country lists'),
		'loading' => gettext('Loading the lists into Threat Shield'),
		'tables' => gettext('Updating the firewall tables'),
		'starting' => gettext('Starting the list update'),
	];
	if (!empty($s['active'])) {
		$view['title'] = $what[$s['phase'] ?? ''] ?? gettext('Updating the lists');
		$label = trim((string)($s['label'] ?? ''));
		$phase = (string)($s['phase'] ?? '');
		if ($label !== '') {
			$view['detail'] = $label;
		} elseif ($phase === 'loading' || $phase === 'tables') {
			$view['detail'] = gettext('Almost done: the downloaded lists are being put to use.');
		} else {
			$view['detail'] = gettext('Threat Shield keeps working while the lists download; blocking from them starts as each list arrives.');
		}
		$view['kind'] = 'running';
		if (!empty($s['stalled']) && in_array($s['phase'] ?? '', ['feeds', 'ipfeeds', 'geoip'], true)) {
			$view['kind'] = 'waiting';
			$view['detail'] = sprintf(gettext('Still waiting for %1$s (no answer for %2$d seconds). A download is given up after 60 seconds and tried again later; the other lists carry on.'),
			    ($label !== '') ? $label : gettext('the server'), (int)$s['idle']);
		}
		return $view;
	}
	if (!empty($s['interrupted'])) {
		$view['kind'] = 'interrupted';
		$view['title'] = gettext('The list update was interrupted');
		$view['detail'] = gettext('The lists already downloaded stay in use. The next scheduled update tries again, or use Update now on the Blocklists page.');
		return $view;
	}
	$failed = (int)($s['failed'] ?? 0);
	$view['percent'] = 100;
	if ($failed > 0) {
		$view['kind'] = 'warn';
		$view['title'] = sprintf(gettext('Lists updated: %1$d of %2$d could not be downloaded'), $failed, $view['total']);
		$view['detail'] = gettext('The previous copy of those lists stays in use and the update is tried again. The Blocklists page shows the reason for each.');
	} else {
		$view['kind'] = 'done';
		$view['title'] = sprintf(gettext('Lists updated (%d downloaded)'), $view['total']);
	}
	return $view;
}

/* The banner and the script that keeps it current (placed under the page title). */
function threatshield_print_progress_banner(): void {
	$url = '/threatshield/threatshield_ajax.php?what=progress';
	echo '<div id="ts-progress" class="alert alert-info d-none" role="status" aria-live="polite">' .
	    '<div class="d-flex justify-content-between gap-3"><strong id="ts-progress-title"></strong><span id="ts-progress-count" class="text-nowrap"></span></div>' .
	    '<div class="progress mt-2" style="height:.45rem" aria-hidden="true"><div id="ts-progress-bar" class="progress-bar" style="width:0"></div></div>' .
	    '<div id="ts-progress-detail" class="small mt-2"></div></div>';
	echo '<script>events.push(function () {' .
	    'var box = $("#ts-progress"), kinds = {running: "alert-info", waiting: "alert-warning", done: "alert-success", warn: "alert-warning", interrupted: "alert-warning"}, timer = null;' .
	    'function show(v) {' .
	    '  if (v.kind === "hidden") { box.addClass("d-none"); return; }' .
	    '  box.removeClass("d-none alert-info alert-warning alert-success").addClass(kinds[v.kind] || "alert-info");' .
	    '  $("#ts-progress-title").text(v.title); $("#ts-progress-detail").text(v.detail);' .
	    '  $("#ts-progress-count").text(v.total > 0 && (v.kind === "running" || v.kind === "waiting") ? v.done + " / " + v.total : "");' .
	    '  $("#ts-progress-bar").css("width", v.percent + "%");' .
	    '  $("#ts-progress").find(".progress").toggleClass("d-none", v.kind === "interrupted");' .
	    '}' .
	    'function poll() {' .
	    '  $.getJSON(' . json_encode($url) . ').done(function (v) { show(v); timer = setTimeout(poll, (v.kind === "running" || v.kind === "waiting") ? 2000 : 8000); })' .
	    '   .fail(function () { timer = setTimeout(poll, 15000); });' .
	    '}' .
	    'poll();' .
	    '});</script>';
}
