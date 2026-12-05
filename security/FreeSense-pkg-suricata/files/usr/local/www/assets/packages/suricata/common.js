/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {message} from '/assets/shared/language.js';
import {actionLink, el} from '/assets/shared/ui.js';

/** The section titles of the interface and advanced forms by the id the server sends. */
export function sectionTitle(id) {
	const titles = {
		general: message('General'), networks: message('Networks and lists'), blocking: message('Blocking'), logging: message('Alert logging'), eve: message('EVE JSON output'),
		applogs: message('HTTP and TLS logs'), capture: message('File store and packet capture'), stats: message('Statistics'), performance: message('Performance and detection engine'),
		flow: message('Flow and defragmentation'), stream: message('Stream engine'), apps: message('Application layer'), parsers: message('Protocol parsers'),
		advanced: message('Advanced configuration pass-through')
	};
	return titles[id] ?? id;
}

/** The current URL with some query values replaced. */
export function link(changes) {
	const query = new URLSearchParams(location.search);
	for (const [key, value] of Object.entries(changes)) {
		if (value === null || value === '') query.delete(key); else query.set(key, String(value));
	}
	const text = query.toString();
	return location.pathname + (text ? '?' + text : '');
}

/** Links that switch the interface of a page. */
export function interfaceLinks(values, key = 'uuid') {
	const nav = el('p');
	for (const row of values.interfaces) {
		if (row[key] === values.uuid || row.uuid === values.uuid) continue;
		nav.append(actionLink(row.descr, link({uuid: row.uuid, page: null}), 'interface'), ' ');
	}
	return values.interfaces.length > 1 ? nav : null;
}

export function pageLinks(values) {
	const nodes = [];
	if (values.page > 1) nodes.push(actionLink(message('Newer entries'), link({page: values.page - 1}), 'back'));
	if (values.more) nodes.push(actionLink(message('Older entries'), link({page: values.page + 1}), 'next'));
	return nodes;
}

export function time(seconds) {
	return seconds ? new Date(seconds * 1000).toLocaleString(document.documentElement.lang) : '';
}

export function done(saved, text) {
	return () => saved(text);
}

export function count(value) {
	return new Intl.NumberFormat(document.documentElement.lang).format(value);
}
