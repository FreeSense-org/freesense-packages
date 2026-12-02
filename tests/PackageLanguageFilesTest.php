<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Language\Catalogue;

/*
 * The language files of the Optional Packages (planning/language-system.md, phase 4). Every port that registers pages ships
 * `lang/<package-id>/<code>.json` (the port name without FreeSense-pkg-, lower case, `_` as `-`) with German text; the file is valid,
 * listed in the port's pkg-plist and installed by its Makefile; it holds no text that core also translates; and every title,
 * label, description and confirmation of its manifests and every message() text of its browser scripts has an entry in the file
 * or in core.
 */
require dirname(__DIR__, 2) . '/freesense/src/usr/local/FreeSense/autoload.php';

function packageFilesCheck(bool $ok, string $message): void { if (!$ok) throw new RuntimeException($message); }

/** The operator-readable text of a manifest, found by key. */
function packageFilesTexts(mixed $node, ?string $key = null): array {
	$found = [];
	if (is_array($node)) {
		foreach ($node as $name => $value) {
			$found = [...$found, ...packageFilesTexts($value, is_string($name) ? $name : $key)];
		}
	} elseif (is_string($node) && in_array($key, ['title', 'menuTitle', 'serviceLabel', 'label', 'description', 'confirmation'], true) && preg_match('/[A-Za-z]{2}/', $node) === 1) {
		$found[] = $node;
	}
	return $found;
}

$ports = 0;
$files = 0;
foreach (glob(dirname(__DIR__) . '/*/FreeSense-pkg-*', GLOB_ONLYDIR) ?: [] as $port) {
	$name = basename($port);
	$id = strtolower(str_replace('_', '-', substr($name, strlen('FreeSense-pkg-'))));
	$manifests = glob("$port/files/usr/local/share/FreeSense/web-packages/*.json") ?: [];
	$langRoot = "$port/files/usr/local/share/FreeSense/lang";
	if ($manifests === []) {
		packageFilesCheck(!is_dir($langRoot), "$name has no registration, so it has no language files to ship.");
		continue;
	}
	packageFilesCheck(is_dir($langRoot), "$name registers pages but ships no language files.");
	packageFilesCheck(array_map('basename', glob("$langRoot/*") ?: []) === [$id], "$name must ship exactly the lang directory $id.");
	$plist = (string)file_get_contents("$port/pkg-plist");
	$makefile = (string)file_get_contents("$port/Makefile");
	$entries = glob("$langRoot/$id/*") ?: [];
	packageFilesCheck(in_array("$langRoot/$id/de_DE.json", $entries, true), "$name ships no German file.");
	$texts = [];
	foreach ($manifests as $manifest) {
		$texts = [...$texts, ...packageFilesTexts(json_decode((string)file_get_contents($manifest), true, flags: JSON_THROW_ON_ERROR))];
	}
	$scripts = [];
	$assets = "$port/files/usr/local/www/assets";
	foreach (is_dir($assets) ? new RecursiveIteratorIterator(new RecursiveDirectoryIterator($assets, FilesystemIterator::SKIP_DOTS)) : [] as $script) {
		if ($script->getExtension() === 'js') {
			preg_match_all('/(?<![\w.])(?:message|translated)\(\s*\'((?:[^\'\\\\]|\\\\.)*)\'\s*[,)]/', (string)file_get_contents($script->getPathname()), $calls);
			foreach ($calls[1] as $call) $scripts[stripcslashes($call)] = true;
		}
	}
	foreach ($entries as $path) {
		$code = basename($path, '.json');
		packageFilesCheck(preg_match('/\A[a-z]{2,3}_[A-Z]{2}\z/', $code) === 1 && is_file($path) && !is_link($path), "$name: $path is not a language file.");
		$catalogue = Catalogue::fromFile($path);
		packageFilesCheck($catalogue->meta['code'] === $code, "$name: _meta.code of $code.json differs from its name.");
		$relative = "share/FreeSense/lang/$id/$code.json";
		packageFilesCheck(in_array($relative, array_map('trim', explode("\n", $plist)), true), "$name: pkg-plist does not list $relative.");
		packageFilesCheck(str_contains($makefile, "lang/$id/$code.json") || str_contains($makefile, '< "${PLIST}"'), "$name: the Makefile does not install $relative.");
		$coreFile = dirname(__DIR__, 2) . "/freesense/src/usr/local/share/FreeSense/lang/core/$code.json";
		$core_code = is_file($coreFile) ? Catalogue::fromFile($coreFile)->entries : [];
		$clash = array_keys(array_intersect_key($catalogue->entries, $core_code));
		packageFilesCheck($clash === [], "$name: $code.json translates text that core also has, e.g. " . ($clash[0] ?? ''));
		$missing = array_values(array_filter([...$texts, ...array_keys($scripts)], static fn(string $text): bool => !isset($catalogue->entries[$text]) && !isset($core_code[$text])));
		packageFilesCheck($missing === [], "$name: $code has no entry for " . count($missing) . " texts, e.g. " . ($missing[0] ?? ''));
		++$files;
	}
	++$ports;
}
packageFilesCheck($ports >= 19, 'Too few ports with language files: ' . $ports);
echo "Validated $files language files of $ports Optional Packages.\n";
