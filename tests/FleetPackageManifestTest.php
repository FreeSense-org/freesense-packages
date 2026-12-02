<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

/* The Fleet port names its files one by one. The other tests load the sources from the tree, so a file the port
 * forgets to install fails only in the package build or on the appliance. */
$port = dirname(__DIR__) . '/sysutils/FreeSense-pkg-Fleet';
$makefile = (string)file_get_contents("$port/Makefile");
$manifest = array_values(array_filter(array_map('trim', file("$port/pkg-plist") ?: []),
	static fn(string $line): bool => $line !== '' && !str_starts_with($line, '@')));

function checkManifest(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

$shipped = [];
foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator("$port/files/usr/local", FilesystemIterator::SKIP_DOTS)) as $file) {
	$shipped[] = str_replace('\\', '/', substr($file->getPathname(), strlen("$port/files/usr/local/")));
}
sort($shipped);
$listed = $manifest;
sort($listed);
checkManifest($shipped === $listed, 'pkg-plist differs from files/: ' . implode(' ', [...array_diff($shipped, $listed), ...array_diff($listed, $shipped)]));

checkManifest(preg_match('/^\.for page in (.+)$/m', $makefile, $loop) === 1, 'The Makefile has no page loop.');
$pages = preg_split('/\s+/', trim($loop[1])) ?: [];
$words = preg_split('/[\s\/]+/', $makefile) ?: [];
foreach ($listed as $path) {
	if (preg_match('~\A(?:share/FreeSense/web-packages/(?<registration>[a-z-]+)\.json|www/assets/packages/(?<asset>[a-z-]+)/page\.js)\z~', $path, $page) === 1) {
		$id = ($page['asset'] ?? '') !== '' ? $page['asset'] : $page['registration'];
		checkManifest(in_array($id, $pages, true), "The Makefile page loop does not install $path.");
	} else {
		checkManifest(in_array(basename($path), $words, true), "The Makefile does not install $path.");
	}
}
echo 'The Fleet port installs all ' . count($listed) . " files its manifest lists.\n";
