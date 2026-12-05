<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Http\Packages\PackagePage;
use FreeSense\Http\Packages\PackageRegistration;

require dirname(__DIR__, 2) . '/freesense/src/usr/local/FreeSense/autoload.php';

// An installed package page may extend a sibling class of its own port, as it does on a device where /usr/local/FreeSense/lib is one tree.
spl_autoload_register(static function (string $name): void {
	$file = '/FreeSense/lib/' . str_replace('\\', '/', substr($name, strlen('FreeSense\\'))) . '.php';
	foreach (glob(dirname(__DIR__) . '/*/*/files/usr/local' . $file) ?: [] as $found) {
		require_once $found;
	}
});

// A broken local registration is isolated at runtime. Catch each such omission before admitting a port.
$ids = [];
$paths = [];
foreach (glob(dirname(__DIR__) . '/*/*/files/usr/local/share/FreeSense/web-packages/*.json') as $file) {
	$prefix = dirname($file, 4);
	$id = basename($file, '.json');
	$item = PackageRegistration::installed($prefix)[$id] ?? null;
	if (isset($ids[$id]) || $item === null) {
		throw new RuntimeException("Duplicate or invalid shipped management registration: $id");
	}
	$ids[$id] = true;
	$metadata = json_decode(file_get_contents($file), flags: JSON_THROW_ON_ERROR);
	if (isset($metadata->dashboardWidget) && $item->widget === null) {
		throw new RuntimeException("Invalid shipped dashboard widget for $id.");
	}
	$provider = $metadata->provider;
	$classFile = $prefix . '/FreeSense/lib/' . str_replace('\\', '/', substr($provider, strlen('FreeSense\\'))) . '.php';
	if (!is_file($classFile)) {
		throw new RuntimeException("Missing management provider for $id.");
	}
	require_once $classFile;
	$class = new ReflectionClass($provider);
	if (!$class->isInstantiable() || !$class->implementsInterface(PackagePage::class)
		|| ($class->getConstructor()?->getNumberOfRequiredParameters() ?? 0) !== 0
		|| realpath($classFile) !== $class->getFileName()) {
		throw new RuntimeException("Incorrect management provider contract for $id.");
	}
	if ($item->pagePath !== null) {
		if (isset($paths[$item->pagePath])) {
			throw new RuntimeException("Duplicate installed management route for $id.");
		}
		$paths[$item->pagePath] = $id;
	}
	if ($item->module !== null && !is_file($prefix . "/www/assets/packages/{$item->module}/page.js")) {
		throw new RuntimeException("The browser module for $id is missing from its package.");
	}
	foreach ($item->commands as $command) {
		if (($command['requiresActivePolicy'] ?? false) && !$class->implementsInterface(\FreeSense\Http\Packages\ConfirmedPackagePage::class)) {
			throw new RuntimeException("The provider for $id cannot verify active policy.");
		}
	}
}
echo 'Validated ', count($ids), " shipped optional management registrations and provider classes.\n";
