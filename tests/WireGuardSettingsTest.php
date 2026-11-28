<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Packages\WireGuard\IdentityStore;
use FreeSense\Packages\WireGuard\Settings;
use FreeSense\Packages\WireGuard\TunnelCatalog;
use FreeSense\Packages\WireGuard\WireGuardPeerPlan;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__, 2) . '/freesense/src/usr/local/FreeSense/autoload.php';
$lib = dirname(__DIR__) . '/net/FreeSense-pkg-WireGuard/files/usr/local/FreeSense/lib/Packages/WireGuard/';
foreach (['IdentityStore','TunnelAddresses','TunnelCatalog','TunnelTopology','Settings','WireGuardPeerPlan'] as $class) {
	require_once $lib . $class . '.php';
}
function checkWg(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}
function refuseWg(callable $action, string $class, ?string $field = null): void {
	try {
		$action();
	} catch (Throwable $error) {
		checkWg($error instanceof $class && ($field === null || $error instanceof InvalidField && $error->field === $field),
			'Unexpected class or field on WireGuard refusal.');
		return;
	}
	throw new RuntimeException('Expected WireGuard refusal.');
}
if (($argv[1] ?? '') === 'racing-peer') {
	[$file, $mode, $path, $tool, $revision, $lastOctet] = $argv;
	$store = new ConfigurationStore($path);
	$settings = new Settings($store, new IdentityStore($path . '/wireguard-keys', $tool));
	echo "waiting\n";
	fflush(STDOUT);
	try {
		$store->editDocument(fn(DOMDocument $doc) => $settings->execute('peer', [
			'revision'=>$revision,'description'=>'racer','publicKey'=>base64_encode(random_bytes(32)),
			'endpoint'=>'198.51.100.8','endpointPort'=>51820,'allowedIps'=>["10.9.0.$lastOctet/32"],
			'keepalive'=>0,'presharedKey'=>base64_encode(random_bytes(32))], $doc));
		exit(0);
	} catch (DomainException) {
		exit(75);
	}
}
$root = realpath(sys_get_temp_dir()) . '/fs-wg-test-' . bin2hex(random_bytes(8));
mkdir($root, 0700);
try {
	$tool = '/usr/bin/wg';
	if (!is_executable($tool)) {
		$tool = $root . '/wg';
		copy(__DIR__ . '/fixtures/wg-test-tool', $tool);
		chmod($tool, 0700);
	}
	$config = $root . '/config';
	mkdir($config, 0700);
	$store = new ConfigurationStore($config);
	$xml = '<freesense format="2.0"><interfaces><lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>'
		. '<wan><enable/><if>em1</if><ipaddr>198.51.100.1</ipaddr><subnet>24</subnet></wan><opt1><enable/><if>tun_wg0</if></opt1></interfaces>'
		. '<installedpackages><otherpackage>preserved</otherpackage></installedpackages></freesense>';
	$store->save($xml);
	$vault = $config . '/wireguard-keys';
	$keys = new IdentityStore($vault, $tool);
	$settings = new Settings($store, $keys);
	$read = fn(): array => $settings->snapshot($store->document());
	$edit = fn(string $op, array $f, ?string $rev = null): array => $store->editDocument(
		fn(DOMDocument $doc): array => $settings->execute($op, ['revision'=>$rev ?? $settings->snapshot($doc)['revision']] + $f, $doc));
	$fresh = $read();
	checkWg($fresh['tunnel'] === null && $fresh['peers'] === [] && $fresh['availableRoles'] === ['opt1'] && !file_exists($vault),
		'Read-only empty WireGuard snapshot created identity material.');
	$tun = ['enabled'=>true, 'role'=>'opt1', 'description'=>'Lab <WG> & edge', 'listenPort'=>51820, 'address'=>'10.9.0.1/24'];
	refuseWg(fn() => $edit('tunnel', array_replace($tun, ['address'=>'192.0.2.12/24'])), InvalidField::class, 'address');
	checkWg(!file_exists($vault), 'Rejected overlapping tunnel generated a secret.');
	try {
		$store->editDocument(function (DOMDocument $doc) use ($settings, $tun, $fresh): void {
			$settings->execute('tunnel', ['revision'=>$fresh['revision']] + $tun, $doc);
			throw new DomainException('Simulated failure between secret durability and XML commit.');
		});
	} catch (DomainException) {}
	$orphan = glob($vault . '/*.key');
	checkWg(count($orphan) === 1 && $read() === $fresh, 'Interrupted configuration published an incomplete identity.');
	$made = $edit('tunnel', $tun);
	checkWg(!file_exists($orphan[0]), 'An unreferenced key from an interrupted save survived retry.');
	$tunnel = $made['tunnel'];
	checkWg($read() === $made && $tunnel['description'] === $tun['description'] && $tunnel['device'] === 'tun_wg0'
		&& !isset($tunnel['keyRef']) && count(glob($vault . '/*.key')) === 1, 'Tunnel creation lost identity or metadata.');
	refuseWg(fn() => $edit('tunnel', $tun, $fresh['revision']), DomainException::class);
	$idPath = $store->withLockedDocument(fn($doc) => $settings->withKeys($doc, static fn($v, $path) => $path));
	$private = trim(file_get_contents($idPath));
	checkWg($keys->publicKey($private) === $tunnel['publicKey'] && (fileperms($idPath) & 0777) === 0600
		&& (fileperms($vault) & 0777) === 0700, 'Native derivation or key ownership failed.');
	checkWg($edit('tunnel', $tun) === $made && count(glob($vault . '/*.key')) === 1, 'Unchanged tunnel regenerated an identity.');

	$psk = base64_encode(random_bytes(32));
	$peer = ['description'=>'peer one','publicKey'=>base64_encode(random_bytes(32)),'endpoint'=>'198.51.100.2',
		'endpointPort'=>51820,'allowedIps'=>['10.9.0.2/32','10.9.0.3/32'],'keepalive'=>25];
	$with = $edit('peer', $peer + ['presharedKey'=>$psk]);
	$id = $with['peers'][0]['id'];
	checkWg($read() === $with && $with['peers'][0]['hasPresharedKey'] && !isset($with['peers'][0]['pskRef'])
		&& $edit('peer', $peer + ['id'=>$id]) === $with && $edit('peer', $peer + ['id'=>$id,'presharedKey'=>$psk]) === $with,
		'Ordinary peer save changed stable identity or write-only PSK.');
	$count = count(glob($vault . '/*.key'));
	foreach ([['allowedIps'=>['10.9.0.0/32']], ['allowedIps'=>['10.9.0.255/32']], ['allowedIps'=>['10.9.0.1/32']],
		['allowedIps'=>['10.9.1.9/32']], ['allowedIps'=>['10.9.0.4/31']], ['allowedIps'=>['10.9.0.2/32','10.9.0.2/32']],
		['endpoint'=>'10.9.0.9'], ['endpoint'=>'192.0.2.2'], ['endpoint'=>'198.51.100.1'], ['endpointPort'=>65536],
		['publicKey'=>$tunnel['publicKey']], ['publicKey'=>base64_encode(str_repeat("\0", 32))], ['keepalive'=>-1]] as $bad) {
		refuseWg(fn() => $edit('peer', array_replace($peer, $bad) + ['id'=>$id,'presharedKey'=>base64_encode(random_bytes(32))]),
			InvalidField::class, array_key_first($bad));
	}
	$second = array_replace($peer, ['publicKey'=>base64_encode(random_bytes(32)),'endpoint'=>'198.51.100.3']);
	refuseWg(fn() => $edit('peer', $second + ['presharedKey'=>base64_encode(random_bytes(32))]), InvalidField::class, 'allowedIps');
	refuseWg(fn() => $edit('peer', $peer + ['id'=>$id,'presharedKey'=>$psk,'clearPreshared'=>true]), InvalidField::class, 'presharedKey');
	checkWg(count(glob($vault . '/*.key')) === $count && $read() === $with, 'Invalid peer retained a new key or saved a draft.');
	$paths = $store->withLockedDocument(fn($doc) => $settings->withKeys($doc, static fn($v, $path, $paths) => $paths));
	checkWg(array_keys($paths) === [$id] && trim(file_get_contents($paths[$id])) === $psk, 'Native peer PSK binding differs.');
	$state = static fn(bool $enabled, ?string $rev = null) => $edit('setPeerEnabled', ['id'=>$id,'enabled'=>$enabled], $rev);
	$nativePeers = static fn() => TunnelCatalog::enabledPeers($read()['peers']);
	$beforeToggle = $store->read();
	checkWg($with['peers'][0]['enabled'] && !str_contains($beforeToggle, '"keepalive":25,"enabled":true'),
		'Existing peer gained an explicit enabled field in its stored catalog.');
	$off = $state(false);
	checkWg($off['revision'] !== $with['revision'] && $off['tunnel'] === $tunnel &&
		$off['peers'][0] === array_replace($with['peers'][0], ['enabled'=>false]) && $nativePeers() === [],
		'Disable altered peer properties or left the peer eligible for native apply.');
	checkWg($store->withLockedDocument(fn($doc) => $settings->withKeys($doc, static fn($model, $key, $files) => $files)) === []
		&& trim(file_get_contents($paths[$id])) === $psk, 'A disabled peer disclosed its PSK path to native apply or lost its credential.');
	checkWg($state(false) === $off && $edit('peer', $peer + ['id'=>$id]) === $off, 'An omitted flag re-enabled a disabled peer.');
	refuseWg(fn()=> $state(true, $with['revision']), DomainException::class);
	refuseWg(fn()=> $edit('setPeerEnabled', ['id'=>$id, 'enabled'=>'yes']), InvalidField::class, 'enabled');
	refuseWg(fn()=> $edit('setPeerEnabled', ['id'=>str_repeat('0',32), 'enabled'=>true]), InvalidField::class, 'id');
	refuseWg(fn()=> $edit('peer', $second), InvalidField::class, 'allowedIps');
	$settings->backup();
	$otherPeer = $edit('peer', array_replace($second,['description'=>'other','allowedIps'=>['10.9.0.8/32']]))['peers'][1];
	$command = WireGuardPeerPlan::forPeers(array_fill_keys([$peer['publicKey'], $otherPeer['publicKey']], null), $nativePeers(), [], [])->arguments;
	checkWg($command === ['peer',$peer['publicKey'],'remove','peer',$otherPeer['publicKey'],'preshared-key','/dev/null',
		'endpoint','198.51.100.3:51820','allowed-ips','10.9.0.8/32','persistent-keepalive','25'],
		'The native command did not withdraw exactly the disabled identity and keep the second peer.');
	$restoredOff = $settings->restore($read()['revision']);
	checkWg($restoredOff === $off && $state(true) === $with && $store->read() === $beforeToggle,
		'Backup or enable failed to recover the original peer and its exact catalog.');
	$command = WireGuardPeerPlan::forPeers([], $nativePeers(), $paths, [])->arguments;
	checkWg($command === ['peer',$peer['publicKey'],'preshared-key',$paths[$id],'endpoint','198.51.100.2:51820',
		'allowed-ips','10.9.0.2/32,10.9.0.3/32','persistent-keepalive','25'], 'Re-enable supplied incorrect native inputs.');
	$versions = WireGuardPeerPlan::forPeers([], $nativePeers(), $paths, [])->keyVersions;
	$installed = [$peer['publicKey']=>['endpoint'=>'198.51.100.2:51820','allowed'=>$peer['allowedIps'],'keepalive'=>25],
		$otherPeer['publicKey']=>null];
	$onlyRetire = WireGuardPeerPlan::forPeers($installed, $nativePeers(), $paths, $versions);
	checkWg($onlyRetire->arguments === ['peer',$otherPeer['publicKey'],'remove'], 'An unaffected session was reset while retiring another peer.');
	unset($installed[$otherPeer['publicKey']]);
	$changePsk = WireGuardPeerPlan::forPeers($installed, $nativePeers(), [$id=>'/fixture/replaced.key'], $versions);
	$clearPsk = WireGuardPeerPlan::forPeers($installed, $nativePeers(), [], $versions);
	checkWg($changePsk->arguments[3] === '/fixture/replaced.key' && $clearPsk->arguments[3] === '/dev/null'
		&& $changePsk->keyVersions !== $versions && $clearPsk->keyVersions !== $versions,
		'Secret replacement or removal was skipped for an otherwise unchanged peer.');
	$public = json_encode($read(), JSON_THROW_ON_ERROR) . $store->read() . file_get_contents($config . '/config-history.json');
	checkWg(!str_contains($public, $psk) && !str_contains($public, $private), 'Confidential bytes escaped into a public view or XML.');
	$settings->backup();
	$backup = $vault . '/backup.json';
	checkWg((fileperms($backup) & 0777) === 0600, 'Backup mode is public.');
	$noPsk = $edit('peer', $peer + ['id'=>$id,'clearPreshared'=>true]);
	checkWg(!$noPsk['peers'][0]['hasPresharedKey'], 'Explicit PSK removal failed.');
	$rotated = $edit('rotate', ['publicKey'=>$tunnel['publicKey']]);
	checkWg($rotated['tunnel']['id'] === $tunnel['id'] && $rotated['tunnel']['publicKey'] !== $tunnel['publicKey'], 'Rotation failed.');
	refuseWg(fn()=> $edit('rotate', ['publicKey'=>$tunnel['publicKey']]), InvalidField::class, 'publicKey');
	$restored = $settings->restore($rotated['revision']);
	checkWg($restored === $with && $read() === $with, 'Protected backup failed to restore the exact package generation.');
	$removed = $edit('removePeer', ['id'=>$id]);
	checkWg($removed['peers'] === [] && $removed['tunnel'] === $tunnel, 'Peer removal changed the tunnel identity.');
	$lock = fopen($config . '/config.lock', 'ce');
	flock($lock, LOCK_EX);
	$children = [];
	foreach (['15','16'] as $octet) {
		$child = proc_open([PHP_BINARY, __FILE__, 'racing-peer', $config, $tool, $removed['revision'], $octet], [1=>['pipe','w']], $pipes);
		checkWg(is_resource($child) && fgets($pipes[1]) === "waiting\n", 'Concurrent WireGuard editor failed to start.');
		fclose($pipes[1]);
		$children[] = $child;
	}
	fclose($lock);
	$codes = array_map(proc_close(...), $children);
	sort($codes);
	$winner = $read();
	checkWg($codes === [0,75] && count($winner['peers']) === 1 && $winner['peers'][0]['hasPresharedKey'],
		'Concurrent peer writers failed to preserve one revision and its secret.');
	$removed = $edit('removePeer', ['id'=>$winner['peers'][0]['id']]);
	$store->save(str_replace('<if>tun_wg0</if>', '<if>em2</if>', $store->read()));
	refuseWg(fn()=> $edit('tunnel', $tun, $removed['revision']), DomainException::class);
	refuseWg(fn()=> $store->withLockedDocument(fn($doc) => $settings->withKeys($doc, static fn()=> true)), InvalidField::class, 'role');
	checkWg(!$edit('tunnel', array_replace($tun, ['enabled'=>false]))['tunnel']['enabled'], 'Reassigned tunnel could not be disabled.');

	// Reinstall on a separate configuration tree with no prior key files. The protected backup is sufficient.
	$other = $root . '/restored';
	mkdir($other, 0700);
	mkdir($other . '/wireguard-keys', 0700);
	$targetBackup = $other . '/wireguard-keys/backup.json';
	copy($backup, $targetBackup);
	chmod($targetBackup, 0600);
	$destination = new ConfigurationStore($other);
	$destination->save($xml);
	$replacement = new Settings($destination, new IdentityStore($other . '/wireguard-keys', $tool));
	$rev = $replacement->snapshot($destination->document())['revision'];
	checkWg($replacement->restore($rev) === $with && str_contains($destination->read(), '<otherpackage>preserved</otherpackage>'),
		'Reinstall changed an unrelated package or lost the tunnel identity.');
	$replacement->withKeys($destination->document(), static function ($model, $file, $files) use ($private, $psk, $id): void {
		checkWg(trim(file_get_contents($file)) === $private && trim(file_get_contents($files[$id])) === $psk,
			'Reinstall restored different key bytes.');
	});
	chmod($targetBackup, 0644);
	refuseWg(fn()=> $replacement->restore($with['revision']), RuntimeException::class);
	chmod($targetBackup, 0600);
	$bad = json_decode(file_get_contents($targetBackup), true, flags: JSON_THROW_ON_ERROR);
	$bad['keys'][$bad['catalog']['tunnel']['keyRef']] = base64_encode(random_bytes(32));
	file_put_contents($targetBackup, json_encode($bad, JSON_THROW_ON_ERROR));
	refuseWg(fn()=> $replacement->restore($with['revision']), RuntimeException::class);
	checkWg($replacement->snapshot($destination->document()) === $with, 'Invalid backup changed the saved generation.');
	$missing = $replacement->withKeys($destination->document(), static fn($model, $file) => $file);
	unlink($missing);
	refuseWg(fn()=> $replacement->withKeys($destination->document(), static fn()=> true), RuntimeException::class);
	symlink($targetBackup, $missing);
	refuseWg(fn()=> $replacement->withKeys($destination->document(), static fn()=> true), RuntimeException::class);
	echo "WireGuard settings, confidential identity, stale edits and private reinstall recovery passed.\n";
} finally {
	$files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
	foreach ($files as $file) {
		$file->isDir() && !$file->isLink() ? rmdir($file->getPathname()) : unlink($file->getPathname());
	}
	rmdir($root);
}
