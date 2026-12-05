<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/*
 * The Fleet controller keeps its master key, signing key and overlay private key as root-only files (no secure-storage library).
 * This test pins what that costs and what it must not cost: the keys are in no configuration export or backup, in no replica
 * copy and no self-backup except sealed (only the recovery-key envelope carries the master key), the files are mode 0600 and owned
 * by root, and no page, API view or log line carries them.
 */
use FreeSense\Config\Backup\{BackupBuilder,BackupExtraData};
use FreeSense\Config\{ConfigurationStore,PrivateFile};
use FreeSense\Fleet\{NodeFiles,NodeReplicaVault};
use FreeSense\Packages\Fleet\{ActivityPage,BackupPage,ConnectionPage,ControllerRecovery,ControllerSelfBackup,ControllerVault,RecoveryKey,RecoveryPage,ReplicaSync};

require dirname(__DIR__,2).'/freesense/src/usr/local/FreeSense/autoload.php';
spl_autoload_register(static function (string $name): void {
	$prefix = 'FreeSense\\Packages\\Fleet\\';
	if (str_starts_with($name,$prefix)) require dirname(__DIR__).'/sysutils/FreeSense-pkg-Fleet/files/usr/local/FreeSense/lib/Packages/Fleet/'.substr($name,strlen($prefix)).'.php';
});
function keyCheck(bool $ok,string $why): void {
	if (!$ok) throw new RuntimeException($why);
}
function keyRemove(string $path): void {
	foreach (glob($path.'/{,.}*',GLOB_BRACE) ?: [] as $entry) {
		if (in_array(basename($entry),['.','..'],true)) continue;
		is_dir($entry) && !is_link($entry) ? keyRemove($entry) : unlink($entry);
	}
	@rmdir($path);
}

$root = sys_get_temp_dir().'/fs-fleet-keys-'.bin2hex(random_bytes(6));
mkdir($root,0700);
register_shutdown_function(static fn() => keyRemove($root));
$config = $root.'/primary/conf/freesense';
mkdir($config,0700,true);
putenv('FREESENSE_CONFIG_DIR='.$config);
$store = new ConfigurationStore($config);
$store->save('<freesense format="2.0"><system><hostname>fw</hostname></system><installedpackages><fleet><role>controller</role></fleet></installedpackages></freesense>');

// The secrets, each with the forms a careless copy would carry: raw, base64, hex and the lines of a PEM body.
$wg = random_bytes(32);
$body = chunk_split(base64_encode(random_bytes(48)),64,"\n");
$pem = "-----BEGIN PRIVATE KEY-----\n".$body."-----END PRIVATE KEY-----\n";
$vault = new ControllerVault($config);
$vault->transaction(static function (array &$db) use ($wg): void {
	$db['identity'] = ['prefix'=>'fd00112233445566','private'=>base64_encode($wg),'public'=>base64_encode(random_bytes(32)),'signing'=>"-----BEGIN PUBLIC KEY-----\npublic\n-----END PUBLIC KEY-----\n"];
	foreach (['node-aaaaaaaaaaaaaaaa'=>16,'node-bbbbbbbbbbbbbbbb'=>17] as $id=>$host) {
		$db['nodes'][$id] = ['label'=>'Branch '.substr($id,5,1),'node'=>$id,'role'=>'managed','fingerprint'=>str_repeat('1',64),'callback'=>'callback-credential','host'=>$host,'hostname'=>'fw'.$host];
	}
});
PrivateFile::replace($vault->directory.'/signing.pem',$pem);
$master = $vault->read('master.key',SODIUM_CRYPTO_SECRETBOX_KEYBYTES) ?? throw new RuntimeException('The controller has no master key.');
$secrets = ['master key'=>$master,'overlay private key'=>$wg,'signing key'=>$pem];
$forms = [];
foreach ($secrets as $name=>$bytes) {
	$forms[$name] = [$bytes,base64_encode($bytes),bin2hex($bytes),strtoupper(bin2hex($bytes)),rtrim(strtr(base64_encode($bytes),'+/','-_'),'=')];
}
foreach (array_filter(explode("\n",trim($body))) as $line) $forms['signing key'][] = $line;
/** The names of the secrets that appear in a text, in any of their forms. */
$leaks = static function (string $text) use ($forms): array {
	$found = [];
	foreach ($forms as $name=>$candidates) {
		foreach ($candidates as $candidate) if ($candidate !== '' && str_contains($text,$candidate)) $found[$name] = true;
	}
	return array_keys($found);
};
keyCheck($leaks(file_get_contents($vault->directory.'/master.key')) === ['master key'],'The leak detector must see the key where it is stored.');
keyCheck($leaks($pem) === ['signing key'],'The leak detector must see the signing key.');

// Cover every kind of file the controller writes: the recovery key, the self-backup and collected archives.
$recovery = new ControllerRecovery($vault);
$vault->transaction(static function (array &$db): void { $db['backups'] = []; });
$archive = bin2hex(random_bytes(16));
PrivateFile::replace($vault->directory.'/backup-'.$archive.'.bin',random_bytes(4096));
$vault->transaction(static function (array &$db) use ($archive): void {
	$db['backups'][$archive] = ['node'=>'node-aaaaaaaaaaaaaaaa','label'=>'Branch a','time'=>1,'bytes'=>1,'sha256'=>str_repeat('0',64),'pinned'=>false];
});
$revision = $vault->inspect(static fn(array $db): string => ControllerRecovery::settings($db)['replicaRevision']);
$recovery->configure($revision,['all']);
$typed = $recovery->createKey($vault->inspect(static fn(array $db): string => ControllerRecovery::settings($db)['replicaRevision']),1700000000);
$self = (new ControllerSelfBackup($vault))->create(1700000050);

// 3. The key files are mode 0600 and owned by root; a looser or foreign file is refused, not used.
$root0 = function_exists('posix_geteuid') ? posix_geteuid() === 0 : true;
$files = array_values(array_filter(scandir($vault->directory) ?: [],static fn(string $name): bool => $name[0] !== '.' && is_file($vault->directory.'/'.$name)));
foreach (['master.key','database.bin','signing.pem','recovery.env','initialized',ControllerSelfBackup::name(1700000050),'backup-'.$archive.'.bin'] as $name) {
	keyCheck(in_array($name,$files,true),"The vault lacks $name.");
}
foreach ($files as $name) {
	// The lock file only serialises access: it is empty and sits in the private 0700 directory.
	if ($name === 'service.lock') {
		keyCheck(filesize($vault->directory.'/'.$name) === 0,'The lock file must stay empty.');
		continue;
	}
	$stat = lstat($vault->directory.'/'.$name);
	keyCheck(($stat['mode'] & 0777) === 0600 && ($stat['mode'] & 0170000) === 0100000,"$name is not a regular file of mode 0600.");
	if ($root0) keyCheck($stat['uid'] === 0 && $stat['gid'] === 0,"$name is not owned by root.");
}
keyCheck((fileperms($vault->directory) & 077) === 0,'The vault directory is open to group or others.');
foreach (['master.key'=>32,'signing.pem'=>1024,'database.bin'=>ControllerVault::LIMIT] as $name=>$limit) {
	$path = $vault->directory.'/'.$name;
	chmod($path,0640);
	try { $vault->read($name,$limit); throw new LogicException("$name with mode 0640 was read."); } catch (RuntimeException) { /* refused */ }
	chmod($path,0600);
	keyCheck($vault->read($name,$limit) !== null,"$name is unreadable at mode 0600.");
}
if ($root0 && function_exists('posix_getuid')) {
	// A key file owned by someone else is refused as well (only checkable as root).
	chown($vault->directory.'/master.key',65534);
	try { $vault->read('master.key',32); throw new LogicException('A foreign-owned master key was read.'); } catch (RuntimeException) { /* refused */ }
	chown($vault->directory.'/master.key',0);
}
// Whatever the code writes goes through PrivateFile::replace, which creates the file private before it is renamed into place.
$fresh = $vault->directory.'/probe.key';
PrivateFile::replace($fresh,'x');
keyCheck((fileperms($fresh) & 0777) === 0600,'A new private file is not 0600.');
unlink($fresh);

// 2. Stored copies: only the recovery envelope opens to the master key, and only with the typed recovery key.
$envelope = (string)file_get_contents($vault->directory.'/recovery.env');
keyCheck($leaks($envelope) === [] && RecoveryKey::open($envelope,RecoveryKey::bytes($typed))===$master,'The envelope must seal the master key.');
keyCheck(!str_contains($envelope,$typed) && !str_contains($envelope,RecoveryKey::bytes($typed)),'The recovery key must never be stored.');
keyCheck($leaks((string)file_get_contents($vault->directory.'/database.bin')) === [],'The controller database holds the keys in the clear.');
$sealed = (string)file_get_contents($vault->directory.'/'.ControllerSelfBackup::name(1700000050));
keyCheck($leaks($sealed) === [],'The self-backup holds a key in the clear.');
keyCheck(ControllerSelfBackup::open($sealed,$master)['signing.pem'] === $pem,'The self-backup must restore with the master key from the envelope.');
// Without the master key, neither the envelope nor the backup gives the signing key up; the wrong recovery key opens nothing.
keyCheck(RecoveryKey::open($envelope,random_bytes(20)) === null,'A wrong recovery key opened the envelope.');
try { ControllerSelfBackup::open($sealed,random_bytes(32)); throw new LogicException('A wrong master key opened the self-backup.'); } catch (DomainException) { /* refused */ }

// The replica copies a firewall holds: run the real sync into real stores and read every item back, as the firewall's archive does.
$stores = [];
foreach (['node-aaaaaaaaaaaaaaaa','node-bbbbbbbbbbbbbbbb'] as $id) {
	$dir = $root.'/'.$id.'/conf/freesense';
	mkdir(dirname($dir).'/fleet',0700,true);
	$stores[$id] = new NodeReplicaVault(new NodeFiles($dir),NodeReplicaVault::QUOTA);
}
$request = static function (string $node,string $method,?array $body) use (&$stores): array {
	$wire = $body === null ? null : json_decode(json_encode($body),true);
	$values = $method === 'GET' ? $stores[$node]->list() : $stores[$node]->handle($wire);
	return [200,json_decode(json_encode(['data'=>['values'=>$values]]))];
};
$run = (new ReplicaSync($vault,$config,$request))->run(1700000100);
keyCheck($run['synced'] === 2,'The copies were not synced.');
$exports = 0;
foreach (array_keys($stores) as $id) {
	$out = $root.'/'.$id.'/export.json';
	$stores[$id]->export($out);
	$text = (string)file_get_contents($out);
	$archiveJson = json_decode($text,true);
	keyCheck(is_array($archiveJson) && isset($archiveJson['items']['ctl.recovery']),'The firewall archive lacks the envelope.');
	keyCheck($leaks($text) === [],"The copy archive of $id holds a key in the clear.");
	foreach ($archiveJson['items'] as $item => $entry) {
		keyCheck($leaks((string)base64_decode($entry['data'],true)) === [],"The copy $item of $id holds a key in the clear.");
	}
	// The files the firewall keeps on disk are the same sealed blobs.
	$iterator = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root.'/'.$id.'/conf',FilesystemIterator::SKIP_DOTS));
	foreach ($iterator as $file) {
		if ($file->isFile() && basename($file->getPathname()) !== 'export.json') keyCheck($leaks((string)file_get_contents($file->getPathname())) === [],'A stored replica file holds a key in the clear.');
	}
	$exports++;
}
keyCheck($exports === 2,'Both copies must be checked.');

// 1. Configuration export and backup: the configuration holds none of the keys, the backup builder carries only its fixed files.
$xml = $store->document()->saveXML();
$extra = (new ReflectionClassConstant(BackupExtraData::class,'FILES'))->getValue();
foreach ($extra as $name=>[,$path]) {
	keyCheck(!str_contains($path,'fleet') && !str_contains($name,'master') && !str_contains($name,'signing'),'A backup file entry names the Fleet vault.');
}
foreach ([[null,[]],[null,['extra'=>true,'ssh'=>true]],[null,['nopackages'=>true]],[null,['passphrase'=>'correct horse battery staple']]] as [$area,$options]) {
	$built = (new BackupBuilder(new BackupExtraData($root.'/primary')))->build($xml,$area,$options,1700000200,$options === [] || !isset($options['passphrase']) ? null : 1000);
	keyCheck($leaks($built['content']) === [],'A configuration export holds a key in the clear.');
}
keyCheck($leaks($xml) === [],'The saved configuration holds a key in the clear.');
$tree = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($config,FilesystemIterator::SKIP_DOTS));
foreach ($tree as $file) {
	if ($file->isFile()) keyCheck($leaks((string)file_get_contents($file->getPathname())) === [],'A file in the configuration directory holds a key in the clear: '.$file->getFilename());
}
foreach (BackupBuilder::presentAreas($store->document()) as $area) {
	$built = (new BackupBuilder(new BackupExtraData($root.'/primary')))->build($xml,$area,['extra'=>true],1700000200);
	keyCheck($leaks($built['content']) === [],'An area backup holds a key in the clear.');
}

// 4. No page or API view carries a key, and the activity log can only hold reviewed names.
foreach ([new RecoveryPage(),new BackupPage(),new ConnectionPage(),new ActivityPage()] as $page) {
	$views = [$page->values()];
	if (method_exists($page,'queryValues')) $views[] = $page->queryValues([]);
	foreach ($views as $view) keyCheck($leaks(json_encode($view,JSON_THROW_ON_ERROR)) === [],get_class($page).' returns a key.');
}
$vault->transaction(static function (array &$db): void {
	\FreeSense\Packages\Fleet\ActivityLog::record($db,'Controller copies saved','Controller');
});
$activity = $vault->inspect(static fn(array $db): string => json_encode($db['activity'],JSON_THROW_ON_ERROR));
keyCheck($leaks($activity) === [],'The activity log holds a key.');
try {
	$vault->transaction(static function (array &$db) use ($master): void { \FreeSense\Packages\Fleet\ActivityLog::record($db,bin2hex($master),'Controller'); });
	throw new LogicException('The activity log accepted free text.');
} catch (LogicException $error) {
	keyCheck($error->getMessage() === 'Unregistered Fleet activity.','The activity log must refuse an unregistered action.');
}
// An error message of the vault never quotes its contents.
$path = $vault->directory.'/master.key';
chmod($path,0644);
try { $vault->read('master.key',32); } catch (RuntimeException $error) { keyCheck($leaks($error->getMessage()) === [],'A refusal quotes a key.'); }
chmod($path,0600);

// Source rules. The keys are touched only by the files that need them, and nothing that logs also handles them.
$fleetDirs = [dirname(__DIR__).'/sysutils/FreeSense-pkg-Fleet/files/usr/local',dirname(__DIR__,2).'/freesense/src/usr/local/FreeSense/lib/Fleet',dirname(__DIR__,2).'/freesense/src/usr/local/FreeSense/lib/Packages/Fleet'];
$allowedPrivate = ['ControllerKeys.php','EnrollmentServer.php','ControllerVault.php'];
$checked = 0;
foreach ($fleetDirs as $directory) {
	if (!is_dir($directory)) continue;
	foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($directory,FilesystemIterator::SKIP_DOTS)) as $file) {
		if (!$file->isFile() || !in_array($file->getExtension(),['php',''],true)) continue;
		$code = (string)file_get_contents($file->getPathname());
		if (!str_contains($code,'<?php')) continue;
		$checked++;
		$base = $file->getFilename();
		if (preg_match('/\[[\'"]identity[\'"]\]\s*\[[\'"]private[\'"]\]|[\'"]private[\'"]\s*=>\s*base64_encode\(sodium_crypto_box_secretkey/',$code) === 1) {
			keyCheck(in_array($base,$allowedPrivate,true),"$base touches the overlay private key.");
		}
		if (preg_match('/\b(error_log|syslog|openlog|trigger_error|fprintf|print_r|var_dump|var_export)\s*\(|fwrite\s*\(\s*STDERR/',$code) === 1) {
			keyCheck(preg_match('/master\.key|signing\.pem|secretkey|\[[\'"]private[\'"]\]/',$code) !== 1,"$base logs or dumps and handles key material.");
		}
		if (str_contains($code,'master.key')) keyCheck(in_array($base,['ControllerVault.php','ControllerRecovery.php','ControllerSelfBackup.php','BackupArchive.php'],true),"$base reads the master key.");
	}
}
keyCheck($checked > 20,'The source scan found too few Fleet files: '.$checked);
echo "FleetKeyConfidentialityTest ok\n";
