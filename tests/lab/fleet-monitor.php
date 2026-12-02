<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Fleet\{NodeCallback,NodeFiles,PinnedConnection};
use FreeSense\Packages\Fleet\{ControllerCatalog,ControllerKeys,ControllerVault,TemplateDomain,SettingsTemplates,SettingsTemplateSync};
require '/usr/local/FreeSense/autoload.php';

$store = new ConfigurationStore('/cfg/system');
if ($argv[1] === 'configure') {
	$store->initialize();
	[$device,$address] = array_slice($argv,2);
	$rules = $address === '192.0.2.1'
		? '<firewall><rule id="11111111111111111111111111111111" enabled="true" action="pass" interface="lan" protocol="tcp" source="192.0.2.2" destination="192.0.2.1" destination_port="8443"/>'
			. '<rule id="22222222222222222222222222222222" enabled="true" action="pass" interface="lan" protocol="udp" source="192.0.2.2" destination="192.0.2.1" destination_port="51830"/></firewall>'
		: '';
	if ($address === '192.0.2.1' && ($argv[4] ?? '') === 'ha') {
		$rules = str_replace('</firewall>', '<rule id="33333333333333333333333333333333" enabled="true" action="pass" interface="lan" protocol="tcp" source="192.0.2.3" destination="192.0.2.1" destination_port="8443"/>'
			.'<rule id="44444444444444444444444444444444" enabled="true" action="pass" interface="lan" protocol="udp" source="192.0.2.3" destination="192.0.2.1" destination_port="51830"/></firewall>', $rules);
	}
	$store->save('<freesense format="2.0"><system><hostname>fleet-test</hostname><group><name>all</name><scope>system</scope><gid>1998</gid></group></system><ntpd><enable>disabled</enable></ntpd><cloudinit><instance_id>fleet-qa</instance_id></cloudinit>'
		. '<interfaces><lan><enable/><if>'.$device.'</if><ipaddr>'.$address.'</ipaddr><subnet>24</subnet></lan></interfaces>'.$rules.'</freesense>');
} elseif ($argv[1] === 'configure-carp') {
	$doc = $store->document();
	$xml = $doc->createDocumentFragment();
	$xml->appendXML('<virtualip><vip><mode>carp</mode><interface>lan</interface><subnet>192.0.2.250</subnet><subnet_bits>24</subnet_bits><vhid>7</vhid><advskew>0</advskew><advbase>1</advbase><password>fixture</password></vip></virtualip>');
	$doc->documentElement->appendChild($xml);
	$store->save($doc->saveXML());
} elseif ($argv[1] === 'verify-pair') {
	$page = new \FreeSense\Packages\Fleet\HaPairPage(new ControllerVault($store->directory));
	$view = $page->values();
	$ids = array_keys(get_object_vars($view['available']));
	if (count($ids) !== 2) throw new RuntimeException('Expected two independently enrolled HA members.');
	$page->execute('pair',['revision'=>$view['revision'],'left'=>$ids[0],'right'=>$ids[1]],$store->document());
	$pair = $page->values()['pairs'][0];
	if ($pair['status'] !== 'Healthy' || count($pair['addresses']) !== 1 || $pair['addresses'][0]['address'] !== '192.0.2.250'
		|| $pair['addresses'][0]['vhid'] !== 7) throw new RuntimeException('Authenticated CARP pair status: '.$pair['status']);
	echo "Fleet paired two independent enrolled node certificates and authenticated complementary CARP roles for their live VIP.\n";
	$controller = new \FreeSense\Packages\Fleet\ControllerPage($store);
	$controller->execute('remove',['node'=>$ids[0],'revision'=>$controller->values()['revision']],$store->document());
	$remaining = $page->values();
	if ($remaining['pairs'] !== [] || array_keys(get_object_vars($remaining['available'])) !== [$ids[1]]) {
		throw new RuntimeException('Retiring a member did not release its surviving pair member.');
	}
	echo "Retiring an enrolled HA member removed its controller pairing and preserved the other member.\n";
} elseif ($argv[1] === 'stage') {
	(new NodeFiles($store->directory))->stage(file_get_contents('/cfg/synthetic-seed'));
} elseif ($argv[1] === 'approve') {
	$catalog = new ControllerCatalog(new ControllerVault($store->directory));
	$view = $catalog->view(true);
	if (count($view['requests'])!==1) throw new RuntimeException('Managed node must request approval.');
	$catalog->decision('approveManaged',$view['requests'][0]['reference'],$view['revision'],trim(stream_get_contents(STDIN)));
} elseif (in_array($argv[1],['sync','time-sync'],true)) {
	$time = $argv[1] === 'time-sync';
	$domain = $time ? TemplateDomain::Time : TemplateDomain::Dns;
	$vault = new ControllerVault($store->directory);
	$templates = new SettingsTemplates($vault,$domain);
	$sync = new SettingsTemplateSync($vault,$store->directory,domain:$domain);
	$view = $templates->view();
	$id = $view['nodes'][0]['node'];
	$templates->save(['revision'=>$view['revision'],'name'=>$domain->label(),'targets'=>['n:'.$id]] + ($time ? ['timezone'=>'Europe/Copenhagen','timeservers'=>['192.0.2.12','ntp.example.test']] : ['dnsservers'=>['192.0.2.10'],'dnsallowoverride'=>false]));
	$view = $templates->view();
	$base = ['revision'=>$view['revision'],'template'=>$view['templates'][0]['id'],'node'=>$id];
	if ($sync->run('preview',$base)['result'] !== 'Different') throw new RuntimeException('The initial DNS drift was not observed.');
	$token = $templates->view()['nodes'][0]['preview']['token'];
	if ($sync->run('apply',$base+['token'=>$token])['result'] !== 'Applied') throw new RuntimeException('Remote DNS apply was not confirmed.');
	if ($sync->run('preview',$base)['result'] !== 'In sync') throw new RuntimeException('Remote DNS ownership readback failed.');
} elseif ($argv[1] === 'verify-time') {
	$xp = new DOMXPath($store->document());
	if ($xp->evaluate('string(/freesense/system/timezone)') !== 'Europe/Copenhagen' || $xp->evaluate('string(/freesense/system/timeservers)') !== '192.0.2.12 ntp.example.test'
		|| trim(file_get_contents('/var/db/zoneinfo')) !== 'Europe/Copenhagen' || hash_file('sha256','/etc/localtime') !== hash_file('sha256','/usr/share/zoneinfo/Europe/Copenhagen')
		|| !str_contains(file_get_contents('/etc/rc.conf.d/ntpd'),'ntpd_enable="NO"') || file_exists('/var/etc/ntpd.conf')) throw new RuntimeException('Runtime time configuration differs.');
	echo "The managed time template changed the timezone, preserved disabled ntpd and installed the selected zoneinfo file.\n";
} elseif ($argv[1] === 'verify-dns') {
	$xp = new DOMXPath($store->document());
	if ($xp->evaluate('string(/freesense/system/dnsserver)') !== '192.0.2.10') throw new RuntimeException('DNS settings differ on the actual node.');
	if (!str_contains(file_get_contents('/etc/resolv.conf'),'nameserver 192.0.2.10')) throw new RuntimeException('Runtime resolver settings differ.');
} elseif ($argv[1] === 'online') {
	$rows = (new ControllerCatalog(new ControllerVault($store->directory)))->view(false)['nodes'];
	if (count($rows)!==1 || $rows[0]['management'] !== 'Online') throw new RuntimeException('An authenticated heartbeat is missing.');
} elseif ($argv[1] === 'measured') {
	$member = \FreeSense\Fleet\MonitorAccess::membership($store->document());
	$health = \FreeSense\Fleet\NodeHealth::read($member['public']['node']);
	if (!is_array($health) || !is_int($health['at'])) throw new RuntimeException('Node health was not sampled.');
	echo json_encode($health, JSON_THROW_ON_ERROR);
} elseif ($argv[1] === 'health') {
	$local = json_decode(stream_get_contents(STDIN), true, flags:JSON_THROW_ON_ERROR);
	$seen = (new ControllerVault($store->directory))->inspect(static fn(array $db): ?array => array_values($db['nodes'])[0]['observation']['health'] ?? null);
	if ($local != $seen) throw new RuntimeException('Authenticated health differs from the enrolled node sample.');
	$measured = [];
	foreach (['uptime','load','memory','disk'] as $name) {
		if ($seen[$name] !== null) $measured[] = $name;
	}
	echo 'Native enrolled health fields present: ' . implode(', ', $measured) . ".\n";
} elseif (in_array($argv[1],['queue','completed'],true)) {
	$jobs = new \FreeSense\Packages\Fleet\ControllerSchedules(new ControllerVault($store->directory));
	if ($argv[1] === 'queue') {
		foreach (['dns','time','backup'] as $name) {
			$jobs->change('save',['name'=>$name,'days'=>\FreeSense\Packages\Fleet\ControllerSchedules::DAYS,'clock'=>'03:00','target'=>'all','job'=>$name,
				'revision'=>$jobs->view()['revision']],time(),'UTC');
			$view = $jobs->view();
			$row = $view['schedules'][array_key_last($view['schedules'])];
			$jobs->change('run',['id'=>$row['id'],'revision'=>$view['revision']],time(),'UTC');
		}
	} else {
		if (array_column($jobs->view()['schedules'],'result') !== ['Completed','Completed','Completed']) throw new RuntimeException('Live fleet schedule jobs did not complete.');
		echo "The controller schedule worker completed remote DNS and time audits and one backup collection.\n";
	}
} elseif ($argv[1] === 'policy') {
	$policy = new \FreeSense\Packages\Fleet\ControllerPolicies(new ControllerVault($store->directory));
	$now = time();
	$policy->change('save',['revision'=>$policy->view($now)['revision'],'name'=>'Lab baseline','targets'=>['all'],
		'enabled'=>true,'ssh'=>true,'days'=>1,'channel'=>'stable','minimum'=>'2.0'], $now);
	$checks = $policy->view($now)['nodes'][0]['checks'];
	if ($checks['SEC-001'] !== 'Pass' || $checks['OPS-010'] !== 'Pass' || $checks['VER-004'] !== 'Pass' || $checks['VER-001'] !== 'Unknown') {
		throw new RuntimeException('Live policy evidence did not match the managed appliance and archived configuration.');
	}
	echo "Controller policy checks used the actual enrolled SSH and update facts and its collected archive.\n";
} elseif ($argv[1] === 'versions') {
	$rows = (new \FreeSense\Packages\Fleet\UpdateInventoryPage())->values()['nodes'];
	if (count($rows)!==1 || $rows[0]['state'] !== 'Unknown' || !is_int($rows[0]['checked']) || !is_string($rows[0]['channel'])) {
		throw new RuntimeException('The empty lab package catalogue must yield a fresh Unknown inventory over the authenticated heartbeat.');
	}
	echo "Node catalogue collected and authenticated update inventory reported Unknown for the empty lab database.\n";
} elseif ($argv[1] === 'retire') {
	$page = new \FreeSense\Packages\Fleet\ControllerPage($store);
	$view = $page->values();
	$page->execute('remove',['node'=>$view['nodes'][0]['node'],'revision'=>$view['revision']],$store->document());
	if ($page->values()['nodes']) throw new RuntimeException('Retired member remains in the controller inventory.');
} elseif ($argv[1] === 'fallback') {
	$vault = new ControllerVault($store->directory);
	[$authority,$pin,$id,$now,$key] = $vault->inspect(static function(array $db): array {
		$peer = array_values($db['nodes'])[0];
		return [ControllerKeys::callbackAuthority($db['identity']['prefix'],$peer['host']),$peer['fingerprint'],$peer['node'],max(time(),($peer['lastScan'] ?? 0)+65),$peer['callback']];
	});
	PinnedConnection::save($store->directory,$authority,$pin,PinnedConnection::route('cloudflare',port:19999,fallback:'wireguard'));
	if (!(new \FreeSense\Packages\Fleet\ControllerPolling($vault,$store->directory))->one($now)) throw new RuntimeException('Fallback heartbeat was not scheduled.');
	$node = $vault->inspect(static fn(array $db): array => $db['nodes'][$id]);
	if (($node['lastPath'] ?? '') !== 'wireguard' || $node['lastSeen'] !== $now || !($node['observation']['fallback'] ?? false)) throw new RuntimeException('The actual authenticated fallback path was not recorded.');
	[$status,, $path] = PinnedConnection::forPeer($store->directory,$authority,$pin)->nodeRequest($id,'managed','GET',NodeCallback::PATH,'wrong_credential',null);
	if ($status !== 403 || $path !== 'wireguard') throw new RuntimeException('The fallback route accepted an invalid credential.');
} elseif ($argv[1] === 'direct') {
	$vault = new ControllerVault($store->directory);
	[$authority,$pin,$id,$role] = $vault->inspect(static function(array $db): array {
		$node = array_values($db['nodes'])[0];
		return [ControllerKeys::callbackAuthority($db['identity']['prefix'],$node['host']),$node['fingerprint'],$node['node'],$node['role'] ?? 'monitor'];
	});
	PinnedConnection::save($store->directory,$authority,$pin,PinnedConnection::route('direct','192.0.2.2',fallback:'wireguard'));
	[$code,,$route] = PinnedConnection::forPeer($store->directory,$authority,$pin)->nodeRequest($id,$role,'GET',NodeCallback::PATH,'wrong_credential',null);
	if ($code !== 403 || $route !== 'direct') throw new RuntimeException('An explicit refusal switched to the fallback route.');
	$poller = new \FreeSense\Packages\Fleet\ControllerPolling($vault,$store->directory);
	if (!$poller->one($vault->inspect(static fn(array $db): int => max(time(),(array_values($db['nodes'])[0]['lastScan'] ?? 0)+65)),false)) throw new RuntimeException('The direct heartbeat was not scheduled.');
	$vault->inspect(static function(array $db): void {
		$node = array_values($db['nodes'])[0];
		if (($node['lastPath'] ?? null) !== 'direct') throw new RuntimeException('The direct heartbeat was not authenticated.');
	});
} elseif ($argv[1] === 'users') {
	$page = new \FreeSense\Packages\Fleet\UserPage($store->directory);
	$node = $page->values()['nodes'][0]['node'];
	$doc = new DOMDocument();
	$create = $argv[2] === 'create';
	$input = ['node'=>$node,'name'=>'fleet-user-probe','description'=>'Lab account','disabled'=>$argv[2] === 'disable'];
	$groups = null;
	if ($create) {
		$groups = new \FreeSense\Packages\Fleet\ControllerGroups(new ControllerVault($store->directory));
		$groups->change('save',['name'=>'Account comparison fixture','description'=>'','color'=>'1','members'=>[$node],'revision'=>$groups->view()['revision']]);
		$group = array_values(array_filter($page->values()['groups'],static fn(array $g):bool=>$g['label']==='Account comparison fixture'))[0];
		$run = $page->execute('startGroup',['group'=>$group['group'],'revision'=>$group['revision']]+array_diff_key($input,['node'=>true]),$doc);
		$result = $page->execute('previewMember',['node'=>$node,'group'=>$group['group'],'run'=>$run['run']],$doc)['result'];
	} else $result = $page->execute('preview',$input,$doc)['result'];
	if ($result !== $argv[3]) throw new RuntimeException("Unexpected account preview: $result");
	if ($create || $argv[2] === 'disable') {
		$apply = ['node'=>$node,'approval'=>$page->values()['nodes'][0]['review']['approval']];
		if ($create) $apply['password'] = $apply['confirm'] = bin2hex(random_bytes(16));
		$result = $page->execute('apply',$apply,$doc)['result'];
		if ($result !== 'Applied') throw new RuntimeException("Managed account change failed: $result");
		if ($groups !== null) {
			$observed = array_values(array_filter($page->values()['groups'],static fn(array $g):bool=>$g['group']===$group['group']))[0];
			if ($observed['observations'][$node]['result']!=='Applied') throw new RuntimeException('Missing group drift receipt after applying the selected node.');
			$groups->change('delete',['id'=>$group['group'],'revision'=>$groups->view()['revision']]);
			echo "Group account preview, selected-node apply and native drift receipt passed.\n";
		}
	}
} elseif (in_array($argv[1],['credentials','backup','pause'],true)) {
	[$authority,$key,$pin,$id] = (new ControllerVault($store->directory))->inspect(static function(array $db): array {
		$node = array_values($db['nodes'])[0];
		return [ControllerKeys::callbackAuthority($db['identity']['prefix'],$node['host']),$node['callback'],$node['fingerprint'],$node['node']];
	});
	$connection = PinnedConnection::forPeer($store->directory,$authority,$pin);
	if ($argv[1] === 'pause') {
		[$status,$reply]=$connection->request('GET',NodeCallback::PATH,$key,null);
		$p=$reply->data->values->changePause ?? null;
		if ($status!==200 || !is_object($p) || $p->active!==true || !is_int($p->until) || count(get_object_vars($p))!==2) throw new RuntimeException('Invalid paused heartbeat.');
		foreach ([NodeCallback::DNS_PATH,NodeCallback::TIME_PATH,NodeCallback::BACKUP_PATH] as $path) {
			if ($connection->request('GET',$path,$key,null)[0]!==200) throw new RuntimeException('Suspension blocked an authorized read.');
		}
		if ($connection->request('POST',NodeCallback::USERS_PREVIEW,$key,['name'=>'fleet-user-probe'])[0]!==200) throw new RuntimeException('Suspension blocked the account comparison.');
		$attempt=['name'=>'fleet-user-probe','description'=>'Lab','disabled'=>false,'revision'=>str_repeat('f',64)];
		foreach ([NodeCallback::DNS_PATH,NodeCallback::TIME_PATH,NodeCallback::USERS_APPLY] as $path) {
			if ($connection->request('POST',$path,$key,$attempt)[0]!==403) throw new RuntimeException('Suspended callback accepted management changes.');
		}
		echo "Suspended changes refused DNS, time and account mutations while heartbeat, backup and comparisons stayed available.\n";
		exit;
	}
	if ($argv[1] === 'backup') {
		[$status,$reply] = $connection->nodeRequest($id,'managed','GET',NodeCallback::BACKUP_PATH,$key,null);
		if ($status !== (int)$argv[2]) throw new RuntimeException('Managed backup consent did not determine the expected outcome.');
		$archive = new \FreeSense\Packages\Fleet\BackupArchive(new ControllerVault($store->directory),$store->directory);
		if ($status === 200) {
			$xml = \FreeSense\Fleet\NodeBackup::unpack($reply->data->values,$id);
			if ($archive->collect($id)['result'] !== 'Collected') throw new RuntimeException('Managed backup collection failed.');
			$file = $archive->download($archive->view()['archives'][0]['filename']);
			$stream = fopen('php://memory','w+b');
			$file->copyTo($stream);
			rewind($stream);
			if (stream_get_contents($stream) !== $xml) throw new RuntimeException('Downloaded archive differs from the enrolled node configuration.');
			$preview=$archive->restorePreview($archive->view()['archives'][0]['filename'],$id);
			if ($preview['changes']!==[] || $preview['node']!==$id) throw new RuntimeException('Live restore preview did not verify the current enrolled firewall.');
			echo "Read-only restore preview verified the encrypted archive against a fresh consented export of its enrolled node.\n";
			fclose($stream);
		} elseif ($archive->collect($id)['result'] !== 'Refused') throw new RuntimeException('Controller backup refused state missing.');
		exit;
	}
	if ($connection->request('GET',NodeCallback::PATH,'synthetic',null)[0] !== 403) throw new RuntimeException('Callback accepted an unrelated credential.');
	if ($connection->request('GET',NodeCallback::PATH,$key,null)[0] !== 200) throw new RuntimeException('Callback refused the enrolled monitor.');
} else {
	throw new RuntimeException('Unknown Fleet lab operation.');
}
