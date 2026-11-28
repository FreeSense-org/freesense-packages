<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
if (PHP_OS !== 'FreeBSD' || !preg_match('/\Afswan_[A-Za-z0-9]{8}_edge\z/', gethostname()) || $argc !== 2) { exit(64); }
require '/usr/local/FreeSense/autoload.php';
use FreeSense\Config\ConfigurationStore;
use FreeSense\Packages\WireGuard\Settings;

$store = new ConfigurationStore('/cfg');
$settings = new Settings($store);
$result = $store->editDocument(static function (DOMDocument $doc) use ($settings, $argv): mixed {
	$snapshot = $settings->snapshot($doc);
	$revision = ['revision' => $snapshot['revision']];
	if (str_starts_with($argv[1],'dns-')) {
		$unbound = $doc->getElementsByTagName('unbound')->item(0);
		if ($unbound !== null) $doc->documentElement->removeChild($unbound);
		$source = match($argv[1]) {'dns-original'=>'198.51.100.1','dns-other'=>'198.51.100.3','dns-lan'=>'192.0.2.2','dns-v6'=>'2001:db8:2::1','dns-empty'=>null};
		$u = $doc->documentElement->appendChild($doc->createElement('unbound'));
		$u->appendChild($doc->createElement('enable'));
		$u->appendChild($doc->createElement('active_interface','lo0'));
		if ($source !== null) {
			$h = $u->appendChild($doc->createElement('hosts'));
			foreach (['host'=>'branch','domain'=>'vpn.test','ip'=>$source] as $field=>$value) $h->appendChild($doc->createElement($field,$value));
		}
		return 'resolver-saved';
	}
	if ($argv[1] === 'local-dns') {
		$firewall = $doc->getElementsByTagName('firewall')->item(0);
		foreach (['source_port','destination_port'] as $port) {
			$r = $firewall->appendChild($doc->createElement('rule'));
			foreach (['id'=>bin2hex(random_bytes(16)), 'enabled'=>'true','action'=>'pass','traffic'=>'floating','direction'=>'any','quick'=>'true',
				'family'=>'inet','protocol'=>'udp','source'=>'127.0.0.1','destination'=>'127.0.0.1',$port=>'53'] as $key=>$value) $r->setAttribute($key,$value);
		}
		return 'saved';
	}
	if ($argv[1] === 'track-dns') return $settings->execute('resolution',$revision + ['trackSystem'=>true],$doc)['revision'];
	if (in_array($argv[1], ['system-fast','system-slow'], true)) {
		$system = \FreeSense\Firewall\Aliases\AliasResolutionInterval::snapshot($doc);
		return \FreeSense\Firewall\Aliases\AliasResolutionInterval::save($doc,$system['revision'],$argv[1] === 'system-fast' ? 1 : 86400)['seconds'];
	}
	if ($argv[1] === 'fast-dns' || $argv[1] === 'manual-dns') {
		return $settings->execute('resolution',$revision + ['resolveInterval'=>$argv[1] === 'fast-dns' ? 1 : 0],$doc)['revision'];
	}
	if (in_array($argv[1], ['dynamic','fixed','hostname'], true)) {
		$peer = array_intersect_key($snapshot['peers'][0], array_flip(['id','description','publicKey','allowedIps','keepalive']));
		$mode = $argv[1] === 'dynamic' ? ['dynamic'=>true] : ['endpoint'=>$argv[1] === 'hostname' ? 'branch.vpn.test' : '198.51.100.1','endpointPort'=>51821];
		return $settings->execute('peer',$revision + $peer + $mode,$doc)['revision'];
	}
	if (in_array($argv[1], ['fixed-port','mobile-net'], true)) {
		$rule = (new DOMXPath($doc))->query('/freesense/firewall/rule[@id="11111111111111111111111111111111"]')->item(0);
		if ($argv[1] === 'fixed-port') $rule->setAttribute('source_port','51821');
		else {
			$rule->removeAttribute('source_port');
			$rule->setAttribute('source','198.51.100.0/29');
		}
		return 'listener-rule-saved';
	}
	if (in_array($argv[1], ['sites','transit'], true)) {
		$peer = array_intersect_key($snapshot['peers'][0], array_flip(['id','description','publicKey','endpoint','endpointPort','allowedIps','keepalive']));
		$peer['allowedIps'] = ['10.80.0.2/32','fd12:40::2/128'];
		if ($argv[1] === 'sites') array_push($peer['allowedIps'],'10.201.0.0/24','fd12:71::/64');
		return $settings->execute('peer',$revision + $peer,$doc)['revision'];
	}
	if ($argv[1] === 'mobile-net6') {
		$firewall = $doc->getElementsByTagName('firewall')->item(0);
		$rule = $doc->createElement('rule');
		foreach (['id'=>bin2hex(random_bytes(16)),'enabled'=>'true','action'=>'pass','interface'=>'wan','family'=>'inet6',
			'protocol'=>'udp','source'=>'2001:db8:2::/64','destination'=>'2001:db8:2::2','destination_port'=>'51820'] as $name=>$value) $rule->setAttribute($name,$value);
		$firewall->appendChild($rule);
		return 'ipv6-listener-saved';
	}
	if ($argv[1] === 'site-rules') {
		$firewall = $doc->getElementsByTagName('firewall')->item(0);
		foreach ([['inet','10.201.0.0/24','192.0.2.2'],['inet6','fd12:71::/64','2001:db8:1::2']] as [$af,$from,$to]) {
			$rule = $doc->createElement('rule');
			foreach (['id'=>bin2hex(random_bytes(16)),'enabled'=>'true','action'=>'pass','interface'=>'opt1','family'=>$af,
				'protocol'=>'tcp/udp','source'=>$from,'destination'=>$to,'destination_port'=>'30088'] as $name=>$value) $rule->setAttribute($name,$value);
			$firewall->appendChild($rule);
		}
		return 'site-rules-saved';
	}
	if ($argv[1] === 'ipv6-rules') {
		$firewall = $doc->getElementsByTagName('firewall')->item(0);
		foreach ([['wan','2001:db8:2::1','2001:db8:2::2','51820','udp'],
			['opt1','fd12:40::2','2001:db8:1::2','30088','tcp/udp']] as [$role,$from,$to,$port,$proto]) {
			$rule = $doc->createElement('rule');
			foreach (['id'=>bin2hex(random_bytes(16)),'enabled'=>'true','action'=>'pass','interface'=>$role,'family'=>'inet6',
				'protocol'=>$proto,'source'=>$from,'destination'=>$to,'destination_port'=>$port] as $name=>$value) $rule->setAttribute($name,$value);
			$firewall->appendChild($rule);
		}
		return 'ipv6-rules-saved';
	}
	if (in_array($argv[1], ['dual','only6','outer4','outer6'], true)) {
		$tunnel = array_intersect_key($snapshot['tunnel'], array_flip(['enabled','role','description','listenPort','address','additionalAddress']));
		$peer = array_intersect_key($snapshot['peers'][0], array_flip(['id','description','publicKey','endpoint','endpointPort','allowedIps','keepalive']));
		if ($argv[1] === 'dual') {
			$with = $settings->execute('tunnel',$revision+$tunnel+['additionalAddress'=>'fd12:40::1/64'],$doc);
			$peer['endpoint']='2001:db8:2::1'; $peer['allowedIps'][]='fd12:40::2/128';
			return $settings->execute('peer',['revision'=>$with['revision']]+$peer,$doc)['revision'];
		}
		if ($argv[1] === 'only6') {
			$peer['allowedIps']=['fd12:40::2/128'];
			$with=$settings->execute('peer',$revision+$peer,$doc);
			unset($tunnel['additionalAddress']); $tunnel['address']='fd12:40::1/64'; $tunnel['clearAdditional']=true;
			return $settings->execute('tunnel',['revision'=>$with['revision']]+$tunnel,$doc)['revision'];
		}
		$peer['endpoint']=$argv[1]==='outer4'?'198.51.100.1':'2001:db8:2::1';
		return $settings->execute('peer',$revision+$peer,$doc)['revision'];
	}
	if ($argv[1] === 'shadow') {
		$firewall = $doc->getElementsByTagName('firewall')->item(0);
		$rule = $doc->createElement('rule');
		foreach (['id'=>'33333333333333333333333333333333', 'enabled'=>'true', 'action'=>'block', 'interface'=>'wan',
			'protocol'=>'udp', 'source'=>'198.51.100.1', 'destination'=>'198.51.100.2', 'destination_port'=>'51820'] as $name=>$value) {
			$rule->setAttribute($name, $value);
		}
		$firewall->insertBefore($rule, $firewall->firstChild);
		return 'shadowed';
	}
	return match ($argv[1]) {
		'tunnel' => $settings->execute('tunnel', $revision + ['enabled'=>true,'description'=>'Native VNET',
			'role'=>'opt1','listenPort'=>51820,'address'=>'10.80.0.1/24'], $doc)['revision'],
		'peer' => $settings->execute('peer', $revision + ['description'=>'Remote','publicKey'=>trim(file_get_contents('/tmp/peer.pub')),
			'endpoint'=>'198.51.100.1','endpointPort'=>51821,'allowedIps'=>['10.80.0.2/32'],'keepalive'=>0,
			'presharedKey'=>trim(file_get_contents('/tmp/psk'))], $doc)['revision'],
		'second' => $settings->execute('peer', $revision + ['description'=>'Backup peer','publicKey'=>trim(file_get_contents('/tmp/other.pub')),
			'endpoint'=>'198.51.100.1','endpointPort'=>51821,'allowedIps'=>['10.80.0.4/32'],'keepalive'=>0,
			'presharedKey'=>trim(file_get_contents('/tmp/other.psk'))], $doc)['revision'],
		'disable','enable' => $settings->execute('setPeerEnabled', $revision + ['id'=>$snapshot['peers'][0]['id'],'enabled'=>$argv[1] === 'enable'], $doc)['revision'],
		'remove-second' => $settings->execute('removePeer',$revision + ['id'=>$snapshot['peers'][1]['id']],$doc)['revision'],
		'remove' => $settings->execute('removePeer',$revision + ['id'=>$snapshot['peers'][0]['id']],$doc)['revision'],
		'revision' => $snapshot['revision'],
		'public' => $snapshot['tunnel']['publicKey'],
	};
});
echo $result, "\n";
