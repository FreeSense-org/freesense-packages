<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Packages\Lldp\{LldpPolicy,Settings,Status};

require '/usr/local/FreeSense/autoload.php';
if (PHP_SAPI !== 'cli' || PHP_OS !== 'FreeBSD' || php_uname('n')!=='router.lldp.test'
    || trim((string)shell_exec('/sbin/sysctl -n security.jail.jailed'))!=='1') exit(64);
$store = new ConfigurationStore('/cf/conf/freesense');
$settings = new Settings($store);
$mode = $argv[1] ?? '';
if ($mode === 'init') {
    [$lan,$other] = array_slice($argv,2);
    if (!preg_match('/^epair[0-9]+a$/D',$lan) || !preg_match('/^epair[0-9]+a$/D',$other)) exit(64);
    $store->initialize();
    $store->save('<freesense format="2.0"><interfaces><lan><enable/><if>'.$lan.'</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet>'
        .'<ipaddrv6>2001:db8:1::1</ipaddrv6><subnetv6>64</subnetv6></lan><opt1><enable/><if>'.$other.'</if><ipaddr>198.51.100.1</ipaddr>'
        .'<subnet>24</subnet></opt1></interfaces></freesense>');
    echo PHP_VERSION, "\n";exit;
}
if ($mode === 'http') {
    $old=$store->read();
    $key=rtrim(strtr(base64_encode(random_bytes(32)),'+/','-_'),'=');
    $doc=$store->document();
    if ($doc->getElementsByTagName('restapi')->length || $doc->getElementsByTagName('user')->length) exit(65);
    $system=$doc->documentElement->appendChild($doc->createElement('system'));
    $user=$system->appendChild($doc->createElement('user'));
    foreach ([['name','lldp-lab'],['priv','page-services-lldpd'],['priv','page-system-restapi-keys']] as [$k,$v]) $user->appendChild($doc->createElement($k,$v));
    $rest=$doc->documentElement->appendChild($doc->createElement('restapi'));
    $rest->appendChild($doc->createElement('enable'));
    $token=$rest->appendChild($doc->createElement('apitoken'));
    foreach (['username'=>'lldp-lab','id'=>'000000000001','scopes'=>'packages.lldp:write','hash'=>hash('sha256',$key)] as $k=>$v) $token->appendChild($doc->createElement($k,$v));
    $server=null;
    try {
        $store->save($doc->saveXML());
        $test=stream_socket_server('tcp://127.0.0.1:0');
        $addr=stream_socket_get_name($test,false);
        fclose($test);
        $null=['file','/dev/null','a'];
        $server=proc_open(['/bin/sh','/usr/local/sbin/freesense-web',explode(':',$addr)[1]],
            [['file','/dev/null','r'],$null,$null],$pipes);
        $request=static function(string $path,?string $revision=null) use($key,$addr):array {
            $socket=false;
            for ($i=0;$i<40 && !$socket;$i++) {
                $socket=@stream_socket_client("tcp://$addr",timeout:0.1);
                if (!$socket) usleep(50000);
            }
            if (!$socket) throw new RuntimeException('The fixture router did not listen.');
            stream_set_timeout($socket,8);
            $verb=$revision===null?'GET':'PUT';
            $body=$revision===null?'':json_encode(['revision'=>$revision],JSON_THROW_ON_ERROR);
            $headers=["$verb /api/v1/packages/$path HTTP/1.1","Host: $addr","Authorization: Bearer fsk_000000000001_$key",'Connection: close'];
            if ($body!=='') array_push($headers,"Origin: http://$addr",'Content-Type: application/json',
            	'X-FreeSense-Command: package.lldp-settings.apply','Content-Length: '.strlen($body));
            fwrite($socket,implode("\r\n",$headers)."\r\n\r\n".$body);
            $reply=stream_get_contents($socket,131072); fclose($socket);
            [$head,$raw]=array_pad(explode("\r\n\r\n",$reply,2),2,'');
            if (!preg_match('~^HTTP/1\.[01] (\d{3})~',$head,$status) || $status[1]!=='200') throw new RuntimeException('LLDP fixture HTTP status '.($status[1]??'absent'));
            return json_decode($raw,true,flags:JSON_THROW_ON_ERROR)['data'];
        };
        $read=$request('lldp')['values'];
        if ($read['state']!=='running' || !str_contains($read['neighbors'],'neighbor.lldp.test') || !str_contains($read['chassis'],'192.0.2.1')) {
            throw new RuntimeException('Authorized HTTP lost its native status detail.');
        }
        $write=$request('lldp-settings/apply',$argv[2]);
        if (!str_contains(json_encode($write,JSON_THROW_ON_ERROR),$argv[2])) throw new RuntimeException('HTTP apply response did not confirm the intended running revision.');
        echo "Authenticated HTTP GET read real chassis and neighbor detail; central JSON PUT reapplied the live revision.\n";
    } finally {
        if (is_resource($server)) { proc_terminate($server);proc_close($server); }
        $store->save($old);
    }
    exit;
}
if ($mode === 'apply') {
    $result = $store->withLockedDocument(static fn(DOMDocument $doc): array =>
        $settings->execute('apply',['revision'=>$argv[2]],$doc));
} elseif ($mode === 'save') {
    $result=$store->editDocument(static function(DOMDocument $doc) use($settings,$argv):array {
        $snapshot=LldpPolicy::draft($doc);
        $fields=array_diff_key($snapshot,array_flip(['availableRoles','roleDevices','approved']));
        $fields['enable']=$argv[2] !== 'off';
        $fields['receiveonly']=$argv[2] === 'receive';
        $fields['lldp_proto']=$fields['receiveonly'] ? 'passive' : 'active';
        return $settings->execute('save',$fields,$doc);
    });
    echo $result['revision'], "\n";exit;
} elseif ($mode === 'status') {
    $result=(new Status())->values();
} elseif ($mode === 'settings') {
    $result=$settings->values();
} else {
    exit(64);
}
echo json_encode($result,JSON_THROW_ON_ERROR), "\n";
