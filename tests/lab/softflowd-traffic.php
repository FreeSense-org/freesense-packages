<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
if (PHP_OS !== 'FreeBSD' || trim((string)shell_exec('/sbin/sysctl -n security.jail.jailed'))!=='1') exit(64);
$mode=$argv[1]??'';
if ($mode==='send' && php_uname('n')==='peer.flow.test') {
    [$target,$port,$count]=array_slice($argv,2);
    if (!in_array($target,['192.0.2.1','198.51.100.1','203.0.113.1','[2001:db8:1::1]'],true)
        || !ctype_digit($port) || (int)$port<31000 || (int)$port>31999
        || !ctype_digit($count) || (int)$count<1 || (int)$count>12000) exit(64);
    $sender=match($target){'192.0.2.1'=>'192.0.2.2','198.51.100.1'=>'198.51.100.2','203.0.113.1'=>'203.0.113.2',default=>'[2001:db8:1::2]'};
    $socket=stream_socket_server("udp://$sender:".((int)$port+1000),$err,$msg,STREAM_SERVER_BIND);
    for ($i=0;$i<(int)$count;$i++) {
        if (stream_socket_sendto($socket,str_repeat('F',150),0,"$target:$port")!==150) exit(1);
        if (($i&31)===0) usleep(2500);
    }
    fclose($socket);
} elseif ($mode==='collect' && php_uname('n')==='peer.flow.test') {
    $ipv6=($argv[2]??null)==='6';
    $socket=stream_socket_server($ipv6?'udp://[2001:db8:3::2]:2055':'udp://203.0.113.2:2055',$err,$msg,STREAM_SERVER_BIND);
    stream_set_blocking($socket,false); touch('/tmp/ready');
    $deadline=microtime(true)+65;
    while (microtime(true)<$deadline && !file_exists('/tmp/finish')) {
        $read=[$socket];$write=$except=[];
        if (stream_select($read,$write,$except,0,200000)!==1) continue;
        $data=stream_socket_recvfrom($socket,65535,0,$peer);
        if ($data!==false && $data!=='') {
            if (!str_starts_with($peer,$ipv6?'[2001:db8:3::1]:':'203.0.113.1:')) exit(1);
            file_put_contents('/tmp/exports',pack('N',strlen($data)).$data,FILE_APPEND);
        }
    }
    fclose($socket);
} else {
    exit(64);
}
