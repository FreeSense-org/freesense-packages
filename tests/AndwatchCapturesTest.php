<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Packages\Andwatch\{MonitorPolicy,MonitorRuntime,MonitorWorker};

/* ANDwatch accepts a running andwatchd only when it captures the right device and holds the history database read-write
 * and the vendor database read-only, taken from the system's open-file facts. */
require dirname(__DIR__,2).'/freesense/src/usr/local/FreeSense/autoload.php';
require_once dirname(__DIR__,2).'/freesense/tests/FakeProcessFacts.php';
$lib=dirname(__DIR__).'/net-mgmt/FreeSense-pkg-ANDwatch/files/usr/local/FreeSense/lib/Packages/Andwatch';
foreach (['CaptureOptions','MonitorPolicy','Settings','MonitorApproval','MonitorService','MonitorRuntime','MonitorStorage',
	'MonitorWorker'] as $class) require_once "$lib/$class.php";

function requireCaptures(bool $ok,string $message):void { if (!$ok) throw new RuntimeException($message); }

$worker=new MonitorWorker(MonitorPolicy::restore(true,[['role'=>'lan','notifications'=>false,'retentionDays'=>'30','filterMode'=>'none']],['lan'=>'em0']));
$bpf=[['pid'=>20,'interface-name'=>'em0','immediate'=>true,'direction'=>'bidirectional','promiscuous'=>false]];
$history=MonitorRuntime::DATA.'/em0.sqlite';
$vendors=MonitorRuntime::DATA.'/ma_db.sqlite';
$facts=static fn(string $historyMode,string $vendorMode,string $comm='andwatchd',int $pid=20):FakeProcessFacts
	=>(new FakeProcessFacts())->holder($history,$pid,$comm,$historyMode)->holder($vendors,$pid,$comm,$vendorMode);

requireCaptures($worker->captures(20,$bpf,$facts('rw','r')),'The expected descriptors were refused.');
requireCaptures($worker->captures(20,$bpf,(new FakeProcessFacts())->holder($history,99,'other','rw')->holder($history,20,'andwatchd','rw')
	->holder($vendors,99,'other','rw')->holder($vendors,20,'andwatchd','r')),'Other holders confused the check.');
requireCaptures(!$worker->captures(20,$bpf,$facts('r','r')),'A read-only history database was accepted.');
requireCaptures(!$worker->captures(20,$bpf,$facts('rw','rw')),'A writable vendor database was accepted.');
requireCaptures(!$worker->captures(20,$bpf,$facts('w','r')),'A history database that is not readable was accepted.');
requireCaptures(!$worker->captures(20,$bpf,$facts('rw','r','sh')),'A holder with another command name was accepted.');
requireCaptures(!$worker->captures(20,$bpf,$facts('rw','r','andwatchd',21)),'Descriptors of another pid were accepted.');
requireCaptures(!$worker->captures(20,$bpf,(new FakeProcessFacts())->holder($history,20,'andwatchd','rw')),'A missing vendor database was accepted.');
$failing=new FakeProcessFacts();
$failing->fail=true;
requireCaptures(!$worker->captures(20,$bpf,$failing),'A failed query was accepted.');
requireCaptures(!$worker->captures(20,[],$facts('rw','r')),'A missing capture descriptor was accepted.');
requireCaptures(!$worker->captures(20,[['pid'=>20,'interface-name'=>'em1']+$bpf[0]],$facts('rw','r')),'A capture on another device was accepted.');
echo "ANDwatch capture checks passed.\n";
