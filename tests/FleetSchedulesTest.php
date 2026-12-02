<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Packages\Fleet\{ControllerSchedules,ControllerVault,MaintenanceWindows};
require dirname(__DIR__,2).'/freesense/src/usr/local/FreeSense/autoload.php';
spl_autoload_register(static function (string $name): void {
	$prefix='FreeSense\\Packages\\Fleet\\';
	if (str_starts_with($name,$prefix)) require dirname(__DIR__).'/sysutils/FreeSense-pkg-Fleet/files/usr/local/FreeSense/lib/Packages/Fleet/'.substr($name,strlen($prefix)).'.php';
});
function ensure(bool $ok): void { if (!$ok) throw new RuntimeException('Unexpected Fleet schedule state.'); }
$dir=rtrim(sys_get_temp_dir(),'/').'/fleet-schedules-'.bin2hex(random_bytes(6));
mkdir($dir,0700);
try {
	$vault=new ControllerVault($dir.'/config'); $jobs=new ControllerSchedules($vault);
	$vault->transaction(static function(array &$db): void {
		foreach (['a'=>'managed','b'=>'managed','c'=>'monitor'] as $id=>$role) $db['nodes'][$id]=['label'=>$id,'role'=>$role];
	});
	$now=strtotime('2026-03-28 16:00 UTC');
	ensure(ControllerSchedules::next($now,'Europe/Copenhagen',['Wed','Fri'],'02:30')===strtotime('2026-04-01 00:30 UTC'));
	$fields=['name'=>'East DNS','job'=>'dns','target'=>'all','days'=>ControllerSchedules::DAYS,'clock'=>'02:30'];
	$jobs->change('save',$fields+['revision'=>$jobs->view()['revision']],$now,'Europe/Copenhagen');
	$s=$jobs->view()['schedules'][0]; $id=$s['id']; $run=$s['next'];
	ensure($run===strtotime('2026-03-30 00:30 UTC'));
	$order=[];
	$callback=static function($job,$node) use (&$order): string { ensure($job==='dns'); $order[]=$node; return 'In sync'; };
	ensure(!$jobs->step($run-1,$callback) && $jobs->step($run,$callback) && $jobs->step($run,$callback)
		&& !$jobs->step($run,$callback) && $order===['a','b']);
	ensure($jobs->view()['schedules'][0]['result']==='Completed');
	$change=static fn($action,$time)=>$jobs->change($action,['id'=>$id,'revision'=>$jobs->view()['revision']],$time,'UTC');
	$change('run',$run+30);
	ensure($jobs->step($run+30,static fn()=>'Different') && !$jobs->step($run+30,$callback));
	ensure($jobs->view()['schedules'][0]['result']==='Different');
	$change('pause',$run+50);
	ensure(!$jobs->step($run+86400,$callback));
	$change('resume',$run+86400);
	$due=$jobs->view()['schedules'][0]['next'];
	ensure(!$jobs->step($due+901,$callback) && $jobs->view()['schedules'][0]['result']==='Missed');
	ensure($jobs->view()['schedules'][0]['done']===0);
	$change('run',$due+902);
	try { $jobs->step($due+902,static fn()=>throw new LogicException('Simulated worker loss.')); } catch (LogicException) {}
	ensure(!$jobs->step($due+1023,$callback) && $jobs->view()['schedules'][0]['result']==='Interrupted');
	$logged = $vault->inspect(static fn(array $db): array => array_column($db['activity'],'result'));
	ensure($logged === ['Completed','Stopped','Missed','Interrupted']);
	$change('delete',$due+1024);
	ensure(!$jobs->view()['schedules']);
	$windows = new MaintenanceWindows($vault);
	$windowFields = ['name'=>'Weekend', 'days'=>['Sat'], 'clock'=>'23:45','minutes'=>30];
	$windows->change('saveWindow',$windowFields+['revision'=>$jobs->view()['windowRevision']],'Europe/Copenhagen',$now);
	$window = $jobs->view()['windows'][0];
	$inside = strtotime('2026-03-28 23:05 UTC'); // Sunday 00:05, in the Saturday window.
	$end = strtotime('2026-03-28 23:15 UTC');
	ensure(MaintenanceWindows::closing($window,$inside) === $end && MaintenanceWindows::closing($window,$end) === null);
	$jobs->change('save',$fields+['window'=>$window['id'],'revision'=>$jobs->view()['revision']],$now,'Europe/Copenhagen');
	$id = $jobs->view()['schedules'][0]['id'];
	$control = fn(string $action,int $at) => $jobs->change($action,['id'=>$id,'revision'=>$jobs->view()['revision']],$at,'UTC');
	try { $control('run',$now); throw new LogicException('Started outside window.'); } catch (DomainException) {}
	$control('run',$inside);
	ensure($jobs->step($inside,$callback) && !$jobs->step($end,$callback));
	ensure($jobs->view()['schedules'][0]['result'] === 'Window closed' && $jobs->view()['schedules'][0]['done'] === 1);
	try {
		$windows->change('deleteWindow',['id'=>$window['id'],'revision'=>$jobs->view()['windowRevision']],'UTC',$end);
		throw new LogicException('Deleted an assigned window.');
	} catch (DomainException) {}
	$control('delete',$end);
	$windows->change('deleteWindow',['id'=>$window['id'],'revision'=>$jobs->view()['windowRevision']],'UTC',$end);
	ensure($jobs->view()['windows'] === []);
	echo "Fleet schedule timing, DST, target snapshots, pause, failure and interruption passed.\n";
} finally {
	$entries=new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir,FilesystemIterator::SKIP_DOTS),RecursiveIteratorIterator::CHILD_FIRST);
	foreach ($entries as $file) $file->isDir()?rmdir($file->getPathname()):unlink($file->getPathname());
	rmdir($dir);
}
