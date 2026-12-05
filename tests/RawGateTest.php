<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// The shared raw-field gate: FreeSense\Http\Packages\RawGate, the `rawFields` registration property and the strong grants of PrivilegeCatalog.
use FreeSense\Auth\Accounts\PrivilegeCatalog;
use FreeSense\Auth\LocalPrivileges;
use FreeSense\Http\Packages\PackageRefused;
use FreeSense\Http\Packages\PackageRegistration;
use FreeSense\Http\Packages\RawGate;

require dirname(__DIR__, 2) . '/freesense/src/usr/local/FreeSense/autoload.php';
require __DIR__ . '/fixtures/RawGateFixture.php';

$dir = rgScratch();
try {
	rgCheck(RawGate::grantFor('page-services-frr') === 'page-services-frr-advanced', 'the grant is the page grant plus -advanced');

	// Every strong grant is listed, assignable, carries the root warning, and is never expanded from page-all or the administrator marker.
	foreach (PrivilegeCatalog::STRONG as $id => [$label]) {
		rgCheck(str_ends_with($id, '-advanced') && PrivilegeCatalog::standard()->known($id) && PrivilegeCatalog::standard()->warning($id) !== null && $label !== '', "$id is listed with a warning");
	}
	$expand = new ReflectionMethod(LocalPrivileges::class, 'withAdministrator');
	$pdoc = new DOMDocument();
	$pdoc->loadXML('<freesense><system><user><name>root</name><scope>system</scope><uid>0</uid></user></system></freesense>');
	$expanded = $expand->invoke(null, new DOMXPath($pdoc), $pdoc->getElementsByTagName('user')->item(0), '0', []);
	foreach (array_keys(PrivilegeCatalog::STRONG) as $id) {
		rgCheck(!in_array($id, $expanded, true), "the administrator expansion leaves $id out");
		rgCheck(!rgIdentity(['page-all', 'page-system-restapi-keys'])->holdsStrong($id) && rgIdentity([$id, 'page-system-restapi-keys'])->holdsStrong($id)
			&& !rgIdentity([$id], 'ro', true)->holdsStrong($id), "only an explicit, non-read-only grant holds $id");
	}

	// Digest and trust.
	$gate = new RawGate('page-services-frr-advanced', $dir . '/state/raw-trust.json');
	rgCheck(RawGate::digest(['b=2', 'a=1']) === RawGate::digest(['a=1', 'b=2']), 'the digest ignores order');
	rgCheck($gate->trusted([]), 'no raw content is trusted');
	rgCheck(!$gate->trusted(['rawConfig=x']) && $gate->confirmedBy() === null, 'content without a record is not trusted');
	$gate->confirm(['rawConfig=x'], 'alice');
	rgCheck($gate->trusted(['rawConfig=x']) && $gate->confirmedBy() === 'alice' && !$gate->trusted(['rawConfig=y']) && !$gate->trusted(['rawConfig=x', 'other=1']), 'exactly the confirmed content is trusted');
	rgCheck(is_file($dir . '/state/raw-trust.json') && (fileperms($dir . '/state/raw-trust.json') & 0777) === 0600, 'the record is private');
	file_put_contents($dir . '/state/raw-trust.json', json_encode(['digest' => RawGate::digest(['rawConfig=evil']), 'by' => 'alice', 'at' => 1]));
	rgCheck(!$gate->trusted(['rawConfig=x']) && $gate->trusted(['rawConfig=evil']), 'a record trusts only the content it names');
	file_put_contents($dir . '/state/raw-trust.json', '{broken');
	rgCheck(!$gate->trusted(['rawConfig=x']), 'a damaged record trusts nothing');
	rgCheck((new RawGate('g', $dir . '/missing/none.json'))->trusted([]) && !(new RawGate('g', $dir . '/missing/none.json'))->trusted(['a=1']), 'a missing record trusts nothing');

	// Items, carry, onlyRemoved.
	rgCheck(RawGate::scalarItems(['a' => 'x', 'b' => '', 'c' => ['k' => 1], 'd' => 'z'], ['a', 'b', 'c', 'e'], 'pkg') === ['pkg/a=x', 'pkg/c={"k":1}'], 'scalar items skip empty and missing fields');
	rgCheck(RawGate::carry(['raw' => 'new', 'plain' => 'p'], ['raw' => 'old'], ['raw']) === ['plain' => 'p', 'raw' => 'old'], 'carry keeps the stored raw value');
	rgCheck(RawGate::carry(['raw' => 'new', 'plain' => 'p'], [], ['raw']) === ['plain' => 'p'], 'carry drops a raw value that was never stored');
	rgCheck(RawGate::onlyRemoved(['a', 'b'], ['a']) && RawGate::onlyRemoved(['a'], ['a']) && !RawGate::onlyRemoved(['a'], ['a', 'a']) && !RawGate::onlyRemoved(['a'], ['b']), 'only-removed compares as a multiset');

	// keep(): who may carry a confirmation over a save.
	$grant = 'page-services-frr-advanced';
	$holder = rgIdentity(['page-system-restapi-keys', $grant], 'holder');
	$user = rgIdentity(['page-system-restapi-keys', 'page-services-frr']);
	$keepGate = new RawGate($grant, $dir . '/keep/raw-trust.json');
	$keepGate->confirm(['a=1', 'b=2'], 'first');
	$keepGate->keep(['a=1', 'b=2'], ['a=1', 'b=2', 'c=3'], true, $user);
	rgCheck(!$keepGate->trusted(['a=1', 'b=2', 'c=3']) && $keepGate->trusted(['a=1', 'b=2']), 'an ordinary save cannot confirm added content');
	$keepGate->keep(['a=1', 'b=2'], ['a=1'], true, $user);
	rgCheck($keepGate->trusted(['a=1']) && $keepGate->confirmedBy() === 'first', 'removing content keeps the confirmation and the confirming user');
	$keepGate->keep(['a=1'], ['a=1', 'z=9'], true, $holder);
	rgCheck($keepGate->trusted(['a=1', 'z=9']) && $keepGate->confirmedBy() === 'holder', 'a holder confirms what the holder saved');
	$keepGate->keep(['a=1', 'z=9'], ['a=1', 'z=9', 'q=1'], false, $holder);
	rgCheck(!$keepGate->trusted(['a=1', 'z=9', 'q=1']), 'content that was waiting for confirmation is not confirmed by a save');
	rgRefuse(static fn() => $keepGate->requireHolder($user, 'no'), PackageRefused::class, 'confirmation by an ordinary user');
	rgRefuse(static fn() => $keepGate->requireHolder(null, 'no'), PackageRefused::class, 'confirmation without identity');
	rgCheck($keepGate->requireHolder($holder, 'no') === 'holder', 'a holder confirms');
	$status = $keepGate->status(['a=1'], $user, ['raw']);
	rgCheck($status['held'] === false && $status['present'] === true && $status['grant'] === $grant && $status['fields'] === ['raw'], 'the status reports the grant, content and fields');

	// The registration property: valid shipped ones, refused malformed ones.
	$shipped = glob(dirname(__DIR__) . '/*/*/files/usr/local/share/FreeSense/web-packages/*.json') ?: [];
	$declared = 0;
	$grants = [];
	foreach ($shipped as $file) {
		$meta = json_decode(file_get_contents($file), true, 512, JSON_THROW_ON_ERROR);
		if (isset($meta['rawFields'])) {
			++$declared;
			$id = RawGate::grantFor($meta['pageGrant']);
			$grants[$id] = true;
			$item = PackageRegistration::installed(dirname($file, 4))[$meta['id']] ?? null;
			rgCheck($item !== null && $item->rawFields === $meta['rawFields'] && $item->rawGrant() === $id && isset(PrivilegeCatalog::STRONG[$id]), $meta['id'] . ' declares raw fields with a listed grant');
		}
	}
	rgCheck($declared >= 1 && array_diff(array_keys($grants), array_keys(PrivilegeCatalog::STRONG)) === [], 'registrations declare their raw fields with listed grants');

	$base = json_decode(file_get_contents(dirname(__DIR__) . '/net/FreeSense-pkg-haproxy/files/usr/local/share/FreeSense/web-packages/haproxy.json'), true, 512, JSON_THROW_ON_ERROR);
	$variants = ['empty' => ['rawFields' => []], 'not a list' => ['rawFields' => ['a' => 'b']], 'bad name' => ['rawFields' => ['a;b']],
		'duplicate' => ['rawFields' => ['a', 'a']], 'no listed grant' => ['rawFields' => ['a'], 'pageGrant' => 'page-services-nothing']];
	foreach ($variants as $reason => $change) {
		$prefix = $dir . '/reg-' . md5($reason);
		mkdir($prefix . '/share/FreeSense/web-packages', 0700, true);
		file_put_contents($prefix . '/share/FreeSense/web-packages/haproxy.json', json_encode($change + $base));
		$previous = ini_set('error_log', $dir . '/errors.log');
		$found = PackageRegistration::installed($prefix);
		ini_set('error_log', $previous === false ? '' : $previous);
		rgCheck($found === [], "a registration with $reason is refused");
	}

	// The registration adds the gate state to the page values: held only for a holder of the strong grant.
	$registration = PackageRegistration::installed(dirname(__DIR__) . '/net/FreeSense-pkg-haproxy/files/usr/local')['haproxy'] ?? null;
	rgCheck($registration !== null, 'the HAProxy registration loads');
	$wrap = new ReflectionMethod($registration, 'withRawGate');
	$ordinary = $wrap->invoke($registration, ['x' => 1, 'advanced' => ['present' => true]], rgIdentity(['page-services-haproxy']));
	$holderValues = $wrap->invoke($registration, [], rgIdentity(['page-services-haproxy', 'page-services-haproxy-advanced']));
	rgCheck($ordinary['advanced']['held'] === false && $ordinary['advanced']['present'] === true && $ordinary['advanced']['grant'] === 'page-services-haproxy-advanced'
		&& $holderValues['advanced']['held'] === true && $wrap->invoke($registration, [], null)['advanced']['held'] === false, 'the registration reports whether the caller holds the grant');
} finally {
	rgClean($dir);
}
echo "RawGate: the shared gate, the registration property and the strong grants hold.\n";
