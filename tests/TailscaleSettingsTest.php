<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Packages\PackageRegistration;
use FreeSense\Packages\Tailscale\AuthPage;
use FreeSense\Packages\Tailscale\Settings;
use FreeSense\Packages\Tailscale\StatusPage;
use FreeSense\Packages\Tailscale\Subnet;
use FreeSense\Packages\Tailscale\TailscaleCommands;
use FreeSense\Packages\Tailscale\TailscalePolicy;
use FreeSense\Packages\Tailscale\TailscaleRuntime;
use FreeSense\System\CommandOutput;
use FreeSense\System\PrivateServiceState;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__, 2) . '/freesense/src/usr/local/FreeSense/autoload.php';
$port = dirname(__DIR__) . '/security/FreeSense-pkg-Tailscale/files/usr/local';
foreach (['Subnet', 'TailscaleConfig', 'TailscalePolicy', 'TailscaleCommands', 'TailscaleRuntime', 'Settings', 'AuthPage', 'StatusPage'] as $class) {
	require "$port/FreeSense/lib/Packages/Tailscale/$class.php";
}

function checkTs(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}
function refusesTs(Closure $run, string $error, ?string $field = null): void {
	try {
		$run();
	} catch (Throwable $caught) {
		if ($caught instanceof $error && ($field === null || ($caught instanceof InvalidField && $caught->field === $field))) {
			return;
		}
		throw $caught;
	}
	throw new RuntimeException('An invalid Tailscale request was accepted.');
}

// Subnet alignment as the 1.2 page does it.
foreach (['192.168.10.10/24' => '192.168.10.0/24', '10.0.0.0/8' => '10.0.0.0/8', '10.1.2.3/32' => '10.1.2.3/32', 'fd00:1234::5/48' => 'fd00:1234::/48',
	'0.0.0.0/0' => '0.0.0.0/0', '172.16.5.9/12' => '172.16.0.0/12'] as $given => $aligned) {
	checkTs(Subnet::align($given) === $aligned, "Align $given.");
}
foreach (['10.0.0.1', '10.0.0.0/33', 'fd00::/129', 'x/24', '10.0.0.0/024', '10.0.0.0/', '10.0.0.0/8; rm', '300.1.1.1/8', ''] as $bad) {
	checkTs(Subnet::align($bad) === null, "Refuse subnet $bad.");
}

$dir = sys_get_temp_dir() . '/freesense-tailscale-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
try {
	$store = new ConfigurationStore($dir);
	$store->initialize();
	$store->save('<freesense format="2.0"><installedpackages><other>keep</other></installedpackages></freesense>');
	$settings = new Settings($store);
	$auth = new AuthPage($store);
	$first = $settings->values();
	checkTs(!$first['enabled'] && $first['listenport'] === 41641 && $first['statedir'] === '/usr/local/pkg/tailscale/state' && $first['keepconfig']
		&& $first['acceptdns'] && !$first['exitnode'] && !$first['acceptroutes'] && $first['routes'] === [], 'Defaults of a fresh installation.');
	checkTs($auth->values()['loginserver'] === 'https://controlplane.tailscale.com' && $auth->values()['hasKey'] === false, 'Authentication defaults.');
	$edit = static fn(object $page, string $operation, array $fields) => $store->editDocument(fn(DOMDocument $doc): array => $page->execute($operation, $fields, $doc));
	$input = ['revision' => $first['revision'], 'enabled' => true, 'listenport' => 41642, 'statedir' => '/var/db/tailscale', 'keepconfig' => false,
		'acceptdns' => false, 'exitnode' => true, 'acceptroutes' => true,
		'routes' => [['route' => '192.168.10.10/24', 'description' => 'Office LAN'], ['route' => 'fd00:1234::5/48']]];
	foreach ([['listenport' => 0], ['listenport' => 70000], ['statedir' => 'relative/dir'], ['statedir' => '/var/../etc'], ['statedir' => '/var/db tailscale'],
		['statedir' => '/var/$HOME'], ['routes' => [['route' => 'nonsense']]], ['routes' => [['route' => '10.0.0.0/8'], ['route' => '10.1.1.1/8']]],
		['routes' => array_fill(0, 65, ['route' => '10.0.0.0/8'])], ['revision' => str_repeat('a', 64)]] as $bad) {
		refusesTs(fn() => $edit($settings, 'save', $bad + $input), Throwable::class);
		checkTs($settings->values() === $first, 'A refused save leaves the configuration alone.');
	}
	$saved = $edit($settings, 'save', $input);
	checkTs($saved['routes'] === [['route' => '192.168.10.0/24', 'description' => 'Office LAN'], ['route' => 'fd00:1234::/48', 'description' => '']]
		&& $saved['listenport'] === 41642 && $saved['exitnode'] && !$saved['acceptdns'] && $saved['revision'] !== $first['revision'], 'Routes are aligned and saved.');
	$xml = $store->read();
	foreach (['<enable>on</enable>', '<listenport>41642</listenport>', '<statedir>/var/db/tailscale</statedir>', '<exitnode>on</exitnode>',
		'<row><advertisedroutevalue>192.168.10.0/24</advertisedroutevalue><advertisedroutedescr>Office LAN</advertisedroutedescr></row>',
		'<other>keep</other>'] as $needle) {
		checkTs(str_contains($xml, $needle), "The 1.2 element layout holds $needle.");
	}
	checkTs(!str_contains($xml, '<keepconfig') && !str_contains($xml, '<acceptdns'), 'An unchecked flag is an absent element, as in 1.2.');
	refusesTs(fn() => $edit($settings, 'save', $input), DomainException::class);
	refusesTs(fn() => $edit($settings, 'bogus', ['revision' => $saved['revision']]), InvalidArgumentException::class);

	// Authentication: the key is write-only, empty keeps it.
	$a0 = $auth->values();
	foreach ([['loginserver' => 'ftp://x.example'], ['loginserver' => 'https://a b.example'], ['loginserver' => 'https://x.example/"$(id)'],
		['loginserver' => 'https://u:p@x.example'], ['preauthkey' => 'tskey auth'], ['preauthkey' => 'tskey$(id)'], ['preauthkey' => str_repeat('k', 257)]] as $bad) {
		refusesTs(fn() => $edit($auth, 'save', $bad + ['revision' => $a0['revision'], 'loginserver' => 'https://hs.example.net']), Throwable::class);
	}
	$a1 = $edit($auth, 'save', ['revision' => $a0['revision'], 'loginserver' => 'https://hs.example.net', 'preauthkey' => 'tskey-auth-AbC_123']);
	checkTs($a1['hasKey'] && !str_contains(json_encode($a1), 'tskey') && !str_contains(json_encode($auth->values()), 'tskey') && !str_contains(json_encode($settings->values()), 'tskey'),
		'No page value contains the key.');
	checkTs(str_contains($store->read(), '<preauthkey>tskey-auth-AbC_123</preauthkey>') && str_contains($store->read(), '<loginserver>https://hs.example.net</loginserver>'),
		'The key is kept where 1.2 kept it.');
	$a2 = $edit($auth, 'save', ['revision' => $a1['revision'], 'loginserver' => 'https://hs2.example.net']);
	checkTs($a2['hasKey'] && str_contains($store->read(), 'tskey-auth-AbC_123') && $a2['loginserver'] === 'https://hs2.example.net', 'An empty key keeps the saved key.');
	refusesTs(fn() => $edit($auth, 'save', ['revision' => $a1['revision'], 'loginserver' => 'https://x.example']), DomainException::class);

	// A 1.2 configuration imports as it is: rows, flags, and elements this release does not know.
	$store->save('<freesense format="2.0"><installedpackages><tailscale><config><enable>on</enable><listenport>41641</listenport><statedir>/usr/local/pkg/tailscale/state</statedir>'
		. '<keepconfig>on</keepconfig><acceptroutes>on</acceptroutes><row><advertisedroutevalue>10.9.9.9/16</advertisedroutevalue><advertisedroutedescr>x</advertisedroutedescr></row>'
		. '<row><advertisedroutevalue></advertisedroutevalue><advertisedroutedescr></advertisedroutedescr></row><syslogenable>on</syslogenable><syslogpriority>info</syslogpriority></config></tailscale>'
		. '<tailscaleauth><config><loginserver>https://controlplane.tailscale.com</loginserver><preauthkey>tskey-old</preauthkey></config></tailscaleauth></installedpackages></freesense>');
	$old = $settings->values();
	checkTs($old['enabled'] && $old['acceptroutes'] && !$old['acceptdns'] && $old['routes'] === [['route' => '10.9.0.0/16', 'description' => 'x']], 'A 1.2 configuration reads.');
	$edit($settings, 'save', ['revision' => $old['revision'], 'enabled' => true, 'listenport' => 41641, 'statedir' => '/usr/local/pkg/tailscale/state', 'keepconfig' => true,
		'acceptdns' => true, 'exitnode' => false, 'acceptroutes' => true, 'routes' => [['route' => '10.9.0.0/16', 'description' => 'x']]]);
	checkTs(str_contains($store->read(), '<syslogenable>on</syslogenable>') && str_contains($store->read(), '<syslogpriority>info</syslogpriority>')
		&& str_contains($store->read(), 'tskey-old'), 'Saving keeps elements of the 1.2 page this release does not edit.');
	$store->save('<freesense format="2.0"><installedpackages><tailscale><config><enable>on</enable><listenport>99999</listenport></config></tailscale></installedpackages></freesense>');
	refusesTs(fn() => $settings->values(), InvalidArgumentException::class);
	$store->save('<freesense format="2.0"><installedpackages><tailscale><config><enable>on</enable></config></tailscale></installedpackages></freesense>');

	// Commands: the key is never on a command line.
	$policy = TailscalePolicy::fromDocument((function (): DOMDocument {
		$doc = new DOMDocument();
		$doc->loadXML('<freesense format="2.0"><installedpackages><tailscale><config><enable>on</enable><listenport>41700</listenport><statedir>/var/db/ts</statedir>'
			. '<acceptdns>on</acceptdns><exitnode>on</exitnode><row><advertisedroutevalue>10.0.0.0/8</advertisedroutevalue></row><row><advertisedroutevalue>fd00::/8</advertisedroutevalue></row></config></tailscale>'
			. '<tailscaleauth><config><loginserver>https://hs.example.net</loginserver><preauthkey>tskey-secret</preauthkey></config></tailscaleauth></installedpackages></freesense>');
		return $doc;
	})());
	checkTs(TailscaleCommands::daemon($policy) === ['--state=/var/db/ts/tailscaled.state', '--socket=/var/run/freesense-tailscale/tailscaled.sock', '--port=41700', '--tun=tailscale0'], 'Daemon arguments.');
	$up = TailscaleCommands::up($policy, '/var/run/freesense-tailscale/authkey');
	checkTs($up === ['/usr/local/bin/tailscale', '--socket=/var/run/freesense-tailscale/tailscaled.sock', 'up', '--login-server=https://hs.example.net', '--advertise-exit-node=true',
		'--accept-routes=false', '--accept-dns=true', '--advertise-routes=10.0.0.0/8,fd00::/8', '--auth-key=file:/var/run/freesense-tailscale/authkey'], 'Up arguments.');
	checkTs(!str_contains(implode(' ', array_merge($up, TailscaleCommands::daemon($policy))), 'tskey-secret'), 'The key is not on a command line.');
	checkTs(array_keys(TailscaleCommands::statusSections()) === ['status', 'ip', 'interface', 'netcheck'], 'Status sections.');

	// Runtime reads with a fake runner (own private directory; needs root like the native state directory).
	if (function_exists('posix_getuid') && posix_getuid() === 0) {
		$state = sys_get_temp_dir() . '/freesense-tailscale-state-' . bin2hex(random_bytes(8));
		mkdir($state, 0700);
		$runtime = new TailscaleRuntime(new PrivateServiceState($state), static fn(array $argv): CommandOutput => new CommandOutput(0, "FreeSense-pkg-Tailscale\t0.1.9\tpackage\ntailscale\t1.80\tVPN\nbad line"));
		checkTs($runtime->running() === false && $runtime->backend()['running'] === false, 'No receipt means not running.');
		checkTs(count($runtime->packages()) === 2 && count($runtime->sections()) === 4, 'Package and section reads.');
		$status = (new StatusPage($store, $runtime))->values();
		checkTs($status['backend']['running'] === false && $status['sections'] === [], 'The status page lists no sections of a stopped daemon.');
		@unlink($state . '/service.lock');
		@rmdir($state);
	}

	$registration = PackageRegistration::installed($port);
	checkTs(array_keys($registration) === ['tailscale-auth', 'tailscale-status', 'tailscale'] || count($registration) === 3, 'All three manifests register.');
	checkTs($registration['tailscale']->menu === 'VPN' && $registration['tailscale-status']->menuGroup === 'vpn' && $registration['tailscale-auth']->pagePath === '/vpn/tailscale/authentication'
		&& isset($registration['tailscale-auth']->commands['package.tailscale-auth.clean']['confirmation']), 'Registered pages and the confirmation of Logout and Clean.');
} finally {
	foreach (glob($dir . '/*') ?: [] as $file) {
		is_dir($file) ? array_map('unlink', glob($file . '/*') ?: []) + [@rmdir($file)] : @unlink($file);
	}
	@rmdir($dir);
}
echo "Tailscale settings, authentication, routes, commands and registration verified.\n";
