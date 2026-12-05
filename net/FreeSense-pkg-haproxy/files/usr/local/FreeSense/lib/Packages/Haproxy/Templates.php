<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Haproxy;

/** The example configurations of the Templates tab, as the records the editor forms submit. */
final class Templates {
	public const string ERRORFILE = "HTTP/1.0 503 Service Unavailable\nCache-Control: no-cache\nConnection: close\nContent-Type: text/html\n\n<html>\n  <head>\n"
		. "    <title>Sorry the webserver you are trying to contact is currently not available.</title>\n  </head>\n"
		. "  <body style=\"font-family:Arial,Helvetica,sans-serif;\">\n    <div style=\"margin: 0 auto; width: 960px;\">\n"
		. "          <h2>Sorry the webserver you are trying to contact is currently not available.</h2>\n    </div>\n"
		. "The error returned is [<i>{errorcode} {errormsg}</i>] please try again later.\n  </body>\n</html>";

	/** @return list<array{id:string,title:string,description:string}> */
	public static function all(): array {
		return [
			['id' => 'domains', 'title' => 'Serving multiple domains from 1 frontend', 'description' => 'As an basic example of how to serve multiple domains on 1 listening ip:port. No actual backend servers are used in the example, in the created example only stats pages are enabled on each backend. So to make it \'functional\' for a real scenario some servers should be added and stats move to a different \'Stats Uri\' or disabled.'],
			['id' => 'stats', 'title' => 'Stats SSL frontent+backend', 'description' => 'As an basic example you can create a \'stats\' frontend/backend page which offers more options like setting user/password and \'admin mode\' when you go to the backend settings.'],
			['id' => 'errorfile', 'title' => 'Errorfile', 'description' => 'As an basic example of an errorfile with name \'ExampleErrorfile\' will be added if it does not exist. This file can then be used in the \'Error files\' in the backend settings.'],
		];
	}

	private static function stats(string $name, string $node): array {
		return ['name' => $name, 'stats_enabled' => true, 'stats_uri' => '/', 'stats_refresh' => '10'] + ($node === '' ? [] : ['stats_scope' => '.', 'stats_node' => $node]);
	}

	/** @return array{backends:list<array>,frontends:list<array>} records for serving several domains on one address */
	public static function domains(string $interface): array {
		$backends = [self::stats('example_backend1', 'NODE1'), self::stats('example_backend2', 'NODE2'), self::stats('example_backend3', 'NODE3')];
		$frontends = [
			['name' => 'example_multipledomains', 'status' => 'active', 'type' => 'http', 'a_extaddr' => [['extaddr' => $interface, 'extaddr_port' => '80']],
				'backend_serverpool' => 'example_backend1', 'ha_acls' => [['name' => 'mail_acl', 'expression' => 'host_matches', 'value' => 'mail.domain.tld']],
				'a_actionitems' => [['action' => 'use_backend', 'p1' => 'example_backend2', 'acl' => 'mail_acl']]],
			['name' => 'example_multipledomains_forum', 'status' => 'active', 'secondary' => true, 'primary_frontend' => 'example_multipledomains',
				'ha_acls' => [['name' => 'forum_acl', 'expression' => 'host_matches', 'value' => 'forum.domain.tld']],
				'a_actionitems' => [['action' => 'use_backend', 'p1' => 'example_backend3', 'acl' => 'forum_acl']]],
		];
		return ['backends' => $backends, 'frontends' => $frontends];
	}

	/** @return array{backends:list<array>,frontends:list<array>} records for an encrypted stats page */
	public static function statsSsl(string $interface, string $port, string $certificate): array {
		return ['backends' => [['name' => 'HAProxy_statsSsl_backend', 'stats_enabled' => true, 'stats_uri' => '/', 'stats_refresh' => '10']],
			'frontends' => [['name' => 'HAProxy_statsSsl_frontend', 'status' => 'active', 'type' => 'http',
				'a_extaddr' => [['extaddr' => $interface, 'extaddr_port' => $port, 'extaddr_ssl' => true]], 'ssloffloadcert' => $certificate,
				'backend_serverpool' => 'HAProxy_statsSsl_backend']]];
	}
}
