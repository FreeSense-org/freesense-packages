<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Fleet;

use FreeSense\Config\PrivateFile;
use FreeSense\Fleet\NodeCallback;
use FreeSense\System\CommandOutput;
use RuntimeException;

final class ControllerKeys {
	/** Called while the vault lock is held, before exporting the first invitation. */
	public static function ensure(array &$db, ControllerVault $vault): void {
		if (isset($db['identity'])) return;
		$wg=sodium_crypto_box_keypair();
		$keyFile=$vault->directory.'/signing.pem';
		if ($vault->read('signing.pem',1024)===null) {
			$key=CommandOutput::read(['/usr/bin/openssl','genpkey','-algorithm','EC','-pkeyopt','ec_paramgen_curve:prime256v1'],1024);
			if ($key->exitCode!==0 || !str_contains($key->stdout,'BEGIN PRIVATE KEY')) throw new RuntimeException('Could not generate the Fleet signing identity.');
			PrivateFile::replace($keyFile,$key->stdout);
		}
		$public=CommandOutput::read(['/usr/bin/openssl','pkey','-in',$keyFile,'-pubout','-passin','pass:'],512);
		if ($public->exitCode!==0 || !str_contains($public->stdout,'BEGIN PUBLIC KEY')) throw new RuntimeException('Could not verify the Fleet public signing key.');
		$db['identity']=['private'=>base64_encode(sodium_crypto_box_secretkey($wg)),'public'=>base64_encode(sodium_crypto_box_publickey($wg)),
			'signing'=>$public->stdout,'prefix'=>bin2hex("\xfd".random_bytes(7))];
	}

	public static function host(string $prefix, int $number): string {
		if ($number<1 || $number>65535 || !preg_match('/\Afd[a-f0-9]{14}\z/',$prefix)) throw new RuntimeException('Invalid Fleet overlay reservation.');
		return inet_ntop(hex2bin($prefix).str_repeat("\0",6).pack('n',$number));
	}

	public static function callbackAuthority(string $prefix, int $host): string {
		return '['.self::host($prefix, $host).']:'.NodeCallback::PORT;
	}
}
