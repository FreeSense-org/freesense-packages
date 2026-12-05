<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Ntopng;

use Closure;
use FreeSense\Config\PrivateFile;
use FreeSense\System\CommandOutput;
use RuntimeException;

/** Download the free MaxMind GeoLite2 City and ASN databases with the saved account, the key travelling only in a protected curl file. */
final readonly class NtopngGeoIp {
	private const string CURL = '/usr/local/bin/curl';
	private const string TAR = '/usr/bin/tar';
	private Closure $run;

	/** @param ?Closure(list<string>): int $run runs an absolute command and returns its exit status */
	public function __construct(private string $work, ?Closure $run = null, private string $share = NtopngConfiguration::SHARE_DIR) {
		$this->run = $run ?? static fn(array $argv): int => CommandOutput::read($argv,4096)->exitCode;
	}

	public function update(string $account, #[\SensitiveParameter] string $key): void {
		if (!preg_match('/\A[0-9]{1,16}\z/',$account) || !NtopngSecrets::validKey($key)) throw new RuntimeException('A MaxMind account ID and license key are required.');
		if (!is_dir($this->work) && !mkdir($this->work,0700,true)) throw new RuntimeException('Cannot create the geolocation work directory.');
		$config = $this->work.'/curl.conf';
		$archive = $this->work.'/download.tar.gz';
		try {
			foreach (NtopngConfiguration::GEOIP_DATABASES as $name) {
				PrivateFile::replace($config,'user = "'.$account.':'.$key."\"\nurl = \"https://download.maxmind.com/geoip/databases/$name/download?suffix=tar.gz\"\noutput = \"$archive\"\n");
				$fetched = ($this->run)([self::CURL,'--disable','--silent','--fail','--location','--proto','=https','--proto-redir','=https','--max-redirs','10',
					'--connect-timeout','10','--max-time','300','--config',$config]);
				if ($fetched !== 0) throw new RuntimeException('The download of '.$name.' failed. Check the account ID and license key.');
				if (($this->run)([self::TAR,'-C',$this->work,'-f',$archive,'--strip-components','1','-xz','*/'.$name.'.mmdb']) !== 0 || !is_file($this->work.'/'.$name.'.mmdb')) {
					throw new RuntimeException('The download of '.$name.' was not a database archive.');
				}
				$target = $this->share.'/'.$name.'.mmdb';
				if (!rename($this->work.'/'.$name.'.mmdb',$target)) throw new RuntimeException('Cannot install '.$name.'.');
				$link = $this->share.'/httpdocs/geoip/'.$name.'.mmdb';
				if (!is_dir(dirname($link)) && !mkdir(dirname($link),0755,true)) throw new RuntimeException('Cannot create the geolocation directory.');
				if (is_link($link) || is_file($link)) unlink($link);
				if (!symlink($target,$link)) throw new RuntimeException('Cannot link '.$name.'.');
			}
		} finally {
			foreach ([$config,$archive] as $file) if (is_file($file)) unlink($file);
		}
	}
}
