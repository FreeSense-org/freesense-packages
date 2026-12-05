<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Haproxy;

/** What {@see Renderer} produced: haproxy.cfg and every file it names, as text. */
final readonly class Rendered {
	/**
	 * @param array<string,string> $files relative file name => content, `haproxy.cfg` included
	 * @param array<string,string> $ocsp relative name of a certificate file that takes OCSP responses => frontend name
	 * @param list<string> $issues problems of the saved configuration that do not stop the file from being written
	 */
	public function __construct(public string $config, public array $files, public array $ocsp, public array $issues, public bool $transparent) {}
}
