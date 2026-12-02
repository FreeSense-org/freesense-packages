<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Fleet;

use FreeSense\Fleet\ProtocolServer;
use FreeSense\Management\ServerCertificate;

final class ControllerHttp {
	public static function serve($stream, #[\SensitiveParameter] string $proof, callable $dispatch): void {
		ProtocolServer::serve($stream, $proof, $dispatch);
	}

	public static function nginx(ControllerEndpoint $endpoint, ServerCertificate $tls, string $run, #[\SensitiveParameter] string $channel): string {
		return ProtocolServer::nginx($endpoint->address, $endpoint->authority(), $endpoint->peers(), $tls, $run, $channel);
	}
}
