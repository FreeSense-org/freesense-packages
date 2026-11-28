<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Fleet;

use FreeSense\Config\JsonInput;
use FreeSense\Fleet\FactorySeed;
use RuntimeException;

/** DANE-EE selector 0 pins the complete leaf certificate on the connection carrying the bearer. */
final readonly class PinnedController {
	public function __construct(private FactorySeed $seed) {}

	public function request(string $method, string $path, #[\SensitiveParameter] string $bearer, #[\SensitiveParameter] ?array $body): array {
		if (!in_array([$method,$path], [['POST','/fleet/join/begin'],['POST','/fleet/join/enroll'],
			['POST','/fleet/join/complete'],['POST','/fleet/join/abort']], true)
			&& !($method === 'GET' && preg_match('~\A/fleet/join/status/e-[a-z0-9]{16,40}\z~', $path))) {
			throw new RuntimeException('Unknown Fleet enrollment operation.');
		}
		if (!preg_match('/\A[A-Za-z0-9_-]{43}\z/', $bearer)) throw new RuntimeException('Invalid Fleet invitation.');
		$uri = parse_url('https://' . $this->seed->authority);
		$host = trim($uri['host'], '[]');
		$literal = filter_var($host, FILTER_VALIDATE_IP) !== false;
		$args = ['/usr/bin/timeout','8','/usr/bin/openssl','s_client','-quiet','-ign_eof','-ignore_unexpected_eof','-min_protocol','TLSv1.2',
			'-verify_return_error','-no-CAfile','-no-CApath','-no-CAstore','-dane_ee_no_namechecks',
			'-dane_tlsa_domain', $literal ? 'fleet.invalid' : $host, '-dane_tlsa_rrdata','3 0 1 ' . $this->seed->fingerprint,
			'-connect', $uri['host'] . ':' . ($uri['port'] ?? 443)];
		$json = $body === null ? '' : json_encode($body, JSON_THROW_ON_ERROR);
		$request = "$method $path HTTP/1.0\r\nHost: {$this->seed->authority}\r\nAuthorization: Bearer $bearer\r\nConnection: close\r\n"
			. 'Content-Type: application/json' . "\r\nContent-Length: " . strlen($json) . "\r\n\r\n" . $json;
		// Keep the complete bounded request out of argv, environment, temporary files and native diagnostics.
		$proc = proc_open($args, [0=>['pipe','r'],1=>['pipe','w'],2=>['file','/dev/null','w']], $pipes);
		if (!is_resource($proc)) throw new RuntimeException('Could not start the pinned Fleet connection.');
		try {
			if (strlen($request) > 8192 || fwrite($pipes[0], $request) !== strlen($request)) {
				throw new RuntimeException('Could not send a complete Fleet request.');
			}
			fclose($pipes[0]);
			$response = stream_get_contents($pipes[1], 65537);
		} finally {
			foreach ($pipes as $pipe) if (is_resource($pipe)) fclose($pipe);
			$exit = proc_close($proc);
		}
		if ($exit !== 0 || !is_string($response) || strlen($response) > 65536 || !str_contains($response, "\r\n\r\n")) {
			throw new RuntimeException('The pinned Fleet controller is unavailable.');
		}
		[$headers,$payload] = explode("\r\n\r\n", $response, 2);
		$lines = explode("\r\n", $headers);
		$length = null;
		if (!preg_match('~\AHTTP/1\.[01] ([1-5][0-9]{2}) [^\r\n]*\z~', array_shift($lines), $status) || strlen($headers) > 8192) {
			throw new RuntimeException('The Fleet controller sent an invalid response.');
		}
		foreach ($lines as $line) {
			if (!preg_match('/\A([A-Za-z0-9-]+):[ \t]*([^\x00-\x08\x0a-\x1f\x7f]*)\z/', $line, $field)
				|| in_array(strtolower($field[1]),['transfer-encoding','content-encoding'],true)) {
				throw new RuntimeException('Invalid Fleet HTTP header.');
			}
			if (strtolower($field[1]) !== 'content-length') continue;
			if ($length !== null || !preg_match('/\A[0-9]{1,5}\z/',trim($field[2]))) throw new RuntimeException('Invalid Fleet response length.');
			$length = (int)trim($field[2]);
		}
		if ($length !== null && $length !== strlen($payload)) throw new RuntimeException('Incomplete Fleet response.');
		$data = JsonInput::decode($payload, 65536);
		if (!$data instanceof \stdClass) throw new RuntimeException('The Fleet controller sent an invalid reply.');
		if ((int)$status[1] !== 200) {
			throw new RuntimeException(match ($data->error->code ?? '') {
				'token_expired','token_used','invitation_burned' => 'The invitation expired, was consumed or was withdrawn.',
				'binding_mismatch','instance_mismatch' => 'The invitation belongs to another appliance.',
				'bad_proof' => 'The Fleet invitation proof was refused.',
				default => 'The controller refused the enrollment step.',
			});
		}
		return get_object_vars($data);
	}
}
