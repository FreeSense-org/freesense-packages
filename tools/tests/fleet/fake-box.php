<?php
/*
 * A pretend firewall for the Fleet tests: a TLS server on 127.0.0.1:8444 that answers the REST calls an
 * update, a restore and a rule template make. Run: php fake-box.php <certificate and key> <state file>
 * The state file (JSON) steers it and records what was asked: {"drop": ["begin", "confirm"], "log": []};
 * a name in "drop" does the work but closes the connection without an answer, once.
 */

list(, $pem, $state) = $argv;
$ctx = stream_context_create(array('ssl' => array('local_cert' => $pem, 'verify_peer' => false)));
$srv = stream_socket_server('ssl://127.0.0.1:8444', $no, $msg, STREAM_SERVER_BIND | STREAM_SERVER_LISTEN, $ctx);
if ($srv === false) {
	fwrite(STDERR, "fake box: {$msg}\n");
	exit(1);
}
$windows = array();
file_put_contents("{$state}.ready", '1');
while (true) {
	$c = @stream_socket_accept($srv, 60);
	if ($c === false) {
		continue;
	}
	$head = '';
	while ((($l = fgets($c)) !== false) && (trim($l) !== '')) {
		$head .= $l;
	}
	$body = '';
	if (preg_match('/Content-Length: (\d+)/i', $head, $m)) {
		while ((strlen($body) < (int)$m[1]) && !feof($c)) {
			$body .= (string)fread($c, (int)$m[1] - strlen($body));
		}
	}
	list($method, $path) = explode(' ', $head) + array('', '');
	$in = json_decode($body, true) ?: array();
	$st = json_decode((string)file_get_contents($state), true) ?: array();
	$st['log'][] = "{$method} {$path}";
	$name = '';
	$code = 200;
	$out = array('data' => array());
	if ($path === '/api/v1/config/revisions/current') {
		$raw = !empty($st['no_config']) ? '' : '<?xml version="1.0"?><freesense><version>1</version><n>' . count($st['log']) . '</n></freesense>';
	} elseif ($path === '/api/v1/management/update') {
		$code = 202;
		$out = array('data' => array('from' => '1.2.0', 'to' => '1.2.1'));
	} elseif (($path === '/api/v1/management/commit-confirm') && ($method === 'POST')) {
		$name = 'begin';
		$id = (string)($in['id'] ?? 'c-' . bin2hex(random_bytes(8)));
		$windows[$id] = $windows[$id] ?? 'open';
		$st['begun'] = array_keys($windows);
		$code = 201;
		$out = array('data' => array('id' => $id));
	} elseif (preg_match('#^/api/v1/management/commit-confirm/([^/]+)/confirm$#', $path, $m)) {
		$name = 'confirm';
		if (!empty($st['revert'])) {
			$code = 409;
			$out = array('error' => array('code' => 'reverted', 'message' => 'Too late: the change was put back.'));
		} else {
			$out = array('data' => array('confirmed' => true));
		}
	}
	if (preg_match('#^/api/v1/management/commit-confirm/([^/]+)$#', $path) && ($method === 'DELETE')) {
		$name = 'cancel';
		if (!empty($st['kept'])) {
			$code = 409;
			$out = array('error' => array('code' => 'confirmed', 'message' => 'The change was confirmed, so it stays.'));
		} else {
			$out = array('data' => array('reverted' => true));
		}
	}
	/* "busy": these answer 503 once. */
	$busy = array_search(($path === '/api/v1/management/restore') ? 'restore' : $name, (array)($st['busy'] ?? array()), true);
	if ($busy !== false) {
		unset($st['busy'][$busy]);
		$code = 503;
		$out = array('error' => array('code' => 'busy', 'message' => 'Busy.'));
	}
	if (($path === '/api/v1/management/restore') && !empty($st['ended'])) {
		$code = 409;
		$out = array('error' => array('code' => 'reverted', 'message' => 'The change window ended before the configuration was restored; nothing was changed.'));
	}
	$drop = array_search($name, (array)($st['drop'] ?? array()), true);
	if (($name !== '') && ($drop !== false)) {
		unset($st['drop'][$drop]);
	}
	file_put_contents($state, json_encode($st));
	if (($name === '') || ($drop === false)) {
		$text = isset($raw) ? $raw : json_encode($out);
		unset($raw);
		fwrite($c, "HTTP/1.0 {$code} X\r\nContent-Type: application/json\r\nContent-Length: " . strlen($text) . "\r\n\r\n" . $text);
	}
	fclose($c);
}
