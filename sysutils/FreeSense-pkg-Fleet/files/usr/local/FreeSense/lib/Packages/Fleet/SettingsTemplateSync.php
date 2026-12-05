<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Fleet;

use Closure;
use DomainException;
use FreeSense\Fleet\PinnedConnection;
use FreeSense\Validation\InvalidField;
use RuntimeException;

/** Snapshot both sides before a settings change. Consume the operator's preview before issuing the single remote write. */
final readonly class SettingsTemplateSync {
	public function __construct(private ControllerVault $vault, private string $configDir, private ?Closure $exchange = null, private TemplateDomain $domain = TemplateDomain::Dns) {}

	public static function binding(array $db, array $node, array $template): string {
		return hash('sha256', json_encode([$template, $node['node'], $node['fingerprint'], $node['callback'], $db['identity']['prefix'], $node['host']], JSON_THROW_ON_ERROR));
	}

	private function claim(string $operation, array $fields): array {
		return $this->vault->transaction(function (array &$db) use ($operation, $fields): array {
			$id = $fields['node'];
			$node = $db['nodes'][$id] ?? null;
			if (($node['role'] ?? 'monitor') !== 'managed') throw new InvalidField('node', 'Choose an enrolled managed firewall.');
			if (!hash_equals(SettingsTemplates::revision($db,$this->domain), $fields['revision'])) throw new DomainException('The templates or targets changed. Refresh first.');
			$tid = $fields['template'];
			$assigned = (SettingsTemplates::assignments($db,$this->domain)[$id] ?? []) === [$tid];
			if (!isset($db[$this->domain->value.'Templates'][$tid]) || (!$assigned && ($operation !== 'preview' || !isset($db[$this->domain->value.'Claims'][$tid][$id])))) {
				throw new DomainException('The firewall must be targeted by exactly this template.');
			}
			$template = $db[$this->domain->value.'Templates'][$tid];
			$binding = self::binding($db, $node, $template);
			$prior = $db[$this->domain->value.'Sync'][$id] ?? [];
			if (($prior['busyUntil'] ?? 0) > time()) throw new DomainException('A template operation on this firewall is already in progress.');
			$attempt = bin2hex(random_bytes(16));
			$body = null;
			if ($operation === 'apply') {
				$p = $prior['preview'] ?? [];
				if (!isset($p['token']) || $p['expires'] < time() || $p['binding'] !== $binding || !hash_equals($p['token'], $fields['token'])
					|| !in_array($prior['result'], ['Different', 'Unclaimed'], true)) throw new DomainException('Refresh the template preview before applying.');
				$body = ['revision' => $p['revision'], 'template' => $tid, 'operation' => $attempt] + $this->domain->fields($template);
				$db[$this->domain->value.'Claims'][$tid][$id] = true;
			} elseif ($operation !== 'preview') throw new \InvalidArgumentException('Unknown Fleet template operation.');
			$db[$this->domain->value.'Sync'][$id] = ['attempt' => $attempt, 'template' => $tid, 'busyUntil' => time()+30, 'at' => time(),
				'result' => $body === null ? 'Awaiting preview' : 'Delivery unconfirmed'];
			return ['id' => $id, 'attempt' => $attempt, 'assigned' => $assigned, 'binding' => $binding, 'template' => $template, 'body' => $body,
				'authority' => ControllerKeys::callbackAuthority($db['identity']['prefix'], $node['host']),
				'fingerprint' => $node['fingerprint'], 'callback' => $node['callback']];
		});
	}

	private function observation(mixed $reply): array {
		$observed = $reply->data->values ?? null;
		if (!is_object($observed) || !is_string($observed->revision ?? null) || !preg_match('/\A[a-f0-9]{64}\z/', $observed->revision)
			|| !property_exists($observed, 'owner') || ($observed->owner !== null && (!is_string($observed->owner) || !preg_match('/\A[a-f0-9]{32}\z/', $observed->owner)))
			|| !is_bool($observed->conflict ?? null)) {
			throw new RuntimeException('Invalid remote template state.');
		}
		return ['revision' => $observed->revision, 'owner' => $observed->owner, 'conflict' => $observed->conflict] + $this->domain->fields((array)$observed,true);
	}

	public function audit(string $id): string {
		$target = $this->vault->inspect(function(array $db) use ($id): ?array {
			$assignment = SettingsTemplates::assignments($db,$this->domain)[$id] ?? [];
			$node = $db['nodes'][$id] ?? [];
			if (($node['role'] ?? null) !== 'managed' || count($assignment)!==1) return null;
			$template=$db[$this->domain->value.'Templates'][$assignment[0]];
			return [ControllerKeys::callbackAuthority($db['identity']['prefix'],$node['host']),$node['fingerprint'],$node['callback'],$template];
		});
		if ($target===null) return 'No unique template';
		[$authority,$pin,$key,$template]=$target;
		[$status,$reply]=$this->exchange===null ? PinnedConnection::forPeer($this->configDir,$authority,$pin)
			->nodeRequest($id,'managed','GET',$this->domain->path(),$key,null) : ($this->exchange)('GET',null);
		if ($status!==200) return $status===403?'Refused':'Unavailable';
		$seen=$this->observation($reply);
		return !$seen['conflict'] && $seen['owner']===$template['id'] && $this->domain->comparable($this->domain->fields($template))===$this->domain->comparable($this->domain->fields($seen,true)) ? 'In sync' : 'Different';
	}

	public function run(string $operation, array $fields): array {
		$claim = $this->claim($operation, $fields);
		$template = $claim['template'];
		$preview = null;
		$reading = $operation === 'preview';
		$observedOwner = null;
		$checkedOwner = false;
		$result = $reading ? 'Preview unavailable' : 'Delivery unconfirmed';
		try {
			$method = $reading ? 'GET' : 'POST';
			[$status, $reply] = $this->exchange === null
				? PinnedConnection::forPeer($this->configDir, $claim['authority'], $claim['fingerprint'])
					->nodeRequest($claim['id'],'managed',$method, $this->domain->path(), $claim['callback'], $claim['body'])
				: ($this->exchange)($method, $claim['body']);
			if ($status === 200) {
				$seen = $this->observation($reply);
				$matches = $this->domain->comparable($this->domain->fields($template)) === $this->domain->comparable($this->domain->fields($seen,true));
				$owned = $seen['owner'] === $template['id'];
				$conflict = $seen['conflict'] || (!$owned && $seen['owner'] !== null);
				if ($reading) {
					$checkedOwner = true;
					$observedOwner = $seen['owner'];
					$result = $conflict ? 'Ownership conflict' : (!$matches ? 'Different' : ($owned ? 'In sync' : 'Unclaimed'));
					if (!$claim['assigned']) $result = $owned ? 'Release required' : 'Released';
					$preview = ['revision' => $seen['revision'], 'token' => bin2hex(random_bytes(16)), 'binding' => $claim['binding'], 'expires' => time()+300] + $this->domain->fields($seen,true);
				} elseif ($matches && $owned && !$conflict) {
					$result = 'Applied';
				}
			} elseif (in_array($status, [403,409,422], true)) {
				$result = 'Refused';
			}
		} catch (RuntimeException|\InvalidArgumentException|DomainException) {
			// The peer may have committed a POST before its response was lost. A new read is the only recovery action.
		}
		$this->vault->transaction(function (array &$db) use ($claim, $preview, $result, $checkedOwner, $observedOwner): void {
			$id = $claim['id'];
			if (($db[$this->domain->value.'Sync'][$id]['attempt'] ?? null) !== $claim['attempt']) return;
			$tid = $claim['template']['id'];
			if ($checkedOwner && isset($db[$this->domain->value.'Templates'][$tid])) {
				if ($observedOwner === $tid) $db[$this->domain->value.'Claims'][$tid][$id] = true;
				else unset($db[$this->domain->value.'Claims'][$tid][$id]);
			}
			$db[$this->domain->value.'Sync'][$id]['result'] = $result;
			$db[$this->domain->value.'Sync'][$id]['at'] = time();
			$db[$this->domain->value.'Sync'][$id]['preview'] = $preview;
			unset($db[$this->domain->value.'Sync'][$id]['busyUntil']);
			ActivityLog::record($db, $claim['body'] === null ? $this->domain->label().' preview' : $this->domain->label().' apply', $db['nodes'][$id]['label'], $result, $claim['template']['name'], $id);
		});
		return ['result' => $result];
	}
}
