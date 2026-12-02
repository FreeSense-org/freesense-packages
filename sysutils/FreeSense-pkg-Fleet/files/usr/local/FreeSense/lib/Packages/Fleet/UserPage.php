<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Fleet;

use Closure;
use DOMDocument;
use DomainException;
use FreeSense\Fleet\NodeCallback;
use FreeSense\Fleet\NodeUsers;
use FreeSense\Fleet\PinnedConnection;
use FreeSense\Http\Packages\PackagePage;
use FreeSense\Validation\InvalidField;
use RuntimeException;

/** Review one bounded account profile per managed node. Initial credentials only exist for the duration of a create. */
final readonly class UserPage implements PackagePage {
	private string $directory;
	private ControllerVault $vault;

	public function __construct(?string $directory = null, private ?Closure $exchange = null) {
		$this->directory = $directory ?? (getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
		$this->vault = new ControllerVault($this->directory);
	}

	public function values(): array {
		return $this->vault->inspect(static function(array $db): array {
			$rows = []; $groups = [];
			foreach ($db['groups'] ?? [] as $group) $groups[$group['id']] = GroupUserReview::view($db,(int)$group['id']);
			foreach ($db['nodes'] as $peer) {
				if (($peer['role'] ?? '') !== 'managed') continue;
				$review = $peer['userReview'] ?? null;
				if ($review !== null) {
					unset($review['revision']);
					if ($review['expires'] <= time() || (isset($review['group']) && ($groups[$review['group']]['run'] ?? null) !== $review['run'])) unset($review['approval']);
				}
				$rows[] = ['node'=>$peer['node'],'label'=>$peer['label'],'review'=>$review];
			}
			return ['nodes'=>$rows,'groups'=>array_values($groups)];
		});
	}

	private static function desired(array $fields): array {
		try { $name = NodeUsers::name($fields['name']); }
		catch (\InvalidArgumentException $error) { throw new InvalidField('name',$error->getMessage()); }
		$description = $fields['description'] ?? '';
		if (!preg_match('/\A[\x20-\x7e]{0,100}\z/',$description)) throw new InvalidField('description','Use up to 100 printable ASCII characters.');
		return ['name'=>$name,'description'=>$description,'disabled'=>$fields['disabled']];
	}

	public function execute(string $operation, #[\SensitiveParameter] array $fields, DOMDocument $doc): array {
		if (in_array($operation,['startGroup','clearGroup'],true)) {
			$desired = $operation==='startGroup' ? self::desired($fields) : null;
			return $this->vault->transaction(static fn(array &$db): array => GroupUserReview::start($db,$fields['group'],$fields['revision'],$desired));
		}
		if (!in_array($operation,['preview','previewMember','apply'],true)) throw new \InvalidArgumentException('Unknown Fleet account operation.');
		$preview = $operation !== 'apply';
		$node = $fields['node'];
		$attempt = bin2hex(random_bytes(16));
		[$peer,$authority,$desired,$body,$group,$run] = $this->vault->transaction(static function(array &$db) use ($operation,$preview,$node,$fields,$attempt): array {
			if (($db['nodes'][$node]['role'] ?? '') !== 'managed') throw new DomainException('Choose an enrolled managed firewall.');
			$peer = &$db['nodes'][$node];
			if (($peer['userPending']['until'] ?? 0) > time()) throw new DomainException('Another account request is in progress.');
			$source = $operation==='previewMember' ? $fields : ($preview ? [] : ($peer['userReview'] ?? []));
			$group = $source['group'] ?? null; $run = $source['run'] ?? null;
			if ($group!==null) {
				GroupUserReview::requireCurrent($db,$group,$run,$node);
				foreach ($db['nodes'] as $member) {
					if (($member['userPending']['group'] ?? null)===$group && ($member['userPending']['until'] ?? 0)>time()) throw new DomainException('An account operation is in progress for this group.');
				}
			}
			if ($preview) {
				$desired = $group===null ? self::desired($fields) : $db['userGroupRuns'][$group]['desired'];
				$body = ['name'=>$desired['name']];
			} else {
				$review = $peer['userReview'] ?? [];
				if (($review['expires'] ?? 0) <= time() || !isset($review['approval']) || !hash_equals($review['approval'],$fields['approval'])) {
					throw new DomainException('Preview the account again before applying.');
				}
				$desired = $review['desired'];
				$body = $desired + ['revision'=>$review['revision']];
				$password = $fields['password'] ?? '';
				if (($review['result'] === 'Unclaimed') !== ($password !== '') || $password !== ($fields['confirm'] ?? '')) {
					throw new InvalidField('password','Enter matching initial passwords when creating an account.');
				}
				if ($password !== '') $body['password'] = $password;
			}
			unset($peer['userReview']['approval']);
			$peer['userPending'] = ['attempt'=>$attempt,'until'=>time()+45,'group'=>$group];
			return [$peer,ControllerKeys::callbackAuthority($db['identity']['prefix'],$peer['host']),$desired,$body,$group,$run];
		});
		$path = $preview ? NodeCallback::USERS_PREVIEW : NodeCallback::USERS_APPLY;
		$review = ['desired'=>$desired,'current'=>null,'result'=>$preview ? 'Preview unavailable' : 'Delivery unconfirmed','expires'=>time()+300];
		if ($group!==null) { $review['group']=$group; $review['run']=$run; }
		try {
			[$status,$reply] = $this->exchange === null
				? PinnedConnection::forPeer($this->directory,$authority,$peer['fingerprint'])->nodeRequest($peer['node'],'managed','POST',$path,$peer['callback'],$body)
				: ($this->exchange)($path,$body,$node);
			$v = $reply->data->values ?? null;
			if ($status === 403 || $status === 422) $review['result'] = 'Refused';
			elseif ($status === 409) $review['result'] = 'Ownership conflict';
			elseif ($status === 200 && is_object($v) && ($v->node ?? '') === $node && ($v->name ?? '') === $desired['name']
				&& is_string($v->revision ?? null) && preg_match('/\A[a-f0-9]{64}\z/',$v->revision)) {
				if ($v->state === 'owned' && is_bool($v->disabled) && is_string($v->description) && preg_match('/\A[\x20-\x7e]{0,100}\z/',$v->description)) {
					$review['current'] = ['description'=>$v->description,'disabled'=>$v->disabled];
					$same = $v->disabled === $desired['disabled'] && $v->description === $desired['description'];
					if ($same) $review['result'] = $preview ? 'In sync' : 'Applied';
					elseif ($preview) $review['result'] = 'Different';
				} elseif ($preview && $v->state === 'available') $review['result'] = 'Unclaimed';
				elseif ($v->state === 'conflict') $review['result'] = 'Ownership conflict';
				if ($preview && in_array($review['result'],['Unclaimed','Different'],true)) {
					$review['approval'] = bin2hex(random_bytes(16));
					$review['revision'] = $v->revision;
				}
			}
		} catch (RuntimeException|\InvalidArgumentException|\JsonException) {
			// A lost write reply requires a fresh comparison before any subsequent apply.
		}
		return $this->vault->transaction(static function(array &$db) use ($peer,$node,$attempt,$review,$preview,$group,$run): array {
			if (($db['nodes'][$node]['userPending']['attempt'] ?? '') !== $attempt) throw new DomainException('The account request changed.');
			$current = &$db['nodes'][$node];
			unset($current['userPending']);
			if (($current['role'] ?? '') !== 'managed' || $current['callback'] !== $peer['callback'] || $current['fingerprint'] !== $peer['fingerprint']) throw new DomainException('The enrolled firewall changed.');
			if ($group!==null) {
				try { GroupUserReview::requireCurrent($db,$group,$run,$node); }
				catch (DomainException) { unset($current['userReview']); return ['result'=>'Group changed']; }
				$db['userGroupRuns'][$group]['observations'][$node] = ['result'=>$review['result'],'time'=>time(),'current'=>$review['current']];
			}
			$current['userReview'] = $review;
			ActivityLog::record($db,$preview ? 'User preview' : 'User apply',$current['label'],$review['result'],node:$node);
			return ['result'=>$review['result']];
		});
	}
}
