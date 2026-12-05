<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Suricata;

/**
 * The rule engine of the package, pure text in and out: parsing a rules file, the Oinkmaster style SID lists (enable, disable, drop,
 * reject, modify), per-rule overrides, flowbit dependencies and the enforcing rules file. A rule is an array with `gid`, `sid`, `rev`,
 * `action`, `msg`, `classtype`, `category`, `disabled`, `noalert`, `flowbits` (`set` and `isset` names) and `rule` (the current line).
 */
final class Rules {
	public const int MAX_LINE = 65536;
	private const string ACTIONS = 'alert|drop|reject|rejectsrc|rejectdst|rejectboth|pass|config';

	/** One rule line (a commented rule counts as a disabled rule), or null when the line is no rule. */
	public static function parse(string $line, string $category = ''): ?array {
		$line = trim($line);
		if ($line === '' || strlen($line) > self::MAX_LINE) return null;
		$disabled = $line[0] === '#';
		$text = $disabled ? ltrim($line, "# \t") : $line;
		if (preg_match('/\A(' . self::ACTIONS . ')\s+\S+\s+\S+\s+\S+\s+(?:->|<>)\s+\S+\s+\S+\s*\((.*)\)\s*\z/s', $text, $m) !== 1) return null;
		if (preg_match('/\bsid:\s*(\d+)\s*;/', $m[2], $sid) !== 1) return null;
		preg_match('/\bgid:\s*(\d+)\s*;/', $m[2], $gid);
		preg_match('/\brev:\s*(\d+)\s*;/', $m[2], $rev);
		preg_match('/\bmsg:\s*"((?:[^"\\\\]|\\\\.)*)"\s*;/', $m[2], $msg);
		preg_match('/\bclasstype:\s*([\w-]+)\s*;/', $m[2], $class);
		$flowbits = ['set' => [], 'isset' => [], 'noalert' => false];
		if (preg_match_all('/\bflowbits:\s*([a-z]+)\s*(?:,\s*([^;]*))?;/', $m[2], $all, PREG_SET_ORDER) > 0) {
			foreach ($all as $fb) {
				if ($fb[1] === 'noalert') $flowbits['noalert'] = true;
				elseif (in_array($fb[1], ['set', 'setx'], true)) $flowbits['set'][] = trim($fb[2] ?? '');
				elseif (in_array($fb[1], ['isset', 'isnotset'], true)) array_push($flowbits['isset'], ...preg_split('/[|&]/', trim($fb[2] ?? '')) ?: []);
			}
		}
		return ['gid' => (int)($gid[1] ?? 1), 'sid' => (int)$sid[1], 'rev' => (int)($rev[1] ?? 1), 'action' => $m[1], 'msg' => stripcslashes($msg[1] ?? ''),
			'classtype' => $class[1] ?? '', 'category' => $category, 'disabled' => $disabled, 'noalert' => $flowbits['noalert'], 'flowbits' => $flowbits,
			'rule' => $disabled ? '# ' . $text : $text];
	}

	/** Every rule of a rules file, by `gid:sid`. Lines continued with a backslash are joined. @return array<string,array> */
	public static function parseFile(string $text, string $category): array {
		$rules = [];
		foreach (explode("\n", preg_replace('/\\\\\r?\n/', '', str_replace("\r\n", "\n", $text)) ?? '') as $line) {
			$rule = self::parse($line, $category);
			if ($rule !== null) $rules["{$rule['gid']}:{$rule['sid']}"] = $rule;
		}
		return $rules;
	}

	/** The SID list tokens of a list file: comments dropped, optionally split at commas. @return list<string> */
	public static function tokens(string $content, bool $split = true): array {
		$tokens = [];
		foreach (preg_split('/\R/', $content) ?: [] as $line) {
			$line = trim(explode('#', $line, 2)[0]);
			if ($line === '') continue;
			foreach ($split ? explode(',', $line) : [$line] as $token) {
				if (trim($token) !== '') $tokens[] = trim($token);
			}
		}
		return $tokens;
	}

	/** The rules a token of an enable, disable, drop or reject list selects. @return list<string> keys */
	public static function select(array $rules, string $token): array {
		if (preg_match('/\A(\d+):(\d+)-\1:(\d+)\z/', $token, $m) === 1) {
			$keys = [];
			for ($sid = (int)$m[2]; $sid <= (int)$m[3] && $sid - (int)$m[2] < 100000; $sid++) {
				if (isset($rules["{$m[1]}:$sid"])) $keys[] = "{$m[1]}:$sid";
			}
			return $keys;
		}
		if (preg_match('/\A\d+:\d+\z/', $token) === 1) return isset($rules[$token]) ? [$token] : [];
		if (preg_match('/\Apcre:(.{1,200})\z/is', $token, $m) === 1) return self::matching($rules, '/' . str_replace('/', '\/', $m[1]) . '/i', 'rule');
		if (preg_match('/\A[a-z]+:.+\z/i', $token) === 1) return self::matching($rules, '/' . str_replace(':', ',', preg_quote($token, '/')) . '/i', 'rule');
		if (preg_match('/\A[a-z0-9][\w.*-]*\z/i', $token) === 1) {
			$pattern = '/\A' . str_replace('\*', '.*', preg_quote($token, '/')) . '(\.rules)?\z/i';
			$keys = [];
			foreach ($rules as $key => $rule) if (preg_match($pattern, $rule['category']) === 1) $keys[] = $key;
			return $keys;
		}
		return [];
	}

	private static function matching(array $rules, string $regex, string $field): array {
		$keys = [];
		foreach ($rules as $key => $rule) {
			$hit = @preg_match($regex, $rule[$field]);
			if ($hit === false) return [];
			if ($hit === 1) $keys[] = $key;
		}
		return $keys;
	}

	/** Enable, disable, drop or reject the rules the tokens select. @return int rules changed */
	public static function apply(array &$rules, array $tokens, string $action): int {
		$changed = 0;
		foreach ($tokens as $token) {
			foreach (self::select($rules, $token) as $key) {
				$changed += self::set($rules[$key], $action) ? 1 : 0;
			}
		}
		return $changed;
	}

	/** Change one rule: `enable`, `disable`, `alert`, `drop`, `reject`. */
	public static function set(array &$rule, string $action): bool {
		switch ($action) {
			case 'enable':
				if (!$rule['disabled']) return false;
				$rule['rule'] = ltrim($rule['rule'], " \t#");
				$rule['disabled'] = false;
				return true;
			case 'disable':
				if ($rule['disabled']) return false;
				$rule['rule'] = '# ' . $rule['rule'];
				$rule['disabled'] = true;
				return true;
			case 'alert': case 'drop': case 'reject':
				// A rule that only sets flowbits stays silent: the action word is not touched.
				if ($rule['action'] === $action || $rule['noalert'] || $rule['action'] === 'pass' || $rule['action'] === 'config') return false;
				$text = preg_replace('/\A(\s*#?\s*)' . self::ACTIONS . '\b/', '${1}' . $action, $rule['rule'], 1);
				if ($text === null || $text === $rule['rule']) return false;
				$rule['rule'] = $text;
				$rule['action'] = $action;
				return true;
		}
		return false;
	}

	/** Apply the lines of a modify list: `[sid, category ...] "from" "to"`; only normal text rules (gid 1). @return int rules changed */
	public static function modify(array &$rules, array $tokens): int {
		$changed = 0;
		foreach ($tokens as $token) {
			if (preg_match('/\A(?:([\da-z_*,-]+)\s+)?"(.{1,200})"\s+"(.{0,200})"\z/i', $token, $m) !== 1) continue;
			$keys = [];
			foreach ($m[1] === '' ? [''] : explode(',', $m[1]) as $selector) {
				$keys = [...$keys, ...($selector === '' ? array_keys($rules) : self::select($rules, preg_match('/\A\d+\z/', $selector) === 1 ? "1:$selector" : $selector))];
			}
			foreach (array_unique($keys) as $key) {
				if ($rules[$key]['gid'] !== 1) continue;
				$text = @preg_replace('/' . str_replace('/', '\/', $m[2]) . '/', $m[3], $rules[$key]['rule']);
				$parsed = is_string($text) && $text !== $rules[$key]['rule'] ? self::parse($text, $rules[$key]['category']) : null;
				if ($parsed !== null && $parsed['sid'] === $rules[$key]['sid']) {
					$rules[$key] = $parsed;
					$changed++;
				}
			}
		}
		return $changed;
	}

	/**
	 * Enable the rules that set a flowbit an enabled rule needs, until nothing more is needed (`flowbit-required.rules`).
	 * @return int rules switched on
	 */
	public static function resolveFlowbits(array &$rules): int {
		$setters = [];
		foreach ($rules as $key => $rule) foreach ($rule['flowbits']['set'] as $name) if ($name !== '') $setters[$name][] = $key;
		$added = 0;
		for ($pass = 0; $pass < 8; $pass++) {
			$grew = false;
			foreach ($rules as $rule) {
				if ($rule['disabled']) continue;
				foreach ($rule['flowbits']['isset'] as $name) {
					foreach ($setters[trim($name)] ?? [] as $key) {
						if ($rules[$key]['disabled']) {
							self::set($rules[$key], 'enable');
							$added++;
							$grew = true;
						}
					}
				}
			}
			if (!$grew) break;
		}
		return $added;
	}

	/** The text of the enforcing rules file: the enabled rules, in SID order. */
	public static function render(array $rules): string {
		$lines = [];
		foreach ($rules as $rule) if (!$rule['disabled']) $lines[$rule['gid'] * 10000000000 + $rule['sid']] = $rule['rule'];
		ksort($lines);
		return $lines === [] ? '' : implode("\n", $lines) . "\n";
	}

	/** The state a rule list shows for a rule: `enabled` or `disabled`, with the action. */
	public static function summary(array $rule): array {
		return ['gid' => $rule['gid'], 'sid' => $rule['sid'], 'rev' => $rule['rev'], 'action' => $rule['action'], 'msg' => $rule['msg'],
			'classtype' => $rule['classtype'], 'category' => $rule['category'], 'enabled' => !$rule['disabled']];
	}
}
