<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Suricata;

use Closure;

/**
 * The rules one interface instance enforces: its enabled categories, then the SID lists (enable, disable, modify, drop, reject), then the
 * per-rule choices made on the Rules page, then the flowbit dependencies. Reads rule files through a loader, so it needs no disk.
 */
final readonly class RuleBuilder {
	/** @param Closure(string):?string $load the text of a category file, or null when it is not installed */
	public function __construct(private Closure $load) {}

	/**
	 * @param ?list<string> $categories the categories to read (default: the interface's enabled ones)
	 * @return array{rules:array<string,array>,missing:list<string>}
	 */
	public function effective(Config $c, array $row, ?array $categories = null): array {
		$rules = [];
		$missing = [];
		foreach ($categories ?? $row['rulesets'] as $category) {
			$text = ($this->load)($category);
			if ($text === null) {
				$missing[] = $category;
				continue;
			}
			$rules = Rules::parseFile($text, $category) + $rules;
		}
		foreach (['enable_sid_file' => 'enable', 'disable_sid_file' => 'disable', 'drop_sid_file' => 'drop', 'reject_sid_file' => 'reject'] as $key => $action) {
			$list = $row[$key] === '' ? null : $c->record('sidlist', $row[$key]);
			if ($list !== null) Rules::apply($rules, Rules::tokens($list['content']), $action);
		}
		$modify = $row['modify_sid_file'] === '' ? null : $c->record('sidlist', $row['modify_sid_file']);
		if ($modify !== null) Rules::modify($rules, Rules::tokens($modify['content'], false));
		foreach ($row['rule_sid_off'] as $key) if (isset($rules[$key])) Rules::set($rules[$key], 'disable');
		foreach ($row['rule_sid_on'] as $key) if (isset($rules[$key])) Rules::set($rules[$key], 'enable');
		foreach ($row['sid_action'] as $key => $action) if (isset($rules[$key])) Rules::set($rules[$key], $action);
		if ($row['autoflowbitrules']) Rules::resolveFlowbits($rules);
		return ['rules' => $rules, 'missing' => $missing];
	}

	/** The enforcing rules file of an interface. @return array{text:string,count:int,missing:list<string>} */
	public function build(Config $c, array $row): array {
		$built = $this->effective($c, $row);
		$text = Rules::render($built['rules']);
		return ['text' => $text, 'count' => substr_count($text, "\n"), 'missing' => $built['missing']];
	}
}
