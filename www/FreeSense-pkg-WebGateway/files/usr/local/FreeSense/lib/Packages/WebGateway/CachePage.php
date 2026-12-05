<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\WebGateway;

/** Services > Web Gateway > Cache and upstream: caching, bandwidth, the parent proxy, logging and expert directives (gated by {@see Raw}). */
final readonly class CachePage extends FormPage {
	protected function page(): string {
		return 'cache';
	}

	protected function command(string $operation, array $fields, \DOMDocument $doc): array {
		return $operation === 'confirmAdvanced' ? $this->gateway->confirmAdvanced($doc, $fields, $this->identity) : parent::command($operation, $fields, $doc);
	}
}
