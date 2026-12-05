<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\ThreatShield;

use DOMDocument;
use FreeSense\Validation\InvalidField;
use RuntimeException;

/** Services > Threat Shield > Blocklists: the DNS lists, the protection level, the catalogue and the update schedule. */
final readonly class ListsPage implements \FreeSense\Http\Packages\PackagePage {
	private ShieldStore $shield;

	public function __construct(?ShieldStore $shield = null) {
		$this->shield = $shield ?? new ShieldStore();
	}

	/** The state of a list for its badge: off, pending, ok, failing or stale. */
	public static function state(array $feed, ?array $status, int $now, int $hours): string {
		if (!$feed['enabled']) return 'off';
		if ($status === null) return 'pending';
		if (!($status['ok'] ?? false) && ($status['error'] ?? '') !== '') return 'failing';
		if (($status['time'] ?? 0) === 0) return 'pending';
		if (($status['rules'] ?? 0) === 0) return 'empty';
		return $now - $status['time'] > 3 * $hours * 3600 ? 'stale' : 'ok';
	}

	public function values(): array {
		$config = $this->shield->current();
		$status = [];
		try {
			$status = $this->shield->service->updater()->status();
		} catch (RuntimeException) {
			// A damaged status file only hides the download column.
		}
		$hours = FeedCatalog::INTERVALS[$config->get('feed_update_interval')];
		$feeds = [];
		$have = [];
		foreach ($config->records('feeds') as $feed) {
			$row = $status[$feed['id']] ?? null;
			$have[$feed['preset']] = true;
			$feeds[] = $feed + ['state' => self::state($feed, $row, time(), $hours), 'rules' => $row['rules'] ?? 0, 'downloaded' => ($row['time'] ?? 0) ?: null,
				'error' => $row['error'] ?? ''];
		}
		$catalogue = [];
		foreach (FeedCatalog::presets() as $name => $entry) {
			$catalogue[] = ['preset' => $name, 'name' => $entry['name'], 'category' => $entry['category'], 'kind' => $entry['kind'],
				'levels' => $entry['levels'], 'added' => isset($have[$name])];
		}
		return ['revision' => $config->revision(), 'enable' => $config->get('enable'), 'feeds' => $feeds, 'catalogue' => $catalogue,
			'level' => $config->get('feed_level'), 'feed_update_interval' => $config->get('feed_update_interval'),
			'levels' => array_map(static fn(string $id): array => ['id' => $id, 'name' => FeedCatalog::LEVELS[$id], 'help' => FeedCatalog::LEVEL_HELP[$id]], array_keys(FeedCatalog::LEVELS))];
	}

	private static function find(array $feeds, string $id): int {
		foreach ($feeds as $index => $feed) {
			if ($feed['id'] === $id) return $index;
		}
		throw new InvalidField('id', 'This list no longer exists.');
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		if ($operation === 'update') {
			$this->shield->service->startUpdate();
			return ['started' => true];
		}
		$revision = $fields['revision'];
		$this->shield->commit($doc, $revision, function (ShieldConfig $config) use ($operation, $fields): array {
			$feeds = $config->records('feeds');
			switch ($operation) {
				case 'feedSave':
					$url = trim($fields['url']);
					$record = ['id' => FeedCatalog::identifier($url), 'name' => trim($fields['name']), 'url' => $url, 'enabled' => true,
						'category' => trim($fields['category'] ?? '') ?: 'Custom', 'kind' => $fields['kind'], 'preset' => ''];
					if (!ShieldConfig::httpsUrl($url)) throw new InvalidField('url', 'A list needs a name and an HTTPS URL.');
					$old = isset($fields['id']) ? self::find($feeds, $fields['id']) : null;
					foreach ($feeds as $index => $feed) {
						if ($feed['id'] === $record['id'] && $index !== $old) throw new InvalidField('url', 'This list is already configured.');
					}
					if ($old === null) {
						$feeds[] = $record;
					} else {
						$keep = $feeds[$old];
						$feeds[$old] = ['enabled' => $keep['enabled'], 'preset' => $keep['url'] === $url ? $keep['preset'] : ''] + $record;
					}
					return ['feeds' => $feeds];
				case 'feedPreset':
					if (array_any($feeds, static fn(array $f): bool => $f['preset'] === $fields['preset'])) throw new InvalidField('preset', 'This list is already configured.');
					$record = FeedCatalog::record($fields['preset'], true) ?? throw new InvalidField('preset', 'Choose a listed preset.');
					if (array_any($feeds, static fn(array $f): bool => $f['id'] === $record['id'])) throw new InvalidField('preset', 'This list is already configured.');
					return ['feeds' => [...$feeds, $record]];
				case 'feedToggle':
					$index = self::find($feeds, $fields['id']);
					$feeds[$index]['enabled'] = !$feeds[$index]['enabled'];
					return ['feeds' => $feeds];
				case 'feedDelete':
					unset($feeds[self::find($feeds, $fields['id'])]);
					return ['feeds' => array_values($feeds)];
				case 'level':
					return ['feeds' => FeedCatalog::applyLevel($feeds, $fields['level']), 'feed_level' => $fields['level']];
				case 'options':
					return ['feed_update_interval' => $fields['feed_update_interval']];
			}
			throw new \InvalidArgumentException('Unknown Threat Shield operation.');
		});
		return ['saved' => true];
	}
}
