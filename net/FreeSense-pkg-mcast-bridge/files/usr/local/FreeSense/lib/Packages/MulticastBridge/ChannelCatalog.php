<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\MulticastBridge;

use DOMDocument;
use FreeSense\Config\JsonInput;
use FreeSense\Http\Packages\PackageRegistration;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;
use stdClass;

/** Saved channel settings include the physical device approved for each logical role. */
final class ChannelCatalog {
	public const int MAX_BYTES = 1048576;
	private array $settings = ['enabled' => false, 'igmp' => 'quick', 'mld' => 'quick'];
	private array $channels = [];
	private readonly PackageRegistration $registration;

	public function __construct() {
		$this->registration = PackageRegistration::installed(dirname(__DIR__, 4))['mcast-bridge']
			?? throw new \RuntimeException('Multicast Bridge form registration is unavailable.');
	}

	public function settings(array $input): void {
		$this->settings = $this->registration->draftFields('settings', $input);
	}

	private static function channel(array $row): BridgeChannel {
		$directions = array_intersect_key($row, array_flip(['inbound', 'outbound', 'static_inbound', 'static_outbound']));
		return new BridgeChannel($row['port'], $row['ipv4'] ?? '', $row['ipv6'] ?? '', $directions, $row['enabled']);
	}

	public function save(array $input, DOMDocument $doc): void {
		$row = $this->registration->draftFields('channel', $input);
		$original = $row['id'];
		if ($original !== 0 && !isset($this->channels[$original])) {
			throw new InvalidField('id', 'Select an existing channel.');
		}
		if ($row['port'] !== $original && isset($this->channels[$row['port']])) {
			throw new InvalidField('port', 'This UDP port already has a channel.');
		}
		$channel = self::channel($row);
		$roles = $channel->roles();
		$row['devices'] = array_combine($roles, InterfaceBinding::internalDevices($doc, $roles));
		$row['id'] = $channel->port;
		// Retain the channel position when editing its UDP port.
		$rows = [];
		foreach ($this->channels as $port => $saved) {
			$next = $port === $original ? $row : $saved;
			$rows[$next['port']] = $next;
		}
		$rows[$channel->port] = $row;
		$this->channels = $rows;
	}

	public function remove(array $fields): void {
		$id = $this->registration->draftFields('remove', $fields)['id'];
		if (!isset($this->channels[$id])) {
			throw new InvalidField('id', 'Select an existing channel.');
		}
		unset($this->channels[$id]);
	}

	public function data(): array {
		return $this->settings + ['channels' => array_values($this->channels)];
	}

	public function encode(): string {
		$json = json_encode($this->data(), JSON_THROW_ON_ERROR);
		if (strlen($json) > self::MAX_BYTES) {
			throw new InvalidArgumentException('The saved multicast channel list exceeds its size limit.');
		}
		return $json;
	}

	public static function decode(string $json): self {
		$saved = JsonInput::decode($json, self::MAX_BYTES);
		if (!$saved instanceof stdClass || !is_array($saved->channels ?? null)) {
			throw new InvalidArgumentException('Invalid saved multicast channels.');
		}
		$catalog = new self();
		$settings = get_object_vars($saved);
		unset($settings['channels']);
		$catalog->settings($settings);
		foreach ($saved->channels as $entry) {
			if (!$entry instanceof stdClass || !($entry->devices ?? null) instanceof stdClass) {
				throw new InvalidArgumentException('Missing saved multicast interface bindings.');
			}
			$fields = get_object_vars($entry);
			unset($fields['devices']);
			$row = $catalog->registration->draftFields('channel', $fields);
			$channel = self::channel($row);
			$devices = get_object_vars($entry->devices);
			if ($row['id'] !== $channel->port || isset($catalog->channels[$channel->port])
				|| array_diff_key($devices, array_flip($channel->roles()))) {
				throw new InvalidArgumentException('Invalid saved multicast channel or interface map.');
			}
			$channel->section($devices);
			$catalog->channels[$channel->port] = $row + ['devices' => $devices];
		}
		return $catalog;
	}

	public function policy(DOMDocument $doc): BridgePolicy {
		$channels = [];
		foreach ($this->channels as $row) {
			$channel = self::channel($row);
			if ($this->settings['enabled'] && $channel->enabled) {
				$roles = $channel->roles();
				$current = array_combine($roles, InterfaceBinding::internalDevices($doc, $roles));
				if (array_diff_assoc($row['devices'], $current)) {
					throw new InvalidArgumentException('A multicast channel interface changed. Review and save its bindings.');
				}
			}
			$channels[] = $channel;
		}
		return new BridgePolicy($this->settings['enabled'], $channels, $this->settings['igmp'], $this->settings['mld']);
	}
}
