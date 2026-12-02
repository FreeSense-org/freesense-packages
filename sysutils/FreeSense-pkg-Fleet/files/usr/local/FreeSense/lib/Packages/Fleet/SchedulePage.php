<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Fleet;

use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Packages\PackageQueryPage;
use FreeSense\System\GeneralSettings;

final readonly class SchedulePage implements PackageQueryPage {
	private ConfigurationStore $store;
	private ControllerSchedules $schedules;
	public function __construct() {
		$this->store=new ConfigurationStore(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
		$this->schedules=new ControllerSchedules(new ControllerVault($this->store->directory));
	}
	public function values(): array {
		return $this->schedules->view()+['zone'=>GeneralSettings::fromDocument($this->store->document())->timezone];
	}
	public function queryValues(array $query): array { return $this->values(); }
	public function execute(string $operation,array $fields,DOMDocument $doc): array {
		$zone = GeneralSettings::fromDocument($doc)->timezone;
		if (in_array($operation,['saveWindow','deleteWindow'],true)) {
			(new MaintenanceWindows(new ControllerVault($this->store->directory)))->change($operation,$fields,$zone,time());
		} else {
			$this->schedules->change($operation,$fields,time(),$zone);
		}
		return ['saved'=>true];
	}
}
