# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
PORTNAME=	FreeSense-pkg-Fleet
DISTVERSION=	0
CATEGORIES=	sysutils
DISTFILES=

MAINTAINER=	dev@freesense.org
COMMENT=	Manage enrollment and inventory on a FreeSense Fleet controller
WWW=		https://freesense.org/
LICENSE=	APACHE20

USES=		php:cli,flavors
FLAVORS=	php86
IGNORE_WITH_PHP=	82 83 84 85
USE_PHP=	dom filter posix sodium
RUN_DEPENDS=	${LOCALBASE}/FreeSense/lib/Fleet/NodeEnrollment.php:security/FreeSense-system@php86 \
		nginx-lite>0:www/nginx-lite
NO_ARCH=	yes
SUB_FILES=	pkg-pre-deinstall
PKGPREDEINSTALL=	${WRKDIR}/pkg-pre-deinstall
NO_BUILD=	yes
NO_CONFIGURE=	yes
WRKSRC=		${WRKDIR}

.include "../../Mk/bsd.freesense-package.mk"

do-install:
	${MKDIR} ${STAGEDIR}${PREFIX}/etc/rc.d ${STAGEDIR}${PREFIX}/libexec ${STAGEDIR}${PREFIX}/www/assets/packages/fleet-controller ${STAGEDIR}${PREFIX}/www/assets/packages/fleet-dashboard
	${MKDIR} ${STAGEDIR}${PREFIX}/FreeSense/lib/Packages/Fleet \
		${STAGEDIR}${PREFIX}/share/FreeSense/web-packages ${STAGEDIR}${PREFIX}/sbin
.for file in ActivityLog.php ActivityPage.php ControllerPolicies.php PolicyCompliance.php PolicyPage.php BackupArchive.php BackupComparison.php BackupPage.php BackupSets.php FactoryExport.php FactoryPage.php ConnectionPage.php ControllerCatalog.php ControllerDashboard.php ControllerEndpoint.php ControllerGroups.php ControllerHttp.php ControllerKeys.php ControllerPolling.php ControllerPage.php ControllerTransport.php ControllerVault.php TemplateDomain.php SettingsTemplatePage.php SettingsTemplates.php SettingsTemplateSync.php EnrollmentServer.php ControllerSchedules.php SchedulePage.php HaPairPage.php GroupPage.php GroupUserReview.php UserPage.php UpdateInventoryPage.php ControllerAlerts.php MaintenanceWindows.php ResourceHistory.php WallDisplay.php RecoveryKey.php RecoveryPage.php ControllerRecovery.php ControllerSelfBackup.php ReplicaPlan.php ReplicaSync.php
	${INSTALL_DATA} ${FILESDIR}/usr/local/FreeSense/lib/Packages/Fleet/${file} ${STAGEDIR}${PREFIX}/FreeSense/lib/Packages/Fleet/
.endfor

.for page in fleet-display fleet-policies fleet-activity fleet-backups fleet-connections fleet-controller fleet-dashboard fleet-factory fleet-ha fleet-groups fleet-templates fleet-schedules fleet-users fleet-updates fleet-recovery
	${MKDIR} ${STAGEDIR}${PREFIX}/www/assets/packages/${page}
	${INSTALL_DATA} ${FILESDIR}/usr/local/share/FreeSense/web-packages/${page}.json ${STAGEDIR}${PREFIX}/share/FreeSense/web-packages/
	${INSTALL_DATA} ${FILESDIR}/usr/local/www/assets/packages/${page}/page.js ${STAGEDIR}${PREFIX}/www/assets/packages/${page}/
.endfor
	${MKDIR} ${STAGEDIR}${PREFIX}/etc/cron.d
	${INSTALL_DATA} ${FILESDIR}/usr/local/etc/cron.d/freesense-fleet-poll ${STAGEDIR}${PREFIX}/etc/cron.d/
	${INSTALL_SCRIPT} ${FILESDIR}/usr/local/libexec/freesense-fleet-enrollment ${STAGEDIR}${PREFIX}/libexec/
	${INSTALL_SCRIPT} ${FILESDIR}/usr/local/sbin/freesense-fleet-controller ${STAGEDIR}${PREFIX}/sbin/
	${INSTALL_SCRIPT} ${FILESDIR}/usr/local/etc/rc.d/freesense_fleet_controller ${STAGEDIR}${PREFIX}/etc/rc.d/
	${MKDIR} ${STAGEDIR}${PREFIX}/share/FreeSense/lang/fleet
	${INSTALL_DATA} ${FILESDIR}/usr/local/share/FreeSense/lang/fleet/de_DE.json ${STAGEDIR}${PREFIX}/share/FreeSense/lang/fleet/
	${INSTALL_DATA} ${FILESDIR}/usr/local/share/FreeSense/lang/fleet/da_DK.json ${STAGEDIR}${PREFIX}/share/FreeSense/lang/fleet/

.include <bsd.port.mk>
