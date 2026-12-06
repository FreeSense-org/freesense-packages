# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
PORTNAME=	FreeSense-pkg-ThreatShield
DISTVERSION=	0
CATEGORIES=	security
DISTFILES=

MAINTAINER=	dev@freesense.org
COMMENT=	DNS filtering with AdGuard Home, curated blocklists, allowlist, rewrites and client profiles
WWW=		https://freesense.org
LICENSE=	APACHE20

USES=		php:cli,flavors
FLAVORS=	php86
IGNORE_WITH_PHP=	82 83 84 85
USE_PHP=	dom
RUN_DEPENDS=	${LOCALBASE}/bin/AdGuardHome:www/adguardhome-bin 		${LOCALBASE}/libexec/freesense-daemon-exec:sysutils/FreeSense-native
NO_ARCH=	yes
NO_BUILD=	yes
NO_CONFIGURE=	yes
WRKSRC=		${WRKDIR}
SUB_FILES=	pkg-post-install pkg-pre-deinstall
PKGPOSTINSTALL=	${WRKDIR}/pkg-post-install
PKGPREDEINSTALL=	${WRKDIR}/pkg-pre-deinstall

.include "../../Mk/bsd.freesense-package.mk"

do-install:
.for file in FreeSense/lib/Packages/ThreatShield/AdGuardYaml.php \
		FreeSense/lib/Packages/ThreatShield/AllowlistPage.php \
		FreeSense/lib/Packages/ThreatShield/ClientsPage.php \
		FreeSense/lib/Packages/ThreatShield/FeedCatalog.php \
		FreeSense/lib/Packages/ThreatShield/FeedUpdater.php \
		FreeSense/lib/Packages/ThreatShield/ListsPage.php \
		FreeSense/lib/Packages/ThreatShield/RulesPage.php \
		FreeSense/lib/Packages/ThreatShield/ServiceCatalog.php \
		FreeSense/lib/Packages/ThreatShield/SettingsPage.php \
		FreeSense/lib/Packages/ThreatShield/ShieldApi.php \
		FreeSense/lib/Packages/ThreatShield/ShieldConfig.php \
		FreeSense/lib/Packages/ThreatShield/ShieldRuntime.php \
		FreeSense/lib/Packages/ThreatShield/ShieldService.php \
		FreeSense/lib/Packages/ThreatShield/ShieldStore.php \
		FreeSense/lib/Packages/ThreatShield/ShieldText.php \
		FreeSense/lib/Packages/ThreatShield/StatusPage.php \
		etc/cron.d/freesense-threatshield \
		share/FreeSense/lang/threatshield/da_DK.json \
		share/FreeSense/lang/threatshield/de_DE.json \
		share/FreeSense/web-packages/threatshield-allowlist.json \
		share/FreeSense/web-packages/threatshield-clients.json \
		share/FreeSense/web-packages/threatshield-lists.json \
		share/FreeSense/web-packages/threatshield-rules.json \
		share/FreeSense/web-packages/threatshield-status.json \
		share/FreeSense/web-packages/threatshield.json \
		www/assets/packages/threatshield-allowlist/page.js \
		www/assets/packages/threatshield-clients/page.js \
		www/assets/packages/threatshield-lists/page.js \
		www/assets/packages/threatshield-rules/page.js \
		www/assets/packages/threatshield-status/page.js \
		www/assets/packages/threatshield/page.js
	${MKDIR} ${STAGEDIR}${PREFIX}/${file:H}
	${INSTALL_DATA} ${FILESDIR}/usr/local/${file} ${STAGEDIR}${PREFIX}/${file}
.endfor
.for file in sbin/freesense-threatshield etc/rc.d/freesense_threatshield
	${MKDIR} ${STAGEDIR}${PREFIX}/${file:H}
	${INSTALL_SCRIPT} ${FILESDIR}/usr/local/${file} ${STAGEDIR}${PREFIX}/${file}
.endfor

.include <bsd.port.mk>
