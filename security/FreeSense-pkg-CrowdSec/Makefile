# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
PORTNAME=	FreeSense-pkg-CrowdSec
DISTVERSION=	0
CATEGORIES=	security
DISTFILES=

MAINTAINER=	dev@freesense.org
COMMENT=	CrowdSec threat response with firewall-enforced decisions on FreeSense
WWW=		https://www.crowdsec.net/
LICENSE=	APACHE20

USES=		php:cli,flavors
FLAVORS=	php86
IGNORE_WITH_PHP=	82 83 84 85
USE_PHP=	dom
RUN_DEPENDS=	${LOCALBASE}/bin/crowdsec:security/crowdsec \
		${LOCALBASE}/libexec/freesense-daemon-exec:sysutils/FreeSense-native
NO_ARCH=	yes
NO_BUILD=	yes
NO_CONFIGURE=	yes
WRKSRC=		${WRKDIR}
SUB_FILES=	pkg-post-install pkg-pre-deinstall
PKGPOSTINSTALL=	${WRKDIR}/pkg-post-install
PKGPREDEINSTALL=	${WRKDIR}/pkg-pre-deinstall

.include "../../Mk/bsd.freesense-package.mk"

do-install:
.for file in FreeSense/lib/Packages/CrowdSec/AlertsPage.php \
		FreeSense/lib/Packages/CrowdSec/CollectionsPage.php \
		FreeSense/lib/Packages/CrowdSec/CrowdSecCli.php \
		FreeSense/lib/Packages/CrowdSec/CrowdSecFirewall.php \
		FreeSense/lib/Packages/CrowdSec/CrowdSecRuntime.php \
		FreeSense/lib/Packages/CrowdSec/CrowdSecService.php \
		FreeSense/lib/Packages/CrowdSec/CrowdSecSettings.php \
		FreeSense/lib/Packages/CrowdSec/CrowdSecState.php \
		FreeSense/lib/Packages/CrowdSec/DecisionsPage.php \
		FreeSense/lib/Packages/CrowdSec/SettingsPage.php \
		etc/cron.d/freesense-crowdsec \
		share/FreeSense/lang/crowdsec/da_DK.json \
		share/FreeSense/lang/crowdsec/de_DE.json \
		share/FreeSense/web-packages/crowdsec-alerts.json \
		share/FreeSense/web-packages/crowdsec-collections.json \
		share/FreeSense/web-packages/crowdsec-decisions.json \
		share/FreeSense/web-packages/crowdsec.json \
		www/assets/packages/crowdsec-alerts/page.js \
		www/assets/packages/crowdsec-collections/page.js \
		www/assets/packages/crowdsec-decisions/page.js \
		www/assets/packages/crowdsec/page.js
	${MKDIR} ${STAGEDIR}${PREFIX}/${file:H}
	${INSTALL_DATA} ${FILESDIR}/usr/local/${file} ${STAGEDIR}${PREFIX}/${file}
.endfor
.for file in sbin/freesense-crowdsec etc/rc.d/freesense_crowdsec
	${MKDIR} ${STAGEDIR}${PREFIX}/${file:H}
	${INSTALL_SCRIPT} ${FILESDIR}/usr/local/${file} ${STAGEDIR}${PREFIX}/${file}
.endfor

.include <bsd.port.mk>
