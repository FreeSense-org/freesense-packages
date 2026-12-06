# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
PORTNAME=	FreeSense-pkg-suricata
DISTVERSION=	0
CATEGORIES=	security
DISTFILES=

MAINTAINER=	dev@freesense.org
COMMENT=	Suricata intrusion detection and prevention with rule management, blocking and logs
WWW=		https://freesense.org
LICENSE=	APACHE20

USES=		php:cli,flavors
FLAVORS=	php86
IGNORE_WITH_PHP=	82 83 84 85
USE_PHP=	dom
RUN_DEPENDS=	${LOCALBASE}/bin/suricata:security/suricata 		${LOCALBASE}/libexec/freesense-daemon-exec:sysutils/FreeSense-native
NO_ARCH=	yes
NO_BUILD=	yes
NO_CONFIGURE=	yes
WRKSRC=		${WRKDIR}
SUB_FILES=	pkg-post-install pkg-pre-deinstall
PKGPOSTINSTALL=	${WRKDIR}/pkg-post-install
PKGPREDEINSTALL=	${WRKDIR}/pkg-pre-deinstall

.include "../../Mk/bsd.freesense-package.mk"

do-install:
.for file in FreeSense/lib/Packages/Suricata/AlertLog.php \
		FreeSense/lib/Packages/Suricata/AlertsPage.php \
		FreeSense/lib/Packages/Suricata/BlockedPage.php \
		FreeSense/lib/Packages/Suricata/Blocker.php \
		FreeSense/lib/Packages/Suricata/CategoriesPage.php \
		FreeSense/lib/Packages/Suricata/Config.php \
		FreeSense/lib/Packages/Suricata/GlobalPage.php \
		FreeSense/lib/Packages/Suricata/InterfacesPage.php \
		FreeSense/lib/Packages/Suricata/Lists.php \
		FreeSense/lib/Packages/Suricata/Raw.php \
		FreeSense/lib/Packages/Suricata/LogRotation.php \
		FreeSense/lib/Packages/Suricata/LogsPage.php \
		FreeSense/lib/Packages/Suricata/OverviewPage.php \
		FreeSense/lib/Packages/Suricata/PassListPage.php \
		FreeSense/lib/Packages/Suricata/Paths.php \
		FreeSense/lib/Packages/Suricata/PfTable.php \
		FreeSense/lib/Packages/Suricata/RuleBuilder.php \
		FreeSense/lib/Packages/Suricata/Rules.php \
		FreeSense/lib/Packages/Suricata/RulesPage.php \
		FreeSense/lib/Packages/Suricata/Runtime.php \
		FreeSense/lib/Packages/Suricata/Service.php \
		FreeSense/lib/Packages/Suricata/SidPage.php \
		FreeSense/lib/Packages/Suricata/Sources.php \
		FreeSense/lib/Packages/Suricata/Spec.php \
		FreeSense/lib/Packages/Suricata/Store.php \
		FreeSense/lib/Packages/Suricata/SuppressPage.php \
		FreeSense/lib/Packages/Suricata/Text.php \
		FreeSense/lib/Packages/Suricata/Updater.php \
		FreeSense/lib/Packages/Suricata/UpdatesPage.php \
		FreeSense/lib/Packages/Suricata/Yaml.php \
		etc/cron.d/freesense-suricata \
		share/FreeSense/lang/suricata/da_DK.json \
		share/FreeSense/lang/suricata/de_DE.json \
		share/FreeSense/web-packages/suricata-advanced.json \
		share/FreeSense/web-packages/suricata-alerts.json \
		share/FreeSense/web-packages/suricata-blocked.json \
		share/FreeSense/web-packages/suricata-categories.json \
		share/FreeSense/web-packages/suricata-interfaces.json \
		share/FreeSense/web-packages/suricata-logs.json \
		share/FreeSense/web-packages/suricata-passlist.json \
		share/FreeSense/web-packages/suricata-rules.json \
		share/FreeSense/web-packages/suricata-sid.json \
		share/FreeSense/web-packages/suricata-suppress.json \
		share/FreeSense/web-packages/suricata-updates.json \
		share/FreeSense/web-packages/suricata.json \
		www/assets/packages/suricata/advanced.js \
		www/assets/packages/suricata/alerts.js \
		www/assets/packages/suricata/blocked.js \
		www/assets/packages/suricata/categories.js \
		www/assets/packages/suricata/common.js \
		www/assets/packages/suricata/interfaces.js \
		www/assets/packages/suricata/lists.js \
		www/assets/packages/suricata/logs.js \
		www/assets/packages/suricata/overview.js \
		www/assets/packages/suricata/page.js \
		www/assets/packages/suricata/rules.js \
		www/assets/packages/suricata/sid.js \
		www/assets/packages/suricata/updates.js
	${MKDIR} ${STAGEDIR}${PREFIX}/${file:H}
	${INSTALL_DATA} ${FILESDIR}/usr/local/${file} ${STAGEDIR}${PREFIX}/${file}
.endfor
.for file in sbin/freesense-suricata etc/rc.d/freesense_suricata
	${MKDIR} ${STAGEDIR}${PREFIX}/${file:H}
	${INSTALL_SCRIPT} ${FILESDIR}/usr/local/${file} ${STAGEDIR}${PREFIX}/${file}
.endfor

.include <bsd.port.mk>
