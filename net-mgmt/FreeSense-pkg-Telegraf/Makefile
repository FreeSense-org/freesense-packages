# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
PORTNAME=	FreeSense-pkg-Telegraf
DISTVERSION=	0
CATEGORIES=	net-mgmt
DISTFILES=

MAINTAINER=	dev@freesense.org
COMMENT=	Configure a scoped Telegraf metrics exporter on FreeSense
WWW=		https://www.influxdata.com/time-series-platform/telegraf/
LICENSE=	APACHE20

USES=		php:cli,flavors
FLAVORS=	php86
IGNORE_WITH_PHP=	82 83 84 85
USE_PHP=	dom
RUN_DEPENDS=	${LOCALBASE}/libexec/freesense-daemon-exec:sysutils/FreeSense-native \
		${LOCALBASE}/bin/telegraf:net-mgmt/telegraf \
		${LOCALBASE}/sbin/lsof:sysutils/lsof \
		${LOCALBASE}/bin/curl:ftp/curl
NO_ARCH=	yes
NO_BUILD=	yes
NO_CONFIGURE=	yes
WRKSRC=		${WRKDIR}
SUB_FILES=	pkg-post-install pkg-pre-deinstall
PKGPOSTINSTALL=	${WRKDIR}/pkg-post-install
PKGPREDEINSTALL=	${WRKDIR}/pkg-pre-deinstall

.include "../../Mk/bsd.freesense-package.mk"

do-install:
.for file in FreeSense/lib/Packages/Telegraf/Raw.php FreeSense/lib/Packages/Telegraf/Settings.php FreeSense/lib/Packages/Telegraf/TelegrafConfiguration.php \
		FreeSense/lib/Packages/Telegraf/TelegrafCredentials.php FreeSense/lib/Packages/Telegraf/TelegrafPolicy.php \
		FreeSense/lib/Packages/Telegraf/TelegrafRuntime.php FreeSense/lib/Packages/Telegraf/TelegrafService.php \
		FreeSense/lib/Packages/Telegraf/TelegrafWriter.php \
		share/FreeSense/web-packages/telegraf.json share/FreeSense/lang/telegraf/de_DE.json share/FreeSense/lang/telegraf/da_DK.json www/assets/packages/telegraf/page.js
	${MKDIR} ${STAGEDIR}${PREFIX}/${file:H}
	${INSTALL_DATA} ${FILESDIR}/usr/local/${file} ${STAGEDIR}${PREFIX}/${file}
.endfor
.for file in sbin/freesense-telegraf etc/rc.d/freesense_telegraf libexec/freesense-telegraf-write
	${MKDIR} ${STAGEDIR}${PREFIX}/${file:H}
	${INSTALL_SCRIPT} -m 0555 ${FILESDIR}/usr/local/${file} ${STAGEDIR}${PREFIX}/${file}
.endfor

.include <bsd.port.mk>
