# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
PORTNAME=	FreeSense-pkg-syslog-ng
DISTVERSION=	0
CATEGORIES=	sysutils
DISTFILES=

MAINTAINER=	dev@freesense.org
COMMENT=	Managed syslog receiver and log viewer for FreeSense
WWW=		https://www.syslog-ng.com/
LICENSE=	APACHE20

USES=		php:cli,flavors
FLAVORS=	php86
IGNORE_WITH_PHP=	82 83 84 85
USE_PHP=	dom
RUN_DEPENDS=	${LOCALBASE}/FreeSense/lib/System/SupervisedDaemon.php:security/FreeSense-system@php86 \
		syslog-ng>=4.12:sysutils/syslog-ng \
		logrotate>=3.22:sysutils/logrotate
NO_ARCH=	yes
NO_BUILD=	yes
NO_CONFIGURE=	yes
WRKSRC=		${WRKDIR}
SUB_FILES=	pkg-post-install pkg-pre-deinstall
PKGPOSTINSTALL=	${WRKDIR}/pkg-post-install
PKGPREDEINSTALL=	${WRKDIR}/pkg-pre-deinstall

.include "../../Mk/bsd.freesense-package.mk"

do-install:
	${MKDIR} ${STAGEDIR}${PREFIX}/FreeSense/lib/Packages/SyslogNg ${STAGEDIR}${PREFIX}/etc/rc.d ${STAGEDIR}${PREFIX}/etc/cron.d \
		${STAGEDIR}${PREFIX}/sbin ${STAGEDIR}${PREFIX}/www/assets/packages/syslog-ng ${STAGEDIR}${PREFIX}/share/FreeSense/web-packages
.for file in LogArchive.php LogCollection.php LogRows.php LogSnapshot.php LogViewer.php Raw.php Settings.php SyslogConfiguration.php SyslogPolicy.php SyslogRuntime.php SyslogService.php SyslogStorage.php TlsMaterial.php
	${INSTALL_DATA} ${FILESDIR}/usr/local/FreeSense/lib/Packages/SyslogNg/${file} ${STAGEDIR}${PREFIX}/FreeSense/lib/Packages/SyslogNg/
.endfor
.for name in syslog-ng syslog-ng-log
	${INSTALL_DATA} ${FILESDIR}/usr/local/share/FreeSense/web-packages/${name}.json ${STAGEDIR}${PREFIX}/share/FreeSense/web-packages/
.endfor
.for name in log-viewer page
	${INSTALL_DATA} ${FILESDIR}/usr/local/www/assets/packages/syslog-ng/${name}.js ${STAGEDIR}${PREFIX}/www/assets/packages/syslog-ng/
.endfor
	${INSTALL_SCRIPT} ${FILESDIR}/usr/local/sbin/freesense-syslog-ng ${STAGEDIR}${PREFIX}/sbin/
	${INSTALL_SCRIPT} ${FILESDIR}/usr/local/etc/rc.d/freesense_syslog_ng ${STAGEDIR}${PREFIX}/etc/rc.d/
	${INSTALL_DATA} ${FILESDIR}/usr/local/etc/cron.d/freesense-syslog-ng ${STAGEDIR}${PREFIX}/etc/cron.d/
	${MKDIR} ${STAGEDIR}${PREFIX}/share/FreeSense/lang/syslog-ng
	${INSTALL_DATA} ${FILESDIR}/usr/local/share/FreeSense/lang/syslog-ng/de_DE.json ${STAGEDIR}${PREFIX}/share/FreeSense/lang/syslog-ng/
	${INSTALL_DATA} ${FILESDIR}/usr/local/share/FreeSense/lang/syslog-ng/da_DK.json ${STAGEDIR}${PREFIX}/share/FreeSense/lang/syslog-ng/

.include <bsd.port.mk>
