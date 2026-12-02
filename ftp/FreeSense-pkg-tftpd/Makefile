# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
PORTNAME=	FreeSense-pkg-tftpd
DISTVERSION=	0
CATEGORIES=	ftp
DISTFILES=

MAINTAINER=	dev@freesense.org
COMMENT=	Serve read-only TFTP downloads with managed files and an explicit listener
WWW=		https://freesense.org/
LICENSE=	APACHE20

USES=		php:cli,flavors
USE_PHP=	dom sqlite3
FLAVORS=	php86
IGNORE_WITH_PHP=	82 83 84 85
RUN_DEPENDS=	${LOCALBASE}/libexec/freesense-daemon-exec:sysutils/FreeSense-native \
		${LOCALBASE}/libexec/in.tftpd:ftp/tftp-hpa
NO_ARCH=	yes
NO_BUILD=	yes
NO_CONFIGURE=	yes
WRKSRC=		${WRKDIR}

SUB_FILES=	pkg-pre-deinstall pkg-post-install
PKGPREDEINSTALL=	${WRKDIR}/pkg-pre-deinstall
PKGPOSTINSTALL=	${WRKDIR}/pkg-post-install

.include "../../Mk/bsd.freesense-package.mk"

do-install:
	${MKDIR} ${STAGEDIR}/tftpboot ${STAGEDIR}${PREFIX}/FreeSense/lib/Packages/Tftp \
		${STAGEDIR}${PREFIX}/share/FreeSense/web-packages ${STAGEDIR}${PREFIX}/sbin ${STAGEDIR}${PREFIX}/etc/rc.d
.for file in FileManager.php FileBackup.php PortableArchive.php UploadBatch.php ListenerPolicy.php ListenerProcess.php ListenerService.php Settings.php
	${INSTALL_DATA} ${FILESDIR}/usr/local/FreeSense/lib/Packages/Tftp/${file} ${STAGEDIR}${PREFIX}/FreeSense/lib/Packages/Tftp/
.endfor
	${MKDIR} ${STAGEDIR}${PREFIX}/www/assets/packages/tftp
	${INSTALL_DATA} ${FILESDIR}/usr/local/www/assets/packages/tftp/page.js ${STAGEDIR}${PREFIX}/www/assets/packages/tftp/
.for file in tftp.json tftp-settings.json
	${INSTALL_DATA} ${FILESDIR}/usr/local/share/FreeSense/web-packages/${file} ${STAGEDIR}${PREFIX}/share/FreeSense/web-packages/
.endfor
	${INSTALL_SCRIPT} ${FILESDIR}/usr/local/sbin/freesense-tftp ${STAGEDIR}${PREFIX}/sbin/
	${INSTALL_SCRIPT} ${FILESDIR}/usr/local/etc/rc.d/freesense_tftp ${STAGEDIR}${PREFIX}/etc/rc.d/
	${MKDIR} ${STAGEDIR}${PREFIX}/share/FreeSense/lang/tftpd
	${INSTALL_DATA} ${FILESDIR}/usr/local/share/FreeSense/lang/tftpd/de_DE.json ${STAGEDIR}${PREFIX}/share/FreeSense/lang/tftpd/
	${INSTALL_DATA} ${FILESDIR}/usr/local/share/FreeSense/lang/tftpd/da_DK.json ${STAGEDIR}${PREFIX}/share/FreeSense/lang/tftpd/

.include <bsd.port.mk>
