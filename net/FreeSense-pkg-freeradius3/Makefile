# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
PORTNAME=	FreeSense-pkg-freeradius3
DISTVERSION=	0
CATEGORIES=	net
DISTFILES=

MAINTAINER=	dev@freesense.org
COMMENT=	Manage the FreeRADIUS 3 server, users, clients, EAP, SQL and LDAP on FreeSense
WWW=		https://freeradius.org/
LICENSE=	APACHE20

USES=		php:cli,flavors
FLAVORS=	php86
IGNORE_WITH_PHP=	82 83 84 85
RUN_DEPENDS=	${LOCALBASE}/FreeSense/lib/System/GuardedCommand.php:security/FreeSense-system@php86 \
		freeradius3>=3.2.0:net/freeradius3
NO_ARCH=	yes
NO_BUILD=	yes
NO_CONFIGURE=	yes
WRKSRC=		${WRKDIR}
SUB_FILES=	pkg-post-install pkg-pre-deinstall
PKGPOSTINSTALL=	${WRKDIR}/pkg-post-install
PKGPREDEINSTALL=	${WRKDIR}/pkg-pre-deinstall

.include "../../Mk/bsd.freesense-package.mk"

do-install:
	${MKDIR} ${STAGEDIR}${PREFIX}/FreeSense/lib/Packages/FreeRadius ${STAGEDIR}${PREFIX}/www/assets/packages/freeradius \
		${STAGEDIR}${PREFIX}/share/FreeSense/web-packages ${STAGEDIR}${PREFIX}/etc/rc.d ${STAGEDIR}${PREFIX}/sbin
.for file in ClientsPage ConfigPage EapPage InterfacesPage Ldap2Page LdapPage MacsPage SectionPage SettingsPage SqlPage UsersPage
	${INSTALL_DATA} ${FILESDIR}/usr/local/FreeSense/lib/Packages/FreeRadius/${file}.php \
		${STAGEDIR}${PREFIX}/FreeSense/lib/Packages/FreeRadius/
.endfor
.for file in FieldCatalog RadiusRenderer RadiusRuntime RadiusSections Rules
	${INSTALL_DATA} ${FILESDIR}/usr/local/FreeSense/lib/Packages/FreeRadius/${file}.php \
		${STAGEDIR}${PREFIX}/FreeSense/lib/Packages/FreeRadius/
.endfor
	${INSTALL_DATA} ${FILESDIR}/usr/local/www/assets/packages/freeradius/page.js ${FILESDIR}/usr/local/www/assets/packages/freeradius/page-data.js \
		${STAGEDIR}${PREFIX}/www/assets/packages/freeradius/
.for file in freeradius.json freeradius-clients.json freeradius-config.json freeradius-eap.json freeradius-interfaces.json freeradius-ldap.json freeradius-ldap2.json freeradius-macs.json freeradius-settings.json freeradius-sql.json
	${INSTALL_DATA} ${FILESDIR}/usr/local/share/FreeSense/web-packages/${file} ${STAGEDIR}${PREFIX}/share/FreeSense/web-packages/
.endfor
	${INSTALL_SCRIPT} ${FILESDIR}/usr/local/sbin/freesense-freeradius ${STAGEDIR}${PREFIX}/sbin/
	${INSTALL_SCRIPT} ${FILESDIR}/usr/local/etc/rc.d/freesense_freeradius ${STAGEDIR}${PREFIX}/etc/rc.d/
	${MKDIR} ${STAGEDIR}${PREFIX}/share/FreeSense/lang/freeradius3
	${INSTALL_DATA} ${FILESDIR}/usr/local/share/FreeSense/lang/freeradius3/de_DE.json ${STAGEDIR}${PREFIX}/share/FreeSense/lang/freeradius3/
	${INSTALL_DATA} ${FILESDIR}/usr/local/share/FreeSense/lang/freeradius3/da_DK.json ${STAGEDIR}${PREFIX}/share/FreeSense/lang/freeradius3/

.include <bsd.port.mk>
