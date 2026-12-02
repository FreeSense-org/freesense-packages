# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
PORTNAME=	FreeSense-pkg-net-snmp
DISTVERSION=	0
CATEGORIES=	net-mgmt
DISTFILES=

MAINTAINER=	dev@freesense.org
COMMENT=	Configure scoped Net-SNMP polling on assigned internal interfaces
WWW=		https://www.net-snmp.org/
LICENSE=	APACHE20

USES=		php:cli,flavors
FLAVORS=	php86
IGNORE_WITH_PHP=	82 83 84 85
USE_PHP=	dom
RUN_DEPENDS=	${LOCALBASE}/libexec/freesense-daemon-exec:sysutils/FreeSense-native \
		${LOCALBASE}/sbin/snmpd:net-mgmt/net-snmp
NO_ARCH=	yes
NO_BUILD=	yes
NO_CONFIGURE=	yes
WRKSRC=		${WRKDIR}
SUB_FILES=	pkg-post-install pkg-pre-deinstall
PKGPOSTINSTALL=	${WRKDIR}/pkg-post-install
PKGPREDEINSTALL=	${WRKDIR}/pkg-pre-deinstall

.include "../../Mk/bsd.freesense-package.mk"

do-install:
.for file in FreeSense/lib/Packages/NetSnmp/AgentBindings.php FreeSense/lib/Packages/NetSnmp/AgentConfiguration.php \
		FreeSense/lib/Packages/NetSnmp/AgentEngine.php FreeSense/lib/Packages/NetSnmp/AgentListeners.php \
		FreeSense/lib/Packages/NetSnmp/AgentPolicy.php \
		FreeSense/lib/Packages/NetSnmp/AgentRuntime.php FreeSense/lib/Packages/NetSnmp/AgentSecrets.php \
		FreeSense/lib/Packages/NetSnmp/AgentService.php FreeSense/lib/Packages/NetSnmp/Settings.php \
		share/FreeSense/web-packages/net-snmp.json share/FreeSense/lang/net-snmp/de_DE.json share/FreeSense/lang/net-snmp/da_DK.json www/assets/packages/net-snmp/page.js
	${MKDIR} ${STAGEDIR}${PREFIX}/${file:H}
	${INSTALL_DATA} ${FILESDIR}/usr/local/${file} ${STAGEDIR}${PREFIX}/${file}
.endfor
.for file in sbin/freesense-net-snmp etc/rc.d/freesense_net_snmp
	${MKDIR} ${STAGEDIR}${PREFIX}/${file:H}
	${INSTALL_SCRIPT} ${FILESDIR}/usr/local/${file} ${STAGEDIR}${PREFIX}/${file}
.endfor

.include <bsd.port.mk>
