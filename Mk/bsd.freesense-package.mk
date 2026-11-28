# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# Bind optional wrappers to the System package that provides this platform ABI.
.if !defined(_FREESENSE_OPTIONAL_ABI)
_FREESENSE_OPTIONAL_ABI=	yes
.if "${FREESENSE_PACKAGE_TRAIN:U}" == "2.0"
RUN_DEPENDS+=	FreeSense-platform-abi=${FREESENSE_PACKAGE_TRAIN}.0:sysutils/FreeSense-platform-abi
.else
IGNORE=		requires an explicit FREESENSE_PACKAGE_TRAIN=2.0
.endif
.endif
