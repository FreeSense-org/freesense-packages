<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Haproxy;

/** The fixed places of the package on an installed system. */
final class Paths {
	public const string BINARY = '/usr/local/sbin/haproxy';
	/** Generated haproxy.cfg and its certificate, error and Lua files; root only because it holds private keys. */
	public const string ETC = '/usr/local/etc/freesense-haproxy';
	/** The service lock, the child PID record and the control socket. */
	public const string STATE = '/var/run/freesense-haproxy';
	public const string SOCKET = '/var/run/freesense-haproxy.sock';
	/** Where unix socket frontends bind inside the chroot, as /tmp/haproxy_chroot did on the pinned release. */
	public const string CHROOT = '/var/run/freesense-haproxy-chroot';
	public const string SERVER_STATE = '/var/db/freesense-haproxy/server-state';
	/** Who confirmed the raw directives and Lua of the forms (see RawTrust); private, outside the configuration. */
	public const string RAW_TRUST = '/var/db/freesense-haproxy/raw-trust.json';
	public const string TEST = self::STATE . '-test';
}
