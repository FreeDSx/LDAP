<?php

declare(strict_types=1);

/**
 * This file is part of the FreeDSx LDAP package.
 *
 * (c) Chad Sikorra <Chad.Sikorra@gmail.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace FreeDSx\Ldap\Server\Config\Stored;

use FreeDSx\Ldap\Server\Config\ConfidentialityRequirement;
use FreeDSx\Ldap\ServerListenerOptionsInterface;

/**
 * Who may use the server and over what connection.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class AuthSettings
{
    public function __construct(
        private bool $requireAuthentication = ServerListenerOptionsInterface::DEFAULT_REQUIRE_AUTHENTICATION,
        private bool $allowAnonymous = ServerListenerOptionsInterface::DEFAULT_ALLOW_ANONYMOUS,
        private ConfidentialityRequirement $requireConfidentiality = ServerListenerOptionsInterface::DEFAULT_REQUIRE_CONFIDENTIALITY,
    ) {}

    public function isRequireAuthentication(): bool
    {
        return $this->requireAuthentication;
    }

    public function isAllowAnonymous(): bool
    {
        return $this->allowAnonymous;
    }

    /**
     * What is refused over a connection that is neither TLS nor a unix socket.
     */
    public function getRequireConfidentiality(): ConfidentialityRequirement
    {
        return $this->requireConfidentiality;
    }
}
