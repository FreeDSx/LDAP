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

/**
 * Who may use the server and over what connection.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class AuthSettings
{
    public const DEFAULT_REQUIRE_AUTHENTICATION = true;

    public const DEFAULT_ALLOW_ANONYMOUS = false;

    public const DEFAULT_REQUIRE_CONFIDENTIALITY = ConfidentialityRequirement::None;

    public function __construct(
        private bool $requireAuthentication = self::DEFAULT_REQUIRE_AUTHENTICATION,
        private bool $allowAnonymous = self::DEFAULT_ALLOW_ANONYMOUS,
        private ConfidentialityRequirement $requireConfidentiality = self::DEFAULT_REQUIRE_CONFIDENTIALITY,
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
