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

namespace FreeDSx\Ldap;

use FreeDSx\Ldap\Server\Config\ConfidentialityRequirement;
use FreeDSx\Ldap\Server\Config\NetworkConfig;
use FreeDSx\Ldap\Server\Config\RunnerConfig;
use FreeDSx\Ldap\Server\Config\Stored\AuthSettings;

/**
 * The forwarding proxy's own server config (its listener, TLS, auth-gating, logging, runner), separate from the upstream
 * connection held on ProxyOptions.
 *
 * @api
 */
final class ProxyServerOptions implements ServerListenerOptionsInterface
{
    use ServerListenerOptionsTrait;

    private bool $requireAuthentication = AuthSettings::DEFAULT_REQUIRE_AUTHENTICATION;

    private bool $allowAnonymous = AuthSettings::DEFAULT_ALLOW_ANONYMOUS;

    private ConfidentialityRequirement $requireConfidentiality = AuthSettings::DEFAULT_REQUIRE_CONFIDENTIALITY;

    public function __construct(
        ?NetworkConfig $networkConfig = null,
        ?RunnerConfig $runnerConfig = null,
    ) {
        $this->networkConfig = $networkConfig ?? new NetworkConfig();
        $this->runnerConfig = $runnerConfig ?? new RunnerConfig();
    }

    public function isRequireAuthentication(): bool
    {
        return $this->requireAuthentication;
    }

    public function setRequireAuthentication(bool $requireAuthentication): self
    {
        $this->requireAuthentication = $requireAuthentication;

        return $this;
    }

    public function isAllowAnonymous(): bool
    {
        return $this->allowAnonymous;
    }

    public function setAllowAnonymous(bool $allowAnonymous): self
    {
        $this->allowAnonymous = $allowAnonymous;

        return $this;
    }

    public function getRequireConfidentiality(): ConfidentialityRequirement
    {
        return $this->requireConfidentiality;
    }

    /**
     * Refuse to serve part or all of a session over a connection that is neither TLS nor a unix socket.
     */
    public function setRequireConfidentiality(ConfidentialityRequirement $requireConfidentiality): self
    {
        $this->requireConfidentiality = $requireConfidentiality;

        return $this;
    }

    /**
     * A proxy performs simple and anonymous binds only; SASL is never advertised.
     *
     * @return string[]
     */
    public function getSaslMechanisms(): array
    {
        return [];
    }
}
