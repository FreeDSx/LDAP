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

namespace FreeDSx\Ldap\Server\AccessControl\Policy;

use FreeDSx\Ldap\Server\AccessControl\Policy\Stored\StoredAccessPolicy;
use FreeDSx\Ldap\Server\Config\Stored\AccessSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\StoredAccessSettings;
use FreeDSx\Ldap\Server\Configuration\FollowedConfigurationInterface;
use FreeDSx\Ldap\ServerListenerOptionsInterface;
use FreeDSx\Ldap\ServerOptions;

/**
 * Swaps a changed access policy into the one that connections already open decide with.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class AccessControlReloader implements FollowedConfigurationInterface
{
    public function __construct(
        private ReloadableAccessControl $accessControl,
        private AccessPolicyFactory $policies,
        private StoredAccessSettings $settings,
    ) {}

    /**
     * Installs the policy of a configuration that is now served.
     */
    public function install(
        ServerOptions $options,
        AccessSettings $access,
    ): void {
        $this->accessControl->replace(
            $this->policies->make(
                $options->getAclRules(),
                $options->getSchema(),
                $access,
            ),
            $access,
            $this->sourceOf($options),
        );
    }

    /**
     * Answers open connections unavailable until readable access settings are installed.
     */
    public function refuse(ServerOptions $options): void
    {
        $this->accessControl->refuse(
            $this->policies->make(
                $options->getAclRules(),
                $options->getSchema(),
                new AccessSettings(),
            ),
            $this->sourceOf($options),
        );
    }

    public function revision(): int
    {
        return $this->accessControl->settingsRevision();
    }

    public function follow(ServerListenerOptionsInterface $options): void
    {
        if (!$options instanceof ServerOptions) {
            return;
        }

        $this->accessControl->follow($this->sourceOf($options));
    }

    public function reread(): void
    {
        $this->accessControl->reread();
    }

    /**
     * Takes the rules out of the options now, since a reloader that fails later may have changed the options in place.
     */
    private function sourceOf(ServerOptions $options): StoredAccessPolicy
    {
        return new StoredAccessPolicy(
            $options->getAclRules(),
            $options->getSchema(),
            $this->settings,
            $this->policies,
        );
    }
}
