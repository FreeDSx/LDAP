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

use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\AccessControl\Policy\Stored\StoredAccessPolicy;
use FreeDSx\Ldap\Server\Config\Stored\AccessSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\ServedSettings;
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
    /**
     * @param ServedSettings $served The settings served along with the schema.
     */
    public function __construct(
        private ReloadableAccessControl $accessControl,
        private AccessPolicyFactory $policies,
        private StoredAccessSettings $settings,
        private Schema $schema,
        private ServedSettings $served,
    ) {}

    public function adopt(): void
    {
        // Open connections are answered unavailable until readable access settings are adopted or reread.
        if ($this->served->adoption?->isAdopted(ConfigDn::Access->dn()) === false) {
            $this->accessControl->refuse(
                $this->policyOf(new AccessSettings()),
                $this->sourceOf($this->schema),
            );

            return;
        }

        $this->accessControl->replace(
            $this->policyOf($this->served->access),
            $this->served->access,
            $this->sourceOf($this->schema),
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

        // A reloader that fails later may change these options in place.
        $this->accessControl->follow($this->sourceOf($options->getSchema()));
    }

    public function reread(): void
    {
        $this->accessControl->reread();
    }

    private function policyOf(AccessSettings $access): AccessControlInterface
    {
        return $this->policies->make(
            $this->schema,
            $access,
        );
    }

    private function sourceOf(Schema $schema): StoredAccessPolicy
    {
        return new StoredAccessPolicy(
            $schema,
            $this->settings,
            $this->policies,
        );
    }
}
