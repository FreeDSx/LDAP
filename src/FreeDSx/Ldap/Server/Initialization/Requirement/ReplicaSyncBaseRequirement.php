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

namespace FreeDSx\Ldap\Server\Initialization\Requirement;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Server\Config\Replication\ConsumerConfig;
use FreeDSx\Ldap\Server\Initialization\RequirementInterface;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;

use function sprintf;

/**
 * A replica syncs from the root or from exactly a naming context it declares, never from a subtree beneath one.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ReplicaSyncBaseRequirement implements RequirementInterface
{
    public function __construct(
        private ConsumerConfig $config,
        private NamingContextRegistry $namingContexts,
        private AttributeTypeSpelling $spelling,
    ) {}

    public function assertMet(): void
    {
        $configured = new Dn((string) $this->config->getPrimary()->getBaseDn());
        $base = $this->spelling->dn($configured);

        if ($base->normalizedString() === '') {
            return;
        }

        foreach ($this->namingContexts->userSuffixes() as $suffix) {
            if ($suffix->equals($base)) {
                return;
            }
        }

        throw new RuntimeException(sprintf(
            'The replica syncs from "%s", which is not a declared naming context. Sync from the root or exactly a '
            . 'naming context of its DatabaseConfig.',
            $configured->toString(),
        ));
    }
}
