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

namespace FreeDSx\Ldap\Server\AccessControl\Policy\Stored;

use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\AccessControl\AclRules;
use FreeDSx\Ldap\Server\AccessControl\Policy\AccessPolicyFactory;
use FreeDSx\Ldap\Server\AccessControl\Policy\AccessPolicySourceInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\StoredAccessSettings;

/**
 * Reads the access settings the directory stores now and builds the policy they make with the given rules.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class StoredAccessPolicy implements AccessPolicySourceInterface
{
    public function __construct(
        private AclRules $rules,
        private Schema $schema,
        private StoredAccessSettings $settings,
        private AccessPolicyFactory $policies,
    ) {}

    public function policy(): ?AccessControlInterface
    {
        $settings = $this->settings->current();

        return $settings === null
            ? null
            : $this->policies->make(
                $this->rules,
                $this->schema,
                $settings,
            );
    }
}
