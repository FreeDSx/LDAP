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

use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\SharedConfigAdoption;
use FreeDSx\Ldap\Server\Initialization\RequirementInterface;

/**
 * A running replica must keep the settings it serves until its copy of the shared configuration is complete.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class CompleteSharedConfigRequirement implements RequirementInterface
{
    public function __construct(private ?SharedConfigAdoption $adoption) {}

    public function assertMet(): void
    {
        if ($this->adoption?->isCopyPartial !== true) {
            return;
        }

        throw new RuntimeException(
            'The copy of the shared configuration is incomplete; a reload follows once a refresh completes it.',
        );
    }
}
