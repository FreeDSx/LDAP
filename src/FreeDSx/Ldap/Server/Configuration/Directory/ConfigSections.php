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

namespace FreeDSx\Ldap\Server\Configuration\Directory;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\ConfigSectionInterface;

/**
 * The sections of the options the directory owns, each the one entry in cn=config a modify may change.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ConfigSections
{
    /**
     * @param list<ConfigSectionInterface> $sections
     */
    public function __construct(private array $sections = []) {}

    /**
     * @return list<ConfigSectionInterface>
     */
    public function all(): array
    {
        return $this->sections;
    }

    public function isSectionEntry(Dn $dn): bool
    {
        foreach ($this->sections as $section) {
            if ($section->dn()->equals($dn)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Refuses a change that leaves a section's entry holding a value the section does not accept.
     *
     * @throws OperationException
     */
    public function assertValid(Entry $updated): void
    {
        foreach ($this->sections as $section) {
            if (!$section->dn()->equals($updated->getDn())) {
                continue;
            }

            try {
                $section->assertValid($updated);
            } catch (InvalidArgumentException $e) {
                throw new OperationException(
                    $e->getMessage(),
                    ResultCode::CONSTRAINT_VIOLATION,
                );
            }
        }
    }
}
