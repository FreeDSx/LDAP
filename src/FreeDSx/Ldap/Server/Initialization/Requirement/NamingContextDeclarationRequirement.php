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
use FreeDSx\Ldap\Server\GeneratedEntry;
use FreeDSx\Ldap\Server\Initialization\RequirementInterface;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;

use function array_map;
use function sprintf;

/**
 * The declared naming contexts, as the schema spells them, may overlap neither one another nor a name the server keeps.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class NamingContextDeclarationRequirement implements RequirementInterface
{
    /**
     * @param list<Dn> $suffixes
     */
    public function __construct(
        private array $suffixes,
        private AttributeTypeSpelling $spelling,
        private NamingContextRegistry $namingContexts,
    ) {}

    public function assertMet(): void
    {
        $reserved = array_map(
            static fn(Dn $dn): array => [$dn, $dn],
            [
                ...$this->namingContexts->serverInternalSuffixes(),
                GeneratedEntry::Subschema->dn(),
                GeneratedEntry::Monitor->dn(),
            ],
        );
        $declared = [];

        foreach ($this->suffixes as $suffix) {
            $spelled = $this->spelling->dn($suffix);
            $this->assertNoOverlap(
                $suffix,
                $spelled,
                $reserved,
                'The naming context "%s" overlaps the server\'s own "%s".',
            );
            $this->assertNoOverlap(
                $suffix,
                $spelled,
                $declared,
                'The naming context "%s" overlaps "%s".',
            );
            $declared[] = [$suffix, $spelled];
        }
    }

    /**
     * @param list<array{Dn, Dn}> $others Each as declared, then as the schema spells it.
     * @throws RuntimeException
     */
    private function assertNoOverlap(
        Dn $suffix,
        Dn $spelled,
        array $others,
        string $message,
    ): void {
        foreach ($others as [$other, $otherSpelled]) {
            if (!$spelled->isDescendantOf($otherSpelled) && !$otherSpelled->isDescendantOf($spelled)) {
                continue;
            }

            throw new RuntimeException(sprintf(
                $message,
                $suffix->toString(),
                $other->toString(),
            ));
        }
    }
}
