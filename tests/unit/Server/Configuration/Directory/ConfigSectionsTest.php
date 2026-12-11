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

namespace Tests\Unit\FreeDSx\Ldap\Server\Configuration\Directory;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigContextBuilder;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigSections;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\ConfigSectionInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\SearchLimitsSection;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

use function array_filter;
use function array_map;
use function array_values;

final class ConfigSectionsTest extends TestCase
{
    use ServerContainerTrait;

    private ConfigSections $subject;

    protected function setUp(): void
    {
        $this->subject = new ConfigSections([new SearchLimitsSection()]);
    }

    public function test_a_section_entry_is_recognised_however_its_name_is_cased(): void
    {
        self::assertTrue($this->subject->isSectionEntry(new Dn('CN=Limits,CN=Shared,CN=Config')));
    }

    public function test_an_entry_beneath_a_section_is_not_a_section_entry(): void
    {
        self::assertFalse($this->subject->isSectionEntry(new Dn('cn=extra,cn=limits,cn=shared,cn=config')));
    }

    public function test_every_section_the_server_serves_is_held_in_the_shared_subtree(): void
    {
        $shared = new Dn(ConfigContextBuilder::SHARED_DN);
        $sections = $this->containerFor(EntryFixture::inMemoryStorage())
            ->get(ConfigSections::class)
            ->all();

        self::assertSame(
            [],
            array_values(array_map(
                static fn(ConfigSectionInterface $section): string => $section->dn()->toString(),
                array_filter(
                    $sections,
                    static fn(ConfigSectionInterface $section): bool => !$section->dn()->getParent()?->equals($shared),
                ),
            )),
        );
    }
}
