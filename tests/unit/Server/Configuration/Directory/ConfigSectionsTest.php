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
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigSections;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\SearchLimitsSection;
use PHPUnit\Framework\TestCase;

final class ConfigSectionsTest extends TestCase
{
    private ConfigSections $subject;

    protected function setUp(): void
    {
        $this->subject = new ConfigSections([new SearchLimitsSection()]);
    }

    public function test_a_section_entry_is_recognised_however_its_name_is_cased(): void
    {
        self::assertTrue($this->subject->isSectionEntry(new Dn('CN=Limits,CN=Config')));
    }

    public function test_an_entry_beneath_a_section_is_not_a_section_entry(): void
    {
        self::assertFalse($this->subject->isSectionEntry(new Dn('cn=extra,cn=limits,cn=config')));
    }
}
