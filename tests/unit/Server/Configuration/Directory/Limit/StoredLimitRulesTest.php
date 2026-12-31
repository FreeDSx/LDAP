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

namespace Tests\Unit\FreeDSx\Ldap\Server\Configuration\Directory\Limit;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\UnreadableEntryException;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Limit\StoredLimitRules;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\LimitRuleFixture;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

use function array_column;

final class StoredLimitRulesTest extends TestCase
{
    public function test_only_the_rules_beneath_the_limits_are_read(): void
    {
        $rules = $this->rulesOf(
            Entry::fromArray(
                ConfigDn::Limits->value,
                [
                    'objectClass' => ['freeDSxLimits'],
                    'cn' => ['limits'],
                ],
            ),
            LimitRuleFixture::entry('hr sync'),
            LimitRuleFixture::entry('guests'),
        )->read();

        self::assertEqualsCanonicalizing(
            ['guests', 'hr sync'],
            array_column(
                $rules,
                'name',
            ),
        );
    }

    public function test_any_rule_that_cannot_be_read_is_refused_by_its_dn(): void
    {
        $this->expectException(UnreadableEntryException::class);
        $this->expectExceptionMessage(LimitRuleFixture::dn('from a later version'));

        $this->rulesOf(
            LimitRuleFixture::entry('hr sync'),
            LimitRuleFixture::entry(
                'from a later version',
                ['freeDSxLimitPerHour' => ['5']],
            ),
        )->read();
    }

    private function rulesOf(Entry ...$entries): StoredLimitRules
    {
        return new StoredLimitRules(EntryFixture::inMemoryStorage(...$entries));
    }
}
