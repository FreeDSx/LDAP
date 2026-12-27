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

namespace Tests\Unit\FreeDSx\Ldap\Server\Configuration\Directory\Access;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\UnreadableAccessRuleException;
use FreeDSx\Ldap\Server\Configuration\Directory\Access\AccessRuleEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\Access\StoredAccessRules;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\AccessRuleFixture;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

use function array_column;
use function array_map;

final class StoredAccessRulesTest extends TestCase
{
    public function test_only_the_rules_beneath_the_access_settings_are_read(): void
    {
        $read = $this->rulesOf(
            Entry::fromArray(
                ConfigDn::Access->value,
                [
                    'objectClass' => ['freeDSxAccess'],
                    'cn' => ['access'],
                ],
            ),
            AccessRuleFixture::deny('hide everything'),
            AccessRuleFixture::allow('show everything'),
        )->read();

        self::assertEqualsCanonicalizing(
            ['hide everything', 'show everything'],
            array_column(
                $read->rules,
                'name',
            ),
        );
    }

    public function test_an_allow_that_cannot_be_read_is_left_out(): void
    {
        $read = $this->rulesOf(
            AccessRuleFixture::deny('hide everything'),
            AccessRuleFixture::allow(
                'from a later version',
                [AccessRuleEntry::RIGHT => ['teleport']],
            ),
        )->read();

        self::assertSame(
            [
                ['hide everything'],
                [AccessRuleFixture::dn('from a later version')],
            ],
            [
                array_column(
                    $read->rules,
                    'name',
                ),
                array_map(
                    static fn(UnreadableAccessRuleException $e): string => $e->dn->toString(),
                    $read->skipped,
                ),
            ],
        );
    }

    /**
     * @param array<string, list<string>> $attributes
     */
    #[DataProvider('possibleDenyProvider')]
    public function test_a_rule_that_may_be_a_deny_and_cannot_be_read_is_refused(array $attributes): void
    {
        $this->expectException(UnreadableAccessRuleException::class);
        $this->expectExceptionMessage(AccessRuleFixture::dn('from a later version'));

        $this->rulesOf(AccessRuleFixture::deny(
            'from a later version',
            $attributes,
        ))->read();
    }

    /**
     * @return iterable<string, array{array<string, list<string>>}>
     */
    public static function possibleDenyProvider(): iterable
    {
        yield 'a deny of an unknown right' => [[AccessRuleEntry::RIGHT => ['teleport']]];
        yield 'an unknown effect' => [[AccessRuleEntry::EFFECT => ['audit']]];
    }

    private function rulesOf(Entry ...$entries): StoredAccessRules
    {
        return new StoredAccessRules(EntryFixture::inMemoryStorage(...$entries));
    }
}
