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

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\EntryName;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class EntryNameTest extends TestCase
{
    public function test_a_name_holding_a_comma_is_escaped_in_the_dn_only(): void
    {
        $dn = EntryName::toDn(
            'staff, all',
            ConfigDn::Access,
        );

        self::assertSame(
            'cn=staff\2c all,cn=access,cn=shared',
            $dn->toString(),
        );
        self::assertSame(
            'staff, all',
            EntryName::of(Entry::fromArray(
                $dn->toString(),
                ['cn' => ['staff, all']],
            )),
        );
    }

    public function test_a_name_in_another_language_does_not_replace_the_rules_own(): void
    {
        self::assertSame(
            'a rule',
            EntryName::of(Entry::fromArray(
                'cn=a rule,cn=access,cn=shared',
                [
                    'cn;lang-en' => ['another name'],
                    'cn' => ['a rule'],
                ],
            )),
        );
    }

    /**
     * @param list<string> $names
     */
    #[DataProvider('misnamedProvider')]
    public function test_a_rule_without_one_name_in_its_dn_is_refused(
        string $dn,
        array $names,
    ): void {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('one name');

        EntryName::of(Entry::fromArray(
            $dn,
            ['cn' => $names],
        ));
    }

    /**
     * @return iterable<string, array{string, list<string>}>
     */
    public static function misnamedProvider(): iterable
    {
        yield 'a second name' => [
            'cn=a rule,cn=access,cn=shared',
            ['a rule', 'another'],
        ];
        yield 'another attribute in the DN' => [
            'ou=a rule,cn=access,cn=shared',
            ['a rule'],
        ];
        yield 'two attributes in the DN' => [
            'cn=a rule+ou=staff,cn=access,cn=shared',
            ['a rule'],
        ];
    }

    public function test_names_that_are_stored_apart_are_distinct(): void
    {
        $this->expectNotToPerformAssertions();

        EntryName::assertDistinct(
            ConfigDn::Limits,
            'hr sync',
            'guests',
        );
    }

    public function test_names_that_differ_only_in_case_are_not_distinct(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The name "HR Sync" is already used.');

        EntryName::assertDistinct(
            ConfigDn::Limits,
            'hr sync',
            'HR Sync',
        );
    }
}
