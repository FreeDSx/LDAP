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

namespace Tests\Unit\FreeDSx\Ldap\Server\Config\Stored;

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\AccessControl\Rule\Effect;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessRight;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessRule;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessScope;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessSubject;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessSubjectKind;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessTarget;
use FreeDSx\Ldap\Server\Config\Stored\Access\StoredAccessRule;
use FreeDSx\Ldap\Server\Config\Stored\AccessSettings;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

use function array_column;
use function array_reverse;

final class AccessSettingsTest extends TestCase
{
    public function test_no_one_but_the_manager_administers_by_default(): void
    {
        $subject = new AccessSettings();

        self::assertSame(
            [[], []],
            [$subject->getAdministrators(), $subject->getAdministratorGroups()],
        );
    }

    public function test_it_holds_the_entries_and_groups_given(): void
    {
        $subject = new AccessSettings(
            ['cn=admin,dc=foo,dc=bar'],
            ['cn=admins,dc=foo,dc=bar'],
        );

        self::assertSame(
            [
                ['cn=admin,dc=foo,dc=bar'],
                ['cn=admins,dc=foo,dc=bar'],
            ],
            [$subject->getAdministrators(), $subject->getAdministratorGroups()],
        );
    }

    public function test_the_administrators_are_kept_when_rules_are_given(): void
    {
        $rule = self::rule('staff');

        $subject = (new AccessSettings(['cn=admin,dc=foo,dc=bar']))->withRules($rule);

        self::assertSame(
            [
                ['cn=admin,dc=foo,dc=bar'],
                [$rule],
            ],
            [$subject->getAdministrators(), $subject->getRules()],
        );
    }

    public function test_rules_are_held_by_order_then_a_deny_first_then_by_name(): void
    {
        $expected = [
            self::rule(
                'z',
                5,
            ),
            self::rule(
                'y',
                effect: Effect::Deny,
            ),
            self::rule('b'),
            self::rule('c'),
            self::rule(
                'a',
                20,
                Effect::Deny,
            ),
        ];

        self::assertSame(
            $expected,
            (new AccessSettings())->withRules(...array_reverse($expected))->getRules(),
        );
    }

    public function test_the_rules_given_are_held_in_the_order_they_are_evaluated(): void
    {
        $subject = new AccessSettings(rules: [
            self::allowingDelete(
                'second',
                20,
            ),
            self::allowingDelete(
                'first',
                10,
            ),
        ]);

        self::assertSame(
            ['first', 'second'],
            array_column(
                $subject->getRules(),
                'name',
            ),
        );
    }

    public function test_two_rules_of_the_same_name_are_refused(): void
    {
        $this->expectException(InvalidArgumentException::class);

        new AccessSettings(rules: [
            self::allowingDelete(
                'staff',
                10,
            ),
            self::allowingDelete(
                'Staff',
                20,
            ),
        ]);
    }

    public function test_a_rule_that_is_not_complete_is_refused(): void
    {
        $this->expectException(InvalidArgumentException::class);

        new AccessSettings(rules: [AccessRule::allow(
            'staff',
            order: 10,
            rights: [AccessRight::Delete],
        )]);
    }

    #[DataProvider('refusedDnProvider')]
    public function test_an_administrator_must_name_an_entry_of_the_directory(string $dn): void
    {
        $this->expectException(InvalidArgumentException::class);

        new AccessSettings([$dn]);
    }

    #[DataProvider('refusedDnProvider')]
    public function test_an_administrators_group_must_name_an_entry_of_the_directory(string $dn): void
    {
        $this->expectException(InvalidArgumentException::class);

        new AccessSettings(administratorGroups: [$dn]);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function refusedDnProvider(): array
    {
        return [
            'not a dn' => ['admin'],
            'the root' => [''],
            'the manager' => ['cn=manager,cn=config'],
            'a registered node' => ['cn=site-a,cn=nodes,cn=shared'],
        ];
    }

    private static function allowingDelete(
        string $name,
        int $order,
    ): AccessRule {
        return AccessRule::allow(
            $name,
            $order,
            [AccessRight::Delete],
        )
            ->to(AccessSubject::authenticated())
            ->on(AccessTarget::everyEntry());
    }

    private static function rule(
        string $name,
        int $order = 10,
        Effect $effect = Effect::Allow,
    ): StoredAccessRule {
        return new StoredAccessRule(
            $name,
            $order,
            $effect,
            [AccessSubject::identity(AccessSubjectKind::Authenticated)],
            new AccessScope(
                [AccessRight::Delete],
                [AccessTarget::everyEntry()],
            ),
        );
    }
}
