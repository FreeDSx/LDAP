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

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Operation\Request\ExtendedRequest;
use FreeDSx\Ldap\Server\AccessControl\Rule\Effect;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessPreset;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessRight;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessRule;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessScope;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessSubject;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessSubjectKind;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessTarget;
use FreeDSx\Ldap\Server\Config\Stored\Access\PresetScope;
use FreeDSx\Ldap\Server\Config\Stored\Access\StoredAccessRule;
use FreeDSx\Ldap\Server\Configuration\Directory\Access\AccessRuleEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\AccessRuleFixture;

final class AccessRuleEntryTest extends TestCase
{
    private const GROUP = 'cn=helpdesk,ou=groups,dc=foo,dc=bar';

    private const PEOPLE = 'ou=people,dc=foo,dc=bar';

    #[DataProvider('ruleProvider')]
    public function test_a_stored_rule_is_read(
        Entry $entry,
        StoredAccessRule $expected,
    ): void {
        self::assertEquals(
            $expected,
            AccessRuleEntry::read($entry),
        );
    }

    #[DataProvider('ruleProvider')]
    public function test_the_entry_built_for_a_rule_reads_as_the_same_rule(
        Entry $entry,
        StoredAccessRule $rule,
    ): void {
        $built = AccessRuleEntry::build($rule);

        self::assertTrue($built->getDn()->equals($entry->getDn()));
        self::assertEquals(
            $rule,
            AccessRuleEntry::read($built),
        );
    }

    public function test_a_name_holding_a_comma_is_escaped_in_the_dn_only(): void
    {
        $built = AccessRule::allow(
            'staff, all',
            order: 10,
            rights: [AccessRight::Search],
        )
            ->to(AccessSubject::authenticated())
            ->on(AccessTarget::everyEntry())
            ->toEntry();

        self::assertSame(
            ['cn=staff\2c all,cn=access,cn=shared', 'staff, all'],
            [
                $built->getDn()->toString(),
                AccessRuleEntry::read($built)->name,
            ],
        );
    }

    /**
     * @return iterable<string, array{Entry, StoredAccessRule}>
     */
    public static function ruleProvider(): iterable
    {
        yield 'a deny' => [
            AccessRuleFixture::deny('hide everything'),
            new StoredAccessRule(
                'hide everything',
                10,
                Effect::Deny,
                [AccessSubject::identity(AccessSubjectKind::Anyone)],
                new AccessScope(
                    [AccessRight::Search],
                    [AccessTarget::everyEntry()],
                ),
            ),
        ];
        yield 'an allow with every kind of subject and target' => [
            AccessRuleFixture::allow(
                'phones',
                [
                    'description' => ['The help desk keeps the phone numbers'],
                    AccessRuleEntry::ORDER => ['0'],
                    AccessRuleEntry::RIGHT => ['modify', 'read'],
                    AccessRuleEntry::IDENTITY => ['administrators'],
                    AccessRuleEntry::USER => ['cn=user,dc=foo,dc=bar'],
                    AccessRuleEntry::USER_SUBTREE => ['ou=staff,dc=foo,dc=bar'],
                    AccessRuleEntry::GROUP => [self::GROUP],
                    AccessRuleEntry::NODE => ['edge1'],
                    AccessRuleEntry::EVERY_ENTRY => ['FALSE'],
                    AccessRuleEntry::ENTRY => ['cn=alice,dc=foo,dc=bar'],
                    AccessRuleEntry::SUBTREE => [self::PEOPLE],
                    AccessRuleEntry::ATTRIBUTE => ['telephoneNumber', 'mobile'],
                ],
            ),
            new StoredAccessRule(
                'phones',
                0,
                Effect::Allow,
                [
                    AccessSubject::identity(AccessSubjectKind::Administrators),
                    AccessSubject::user('cn=user,dc=foo,dc=bar'),
                    AccessSubject::userSubtree('ou=staff,dc=foo,dc=bar'),
                    AccessSubject::group(self::GROUP),
                    AccessSubject::node('edge1'),
                ],
                new AccessScope(
                    [AccessRight::Modify, AccessRight::Read],
                    [
                        AccessTarget::entry('cn=alice,dc=foo,dc=bar'),
                        AccessTarget::subtree(self::PEOPLE),
                    ],
                    ['telephoneNumber', 'mobile'],
                ),
                'The help desk keeps the phone numbers',
            ),
        ];
        yield 'one of presets' => [
            AccessRuleFixture::allow(
                'helpdesk accounts',
                [
                    AccessRuleEntry::RIGHT => [],
                    AccessRuleEntry::PRESET => ['passwordReset', 'accountStatus'],
                    AccessRuleEntry::EVERY_ENTRY => [],
                    AccessRuleEntry::SUBTREE => [self::PEOPLE],
                ],
            ),
            new StoredAccessRule(
                'helpdesk accounts',
                10,
                Effect::Allow,
                [AccessSubject::anyone()],
                new PresetScope(
                    [AccessPreset::PasswordReset, AccessPreset::AccountStatus],
                    [AccessTarget::subtree(self::PEOPLE)],
                ),
            ),
        ];
        yield 'one of an extended operation' => [
            AccessRuleFixture::allow(
                'forwarding',
                [
                    AccessRuleEntry::RIGHT => ['extended'],
                    AccessRuleEntry::EVERY_ENTRY => [],
                    AccessRuleEntry::EXTENDED_OID => [ExtendedRequest::OID_PPOLICY_STATE_FORWARD],
                ],
            ),
            new StoredAccessRule(
                'forwarding',
                10,
                Effect::Allow,
                [AccessSubject::anyone()],
                new AccessScope(
                    [AccessRight::Extended],
                    oids: [ExtendedRequest::OID_PPOLICY_STATE_FORWARD],
                ),
            ),
        ];
        yield 'one for a group that lists its members in another attribute' => [
            AccessRuleFixture::deny(
                'by unique member',
                [
                    AccessRuleEntry::IDENTITY => [],
                    AccessRuleEntry::GROUP => [self::GROUP],
                    AccessRuleEntry::MEMBER_ATTRIBUTE => ['uniqueMember'],
                ],
            ),
            new StoredAccessRule(
                'by unique member',
                10,
                Effect::Deny,
                [AccessSubject::group(
                    self::GROUP,
                    'uniqueMember',
                )],
                new AccessScope(
                    [AccessRight::Search],
                    [AccessTarget::everyEntry()],
                ),
            ),
        ];
        yield 'one of a control' => [
            AccessRuleFixture::allow(
                'subtree delete',
                [
                    AccessRuleEntry::RIGHT => ['control'],
                    AccessRuleEntry::CONTROL_OID => [Control::OID_SUBTREE_DELETE],
                ],
            ),
            new StoredAccessRule(
                'subtree delete',
                10,
                Effect::Allow,
                [AccessSubject::identity(AccessSubjectKind::Anyone)],
                new AccessScope(
                    [AccessRight::Control],
                    [AccessTarget::everyEntry()],
                    oids: [Control::OID_SUBTREE_DELETE],
                ),
            ),
        ];
    }

    /**
     * @param array<string, list<string>> $attributes
     */
    #[DataProvider('unreadableProvider')]
    public function test_a_rule_that_is_not_fully_known_is_refused(
        array $attributes,
        string $named,
    ): void {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage($named);

        AccessRuleEntry::read(AccessRuleFixture::deny(
            'a rule',
            $attributes,
        ));
    }

    /**
     * @return iterable<string, array{array<string, list<string>>, string}>
     */
    public static function unreadableProvider(): iterable
    {
        yield 'another class' => [
            ['objectClass' => ['freeDSxServerConfig']],
            AccessRuleEntry::OBJECT_CLASS,
        ];
        yield 'a second name' => [
            ['cn' => ['a rule', 'another']],
            'one name',
        ];
        yield 'an unknown attribute of the server' => [
            ['freeDSxAccessTimeOfDay' => ['night']],
            'freeDSxAccessTimeOfDay',
        ];
        yield 'a part with an option' => [
            [AccessRuleEntry::ATTRIBUTE . ';x-later' => ['mail']],
            AccessRuleEntry::ATTRIBUTE,
        ];
        yield 'no order' => [
            [AccessRuleEntry::ORDER => []],
            AccessRuleEntry::ORDER,
        ];
        yield 'an order that is no whole number' => [
            [AccessRuleEntry::ORDER => ['1.5']],
            AccessRuleEntry::ORDER,
        ];
        yield 'no effect' => [
            [AccessRuleEntry::EFFECT => []],
            AccessRuleEntry::EFFECT,
        ];
        yield 'an unknown effect' => [
            [AccessRuleEntry::EFFECT => ['audit']],
            AccessRuleEntry::EFFECT,
        ];
        yield 'an unknown right' => [
            [AccessRuleEntry::RIGHT => ['search', 'teleport']],
            AccessRuleEntry::RIGHT,
        ];
        yield 'an unknown identity' => [
            [AccessRuleEntry::IDENTITY => ['everyone']],
            AccessRuleEntry::IDENTITY,
        ];
        yield 'no one it is for' => [
            [AccessRuleEntry::IDENTITY => []],
            'who it is for',
        ];
        yield 'a member attribute without a group' => [
            [AccessRuleEntry::MEMBER_ATTRIBUTE => ['uniqueMember']],
            AccessRuleEntry::MEMBER_ATTRIBUTE,
        ];
        yield 'the OID of a control with another right' => [
            [AccessRuleEntry::CONTROL_OID => [Control::OID_SUBTREE_DELETE]],
            AccessRuleEntry::CONTROL_OID,
        ];
        yield 'the OID of an extended operation with the control right' => [
            [
                AccessRuleEntry::RIGHT => ['control'],
                AccessRuleEntry::CONTROL_OID => [Control::OID_SUBTREE_DELETE],
                AccessRuleEntry::EXTENDED_OID => ['1.2.3'],
            ],
            AccessRuleEntry::EXTENDED_OID,
        ];
        yield 'an unknown preset' => [
            [
                AccessRuleEntry::EFFECT => ['allow'],
                AccessRuleEntry::RIGHT => [],
                AccessRuleEntry::PRESET => ['passwordReset', 'teleportation'],
            ],
            AccessRuleEntry::PRESET,
        ];
        yield 'a preset beside a right' => [
            [
                AccessRuleEntry::EFFECT => ['allow'],
                AccessRuleEntry::PRESET => ['passwordReset'],
            ],
            AccessRuleEntry::RIGHT,
        ];
        yield 'a preset limited to an attribute' => [
            [
                AccessRuleEntry::EFFECT => ['allow'],
                AccessRuleEntry::RIGHT => [],
                AccessRuleEntry::PRESET => ['manageEntries'],
                AccessRuleEntry::ATTRIBUTE => ['mail'],
            ],
            AccessRuleEntry::ATTRIBUTE,
        ];
        yield 'a deny of a preset' => [
            [
                AccessRuleEntry::RIGHT => [],
                AccessRuleEntry::PRESET => ['passwordReset'],
            ],
            'only allow',
        ];
        yield 'neither a right nor a preset' => [
            [AccessRuleEntry::RIGHT => []],
            'right or preset',
        ];
        yield 'every entry turned off with no other target' => [
            [AccessRuleEntry::EVERY_ENTRY => ['FALSE']],
            'needs the entries',
        ];
    }

    public function test_a_name_in_another_language_does_not_replace_the_rules_own(): void
    {
        self::assertSame(
            'a rule',
            AccessRuleEntry::read(new Entry(
                AccessRuleFixture::dn('a rule'),
                new Attribute(
                    'cn;lang-en',
                    'another name',
                ),
                ...AccessRuleFixture::deny('a rule')->getAttributes(),
            ))->name,
        );
    }

    public function test_a_rule_named_by_another_attribute_is_refused(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('one name');

        AccessRuleEntry::read(new Entry(
            'ou=a rule,' . ConfigDn::Access->value,
            ...AccessRuleFixture::deny('a rule')->getAttributes(),
        ));
    }

    /**
     * @param array<string, list<string>> $attributes
     */
    #[DataProvider('effectProvider')]
    public function test_only_an_entry_that_says_it_allows_is_an_allow(
        array $attributes,
        bool $isAllow,
    ): void {
        self::assertSame(
            $isAllow,
            AccessRuleEntry::isAllow(AccessRuleFixture::deny(
                'a rule',
                [
                    AccessRuleEntry::RIGHT => ['teleport'],
                    ...$attributes,
                ],
            )),
        );
    }

    /**
     * @return iterable<string, array{array<string, list<string>>, bool}>
     */
    public static function effectProvider(): iterable
    {
        yield 'an allow with an unknown right' => [
            [AccessRuleEntry::EFFECT => ['allow']],
            true,
        ];
        yield 'a deny with an unknown right' => [
            [AccessRuleEntry::EFFECT => ['deny']],
            false,
        ];
        yield 'an unknown effect' => [
            [AccessRuleEntry::EFFECT => ['audit']],
            false,
        ];
        yield 'both effects' => [
            [AccessRuleEntry::EFFECT => ['allow', 'deny']],
            false,
        ];
        yield 'no effect' => [
            [AccessRuleEntry::EFFECT => []],
            false,
        ];
    }

    #[DataProvider('dnProvider')]
    public function test_only_an_entry_directly_beneath_the_access_settings_is_a_rule(
        string $dn,
        bool $isRule,
    ): void {
        self::assertSame(
            $isRule,
            AccessRuleEntry::isRule(new Dn($dn)),
        );
    }

    /**
     * @return iterable<string, array{string, bool}>
     */
    public static function dnProvider(): iterable
    {
        yield 'a rule in another case' => [
            'CN=A Rule,CN=Access,CN=Shared',
            true,
        ];
        yield 'the access settings' => [
            ConfigDn::Access->value,
            false,
        ];
        yield 'an entry beneath a rule' => [
            'cn=extra,' . AccessRuleFixture::dn('a rule'),
            false,
        ];
        yield 'an entry elsewhere' => [
            'cn=user,dc=foo,dc=bar',
            false,
        ];
    }
}
