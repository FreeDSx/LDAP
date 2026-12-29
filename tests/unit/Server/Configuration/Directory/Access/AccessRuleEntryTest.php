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
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Operation\Request\ExtendedRequest;
use FreeDSx\Ldap\Server\AccessControl\Rule\Effect;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessPreset;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessRight;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessScope;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessTarget;
use FreeDSx\Ldap\Server\Config\Stored\Access\PresetScope;
use FreeDSx\Ldap\Server\Config\Stored\Access\StoredAccessRule;
use FreeDSx\Ldap\Server\Config\Stored\Rule\RuleSubject;
use FreeDSx\Ldap\Server\Config\Stored\Rule\RuleSubjectKind;
use FreeDSx\Ldap\Server\Configuration\Directory\Access\AccessRuleEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\StoredRule\RuleAttributes;
use FreeDSx\Ldap\Server\Configuration\Directory\StoredRule\RuleSubjectAttributes;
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
                [RuleSubject::identity(RuleSubjectKind::Anyone)],
                new AccessScope(
                    [AccessRight::Search],
                    [AccessTarget::everyEntry()],
                ),
            ),
        ];
        yield 'an allow with every kind of target' => [
            AccessRuleFixture::allow(
                'phones',
                [
                    'description' => ['The help desk keeps the phone numbers'],
                    RuleAttributes::ORDER => ['0'],
                    AccessRuleEntry::RIGHT => ['modify', 'read'],
                    RuleSubjectAttributes::IDENTITY => ['administrators'],
                    RuleSubjectAttributes::GROUP => [self::GROUP],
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
                    RuleSubject::identity(RuleSubjectKind::Administrators),
                    RuleSubject::group(self::GROUP),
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
                [RuleSubject::anyone()],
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
                [RuleSubject::anyone()],
                new AccessScope(
                    [AccessRight::Extended],
                    oids: [ExtendedRequest::OID_PPOLICY_STATE_FORWARD],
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
                [RuleSubject::identity(RuleSubjectKind::Anyone)],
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
        yield 'an unknown attribute of the server' => [
            ['freeDSxAccessTimeOfDay' => ['night']],
            'freeDSxAccessTimeOfDay',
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
        yield 'no one it is for' => [
            [RuleSubjectAttributes::IDENTITY => []],
            'who it is for',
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
