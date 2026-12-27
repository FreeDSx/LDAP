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

namespace Tests\Unit\FreeDSx\Ldap\Server\Config\Stored\Access;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Operation\Request\ExtendedRequest;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessPreset;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessRight;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessRule;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessSubject;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessTarget;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

use function ksort;

final class AccessRuleTest extends TestCase
{
    private const HELPDESK = 'cn=helpdesk,ou=groups,dc=foo,dc=bar';

    private const PEOPLE = 'ou=people,dc=foo,dc=bar';

    private const OBJECT_CLASSES = [
        'top',
        'freeDSxServerConfig',
        'freeDSxAccessRule',
    ];

    /**
     * @param array<string, list<string>> $expected
     */
    #[DataProvider('entryProvider')]
    public function test_it_is_the_entry_to_add_to_the_directory(
        AccessRule $subject,
        array $expected,
    ): void {
        $attributes = $subject->toEntry()->toArray();
        ksort($expected);
        ksort($attributes);

        self::assertSame(
            $expected,
            $attributes,
        );
    }

    /**
     * @return iterable<string, array{AccessRule, array<string, list<string>>}>
     */
    public static function entryProvider(): iterable
    {
        yield 'rights' => [
            AccessRule::allow(
                'phones',
                order: 10,
                rights: [AccessRight::Modify, AccessRight::Read],
            )
                ->to(AccessSubject::group(self::HELPDESK))
                ->to(AccessSubject::administrators())
                ->on(AccessTarget::subtree(self::PEOPLE))
                ->on(AccessTarget::entry('cn=alice,dc=foo,dc=bar'))
                ->forAttributes('telephoneNumber')
                ->forAttributes('mobile')
                ->describedAs('The help desk keeps the phone numbers'),
            [
                'objectClass' => self::OBJECT_CLASSES,
                'cn' => ['phones'],
                'description' => ['The help desk keeps the phone numbers'],
                'freeDSxRuleOrder' => ['10'],
                'freeDSxRuleEffect' => ['allow'],
                'freeDSxSubjectIdentity' => ['administrators'],
                'freeDSxSubjectGroup' => [self::HELPDESK],
                'freeDSxSubjectMemberAttribute' => ['member'],
                'freeDSxAccessRight' => ['modify', 'read'],
                'freeDSxAccessEntry' => ['cn=alice,dc=foo,dc=bar'],
                'freeDSxAccessSubtree' => [self::PEOPLE],
                'freeDSxAccessAttribute' => ['telephoneNumber', 'mobile'],
            ],
        ];
        yield 'a preset' => [
            AccessRule::preset(
                'resets',
                order: 20,
                presets: [AccessPreset::PasswordReset],
            )
                ->to(AccessSubject::authenticated())
                ->on(AccessTarget::subtree(self::PEOPLE)),
            [
                'objectClass' => self::OBJECT_CLASSES,
                'cn' => ['resets'],
                'freeDSxRuleOrder' => ['20'],
                'freeDSxRuleEffect' => ['allow'],
                'freeDSxSubjectIdentity' => ['authenticated'],
                'freeDSxAccessPreset' => ['passwordReset'],
                'freeDSxAccessSubtree' => [self::PEOPLE],
            ],
        ];
        yield 'a control' => [
            AccessRule::deny(
                'no tree deletes',
                order: 0,
                rights: [AccessRight::Control],
            )
                ->to(AccessSubject::anyone())
                ->on(AccessTarget::everyEntry())
                ->forOids(Control::OID_SUBTREE_DELETE),
            [
                'objectClass' => self::OBJECT_CLASSES,
                'cn' => ['no tree deletes'],
                'freeDSxRuleOrder' => ['0'],
                'freeDSxRuleEffect' => ['deny'],
                'freeDSxSubjectIdentity' => ['anyone'],
                'freeDSxAccessRight' => ['control'],
                'freeDSxAccessEveryEntry' => ['TRUE'],
                'freeDSxAccessControlOid' => [Control::OID_SUBTREE_DELETE],
            ],
        ];
        yield 'an extended operation given twice' => [
            AccessRule::allow(
                'state',
                order: 0,
                rights: [AccessRight::Extended, AccessRight::Extended],
            )
                ->to(AccessSubject::authenticated())
                ->forOids(ExtendedRequest::OID_PPOLICY_STATE_FORWARD),
            [
                'objectClass' => self::OBJECT_CLASSES,
                'cn' => ['state'],
                'freeDSxRuleOrder' => ['0'],
                'freeDSxRuleEffect' => ['allow'],
                'freeDSxSubjectIdentity' => ['authenticated'],
                'freeDSxAccessRight' => ['extended'],
                'freeDSxAccessExtendedOid' => [ExtendedRequest::OID_PPOLICY_STATE_FORWARD],
            ],
        ];
        yield 'values that differ only in how they are written' => [
            AccessRule::allow(
                'mail',
                order: 0,
                rights: [AccessRight::Read],
            )
                ->to(AccessSubject::user('cn=alice,dc=foo,dc=bar'))
                ->to(AccessSubject::user('CN=Alice, DC=foo, DC=bar'))
                ->on(AccessTarget::subtree(self::PEOPLE))
                ->on(AccessTarget::subtree('OU=People,DC=foo,DC=bar'))
                ->forAttributes('mail')
                ->forAttributes('Mail'),
            [
                'objectClass' => self::OBJECT_CLASSES,
                'cn' => ['mail'],
                'freeDSxRuleOrder' => ['0'],
                'freeDSxRuleEffect' => ['allow'],
                'freeDSxSubjectUser' => ['cn=alice,dc=foo,dc=bar'],
                'freeDSxAccessRight' => ['read'],
                'freeDSxAccessSubtree' => [self::PEOPLE],
                'freeDSxAccessAttribute' => ['mail'],
            ],
        ];
    }

    public function test_adding_a_part_leaves_the_rule_it_started_from_alone(): void
    {
        $subject = self::resets()->describedAs('The first');

        $subject
            ->to(AccessSubject::administrators())
            ->on(AccessTarget::everyEntry())
            ->describedAs('Another');

        self::assertEquals(
            self::resets()->describedAs('The first'),
            $subject,
        );
    }

    #[DataProvider('unusableProvider')]
    public function test_a_rule_the_server_could_not_hold_to_has_no_entry(AccessRule $subject): void
    {
        $this->expectException(InvalidArgumentException::class);

        $subject->toEntry();
    }

    /**
     * @return iterable<string, array{AccessRule}>
     */
    public static function unusableProvider(): iterable
    {
        yield 'for no one' => [
            AccessRule::preset(
                'resets',
                order: 10,
                presets: [AccessPreset::PasswordReset],
            )->on(AccessTarget::everyEntry()),
        ];
        yield 'a preset on no entries' => [
            AccessRule::preset(
                'resets',
                order: 10,
                presets: [AccessPreset::PasswordReset],
            )->to(AccessSubject::authenticated()),
        ];
        yield 'no preset' => [
            AccessRule::preset(
                'nothing',
                order: 10,
                presets: [],
            )
                ->to(AccessSubject::authenticated())
                ->on(AccessTarget::everyEntry()),
        ];
        yield 'a preset limited to an attribute' => [self::resets()->forAttributes('mail')];
        yield 'a preset limited to a control' => [self::resets()->forOids(Control::OID_SUBTREE_DELETE)];
        yield 'the password policy state in one subtree' => [
            AccessRule::preset(
                'state',
                order: 10,
                presets: [AccessPreset::PasswordPolicyStateAccess],
            )
                ->to(AccessSubject::authenticated())
                ->on(AccessTarget::subtree(self::PEOPLE)),
        ];
        yield 'an empty description' => [self::resets()->describedAs('')];
        yield 'a description that is not UTF-8' => [self::resets()->describedAs("caf\xE9")];
        yield 'a name that is not UTF-8' => [
            AccessRule::preset(
                "caf\xE9",
                order: 10,
                presets: [AccessPreset::PasswordReset],
            )
                ->to(AccessSubject::authenticated())
                ->on(AccessTarget::everyEntry()),
        ];
    }

    public function test_an_unusable_rule_is_named_by_what_refuses_it(): void
    {
        $this->expectExceptionMessage('The access rule "resets" cannot be used');

        self::resets()
            ->forAttributes('mail')
            ->toEntry();
    }

    private static function resets(): AccessRule
    {
        return AccessRule::preset(
            'resets',
            order: 10,
            presets: [AccessPreset::PasswordReset],
        )
            ->to(AccessSubject::authenticated())
            ->on(AccessTarget::subtree(self::PEOPLE));
    }
}
