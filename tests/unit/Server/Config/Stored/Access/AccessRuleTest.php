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

use Closure;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Operation\Request\ExtendedRequest;
use FreeDSx\Ldap\Server\AccessControl\Rule\Effect;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessRight;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessRule;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessScope;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessSubject;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessSubjectKind;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessTarget;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class AccessRuleTest extends TestCase
{
    private AccessScope $deletes;

    private AccessSubject $self;

    protected function setUp(): void
    {
        $this->deletes = new AccessScope(
            [AccessRight::Delete],
            [AccessTarget::everyEntry()],
        );
        $this->self = AccessSubject::identity(AccessSubjectKind::Self);
    }

    public function test_a_rule_for_no_one_is_refused(): void
    {
        $this->expectException(InvalidArgumentException::class);

        new AccessRule(
            'staff',
            10,
            Effect::Deny,
            [],
            $this->deletes,
        );
    }

    public function test_a_name_the_server_gives_its_own_rules_is_refused(): void
    {
        $this->expectException(InvalidArgumentException::class);

        new AccessRule(
            'Built-In:administrators',
            10,
            Effect::Deny,
            [$this->self],
            $this->deletes,
        );
    }

    #[DataProvider('neverAppliesProvider')]
    public function test_a_rule_that_could_never_apply_is_refused(
        Effect $effect,
        AccessSubjectKind $who,
        AccessScope $scope,
    ): void {
        $this->expectException(InvalidArgumentException::class);

        new AccessRule(
            'a rule',
            10,
            $effect,
            [AccessSubject::identity($who)],
            $scope,
        );
    }

    /**
     * @return iterable<string, array{Effect, AccessSubjectKind, AccessScope}>
     */
    public static function neverAppliesProvider(): iterable
    {
        $entry = [AccessTarget::entry('cn=alice,dc=foo,dc=bar')];

        yield 'self with no entry it could be' => [
            Effect::Allow,
            AccessSubjectKind::Self,
            new AccessScope(
                [AccessRight::Filter],
                attributes: ['mail'],
            ),
        ];
        yield 'self adding' => [
            Effect::Deny,
            AccessSubjectKind::Self,
            new AccessScope(
                [AccessRight::Add],
                [AccessTarget::everyEntry()],
                ['mail'],
            ),
        ];
        yield 'self moving in' => [
            Effect::Deny,
            AccessSubjectKind::Self,
            new AccessScope(
                [AccessRight::MoveIn],
                [AccessTarget::everyEntry()],
            ),
        ];
        yield 'self allowed to rename' => [
            Effect::Allow,
            AccessSubjectKind::Self,
            new AccessScope(
                [AccessRight::Rename],
                [AccessTarget::everyEntry()],
            ),
        ];
        yield 'anonymous allowed an extended operation' => [
            Effect::Allow,
            AccessSubjectKind::Anonymous,
            new AccessScope(
                [AccessRight::Extended],
                oids: [ExtendedRequest::OID_PPOLICY_STATE_FORWARD],
            ),
        ];
        yield 'anonymous allowed confidential attributes' => [
            Effect::Allow,
            AccessSubjectKind::Anonymous,
            new AccessScope(
                [AccessRight::ReadConfidential],
                attributes: ['userPassword'],
            ),
        ];

        foreach ([AccessRight::Rename, AccessRight::MoveIn, AccessRight::MoveOut] as $right) {
            yield 'an allow of ' . $right->value . ' on one entry' => [
                Effect::Allow,
                AccessSubjectKind::Authenticated,
                new AccessScope(
                    [$right],
                    $entry,
                ),
            ];
        }
    }

    public function test_a_deny_of_renaming_one_entry_is_accepted(): void
    {
        $subject = new AccessRule(
            'keep the name',
            10,
            Effect::Deny,
            [$this->self],
            new AccessScope(
                [AccessRight::Rename],
                [AccessTarget::entry('cn=alice,dc=foo,dc=bar')],
            ),
        );

        self::assertSame(
            [AccessRight::Rename],
            $subject->scope->rights,
        );
    }

    /**
     * @param Closure(string): object $make
     */
    #[DataProvider('dnPartProvider')]
    public function test_a_part_naming_no_entry_of_the_directory_is_refused(
        Closure $make,
        string $dn,
    ): void {
        $this->expectException(InvalidArgumentException::class);

        $make($dn);
    }

    /**
     * @return iterable<string, array{Closure(string): object, string}>
     */
    public static function dnPartProvider(): iterable
    {
        $parts = [
            'a user' => AccessSubject::user(...),
            'a subtree of users' => AccessSubject::userSubtree(...),
            'a group' => static fn(string $dn): AccessSubject => AccessSubject::group($dn),
            'an entry' => AccessTarget::entry(...),
            'a subtree' => AccessTarget::subtree(...),
        ];
        $refused = [
            'not a DN' => 'staff',
            'the root' => '',
            'within cn=config' => 'cn=manager,cn=config',
            'within cn=shared' => 'cn=access,cn=shared',
        ];

        foreach ($parts as $part => $make) {
            foreach ($refused as $why => $dn) {
                yield $part . ' ' . $why => [
                    $make,
                    $dn,
                ];
            }
        }
    }

    public function test_a_member_attribute_with_an_option_is_refused(): void
    {
        $this->expectException(InvalidArgumentException::class);

        AccessSubject::group(
            'cn=staff,dc=foo,dc=bar',
            'member;x-old',
        );
    }

    public function test_an_invalid_node_id_is_refused(): void
    {
        $this->expectException(InvalidArgumentException::class);

        AccessSubject::node('not a node');
    }
}
