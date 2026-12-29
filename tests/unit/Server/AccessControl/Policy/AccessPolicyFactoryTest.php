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

namespace Tests\Unit\FreeDSx\Ldap\Server\AccessControl\Policy;

use Closure;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\AccessDeniedException;
use FreeDSx\Ldap\Operation\OperationType;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Server\AccessControl\Policy\AccessPolicyFactory;
use FreeDSx\Ldap\Server\AccessControl\Policy\RuleBasedAccessControl;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeAccess;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessPreset;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessRight;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessRule;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessSubject;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessSubjectKind;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessTarget;
use FreeDSx\Ldap\Server\Config\Stored\AccessSettings;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;

use function array_values;

final class AccessPolicyFactoryTest extends TestCase
{
    private const ADMIN = 'cn=admin,dc=foo,dc=bar';

    private const HELPDESK = 'cn=helpdesk,dc=foo,dc=bar';

    private const ALICE = 'cn=alice,dc=foo,dc=bar';

    private const PROTECTION = 'built-in:administrator-entries';

    private RuleBasedAccessControl $policy;

    protected function setUp(): void
    {
        $everyone = AccessSubject::identity(AccessSubjectKind::Anyone);
        $this->policy = (new AccessPolicyFactory())->make(
            SchemaResource::Core->load(),
            new AccessSettings(
                administrators: [self::ADMIN],
                rules: [
                    AccessRule::deny(
                        'no titles',
                        1,
                        [AccessRight::Modify],
                    )
                        ->to($everyone)
                        ->on(AccessTarget::everyEntry())
                        ->forAttributes('title'),
                    AccessRule::preset(
                        'manage',
                        2,
                        [
                            AccessPreset::ManageEntries,
                            AccessPreset::PasswordReset,
                        ],
                    )
                        ->to($everyone)
                        ->on(AccessTarget::everyEntry()),
                ],
            ),
        );
    }

    /**
     * @param Closure(RuleBasedAccessControl, TokenInterface, Dn): void $write
     */
    #[DataProvider('writeProvider')]
    public function test_no_stored_rule_lets_anyone_else_change_an_administrators_entry(Closure $write): void
    {
        $helpdesk = BindToken::fromDn(self::HELPDESK);

        self::assertSame(
            [self::PROTECTION, null, null],
            [
                $this->ruleRefusing(
                    $write,
                    $helpdesk,
                    self::ADMIN,
                ),
                $this->ruleRefusing(
                    $write,
                    $helpdesk,
                    self::ALICE,
                ),
                $this->ruleRefusing(
                    $write,
                    BindToken::fromDn(self::ADMIN),
                    self::ADMIN,
                ),
            ],
        );
    }

    /**
     * @return iterable<string, array{Closure(RuleBasedAccessControl, TokenInterface, Dn): void}>
     */
    public static function writeProvider(): iterable
    {
        yield 'add' => [self::operation(OperationType::Add)];
        yield 'delete' => [self::operation(OperationType::Delete)];
        yield 'rename' => [self::operation(OperationType::ModifyDn)];
        yield 'modify' => [self::modify('description')];
        yield 'modify nothing' => [self::modify()];
        yield 'password' => [self::modify('userPassword')];
    }

    public function test_reading_an_administrators_entry_is_left_to_the_other_rules(): void
    {
        self::assertNull($this->ruleRefusing(
            self::operation(OperationType::Search),
            BindToken::fromDn(self::HELPDESK),
            self::ADMIN,
        ));
    }

    public function test_an_administrator_is_still_held_to_a_stored_deny(): void
    {
        self::assertSame(
            'no titles',
            $this->ruleRefusing(
                self::modify('title'),
                BindToken::fromDn(self::ADMIN),
                self::ADMIN,
            ),
        );
    }

    public function test_a_replica_may_still_forward_the_lock_of_an_administrator(): void
    {
        self::assertNull($this->ruleRefusing(
            static fn(
                RuleBasedAccessControl $policy,
                TokenInterface $token,
                Dn $dn,
            ) => $policy->authorizeAttribute(
                $token,
                $dn,
                'pwdAccountLockedTime',
                AttributeAccess::Modify,
            ),
            NodeFixture::token(NodeFixture::entry()),
            self::ADMIN,
        ));
    }

    /**
     * @return Closure(RuleBasedAccessControl, TokenInterface, Dn): void
     */
    private static function operation(OperationType $operation): Closure
    {
        return static fn(
            RuleBasedAccessControl $policy,
            TokenInterface $token,
            Dn $dn,
        ) => $policy->authorizeOperation(
            $operation,
            $token,
            $dn,
        );
    }

    /**
     * @return Closure(RuleBasedAccessControl, TokenInterface, Dn): void
     */
    private static function modify(string ...$attributes): Closure
    {
        return static fn(
            RuleBasedAccessControl $policy,
            TokenInterface $token,
            Dn $dn,
        ) => $policy->authorizeModify(
            $token,
            $dn,
            array_values($attributes),
        );
    }

    /**
     * @param Closure(RuleBasedAccessControl, TokenInterface, Dn): void $write
     */
    private function ruleRefusing(
        Closure $write,
        TokenInterface $token,
        string $dn,
    ): ?string {
        try {
            $write(
                $this->policy,
                $token,
                new Dn($dn),
            );
        } catch (AccessDeniedException $e) {
            return AccessDeniedException::ruleBehind($e);
        }

        return null;
    }
}
