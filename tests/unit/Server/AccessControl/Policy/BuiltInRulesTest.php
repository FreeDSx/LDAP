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

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\AccessDeniedException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\OperationType;
use FreeDSx\Ldap\Operation\Request\ExtendedRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\Definition\AttributeType;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Server\AccessControl\Policy\AccessPolicyFactory;
use FreeDSx\Ldap\Server\AccessControl\Policy\BuiltInRules;
use FreeDSx\Ldap\Server\AccessControl\Policy\RuleBasedAccessControl;
use FreeDSx\Ldap\Server\AccessControl\Rule\AclRuleInterface;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeAccess;
use FreeDSx\Ldap\Server\AccessControl\Rule\OperationRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\RelocationAccess;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\AccessControl\Subject\SubjectMatcherInterface;
use FreeDSx\Ldap\Server\AccessControl\Target\Target;
use FreeDSx\Ldap\Server\Config\SchemaConfig;
use FreeDSx\Ldap\Server\Config\Stored\AccessSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeRole;
use FreeDSx\Ldap\Server\GeneratedEntry;
use FreeDSx\Ldap\Server\Token\AnonToken;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;

final class BuiltInRulesTest extends TestCase
{
    private const USER_DN = 'cn=user,dc=foo,dc=bar';

    private const OTHER_DN = 'cn=other,dc=foo,dc=bar';

    private const ADMIN_DN = 'cn=admin,dc=foo,dc=bar';

    private Schema $schema;

    private RuleBasedAccessControl $subject;

    protected function setUp(): void
    {
        $this->schema = (new SchemaConfig())->resolve();
        $this->subject = $this->policy(new AccessSettings([self::ADMIN_DN]));
    }

    public function test_an_identity_may_change_its_own_password(): void
    {
        $this->subject->authorizeModify(
            $this->user(),
            new Dn(self::USER_DN),
            ['userPassword'],
        );
        $this->subject->authorizeAttribute(
            $this->user(),
            new Dn(self::USER_DN),
            'userPassword',
            AttributeAccess::Write,
        );

        $this->addToAssertionCount(1);
    }

    public function test_an_identity_may_change_its_own_password_named_with_an_option(): void
    {
        $this->subject->authorizeModify(
            $this->user(),
            new Dn(self::USER_DN),
            ['userPassword;x-tagged'],
        );

        $this->addToAssertionCount(1);
    }

    public function test_an_administrator_may_change_any_password(): void
    {
        $this->subject->authorizeModify(
            $this->admin(),
            new Dn(self::OTHER_DN),
            ['userPassword'],
        );
        $this->subject->authorizeAttribute(
            $this->admin(),
            new Dn(self::OTHER_DN),
            'userPassword',
            AttributeAccess::Write,
        );

        $this->addToAssertionCount(1);
    }

    public function test_an_identity_may_not_modify_the_password_of_another(): void
    {
        $this->expectRefusal();

        $this->subject->authorizeModify(
            $this->user(),
            new Dn(self::OTHER_DN),
            ['userPassword'],
        );
    }

    public function test_an_identity_may_not_write_the_password_of_another(): void
    {
        $this->expectRefusal();

        $this->subject->authorizeAttribute(
            $this->user(),
            new Dn(self::OTHER_DN),
            'userPassword',
            AttributeAccess::Write,
        );
    }

    public function test_an_identity_may_modify_nothing_else_on_its_own_entry(): void
    {
        $this->expectRefusal();

        $this->subject->authorizeModify(
            $this->user(),
            new Dn(self::USER_DN),
            ['displayName'],
        );
    }

    public function test_an_identity_may_write_no_personal_attribute_of_its_own(): void
    {
        $this->expectRefusal();

        $this->subject->authorizeAttribute(
            $this->user(),
            new Dn(self::USER_DN),
            'displayName',
            AttributeAccess::Write,
        );
    }

    public function test_a_modify_changing_nothing_is_refused_on_ones_own_entry(): void
    {
        $this->expectRefusal();

        $this->subject->authorizeModify(
            $this->user(),
            new Dn(self::USER_DN),
            [],
        );
    }

    public function test_an_identity_may_not_modify_another_entry(): void
    {
        $this->expectRefusal();

        $this->subject->authorizeOperation(
            OperationType::Modify,
            $this->user(),
            new Dn(self::OTHER_DN),
        );
    }

    public function test_an_identity_may_not_add_itself_to_a_group(): void
    {
        $this->expectRefusal();

        $this->subject->authorizeAttribute(
            $this->user(),
            new Dn('cn=admins,dc=foo,dc=bar'),
            'member',
            AttributeAccess::Write,
        );
    }

    #[DataProvider('accountControlAttributeProvider')]
    public function test_an_administrator_may_write_what_controls_the_login_of_an_account(string $attribute): void
    {
        $this->subject->authorizeAttribute(
            $this->admin(),
            new Dn(self::OTHER_DN),
            $attribute,
            AttributeAccess::Write,
        );

        $this->addToAssertionCount(1);
    }

    #[DataProvider('accountControlAttributeProvider')]
    public function test_an_identity_may_not_write_what_controls_its_own_login(string $attribute): void
    {
        $this->expectRefusal();

        $this->subject->authorizeAttribute(
            $this->user(),
            new Dn(self::USER_DN),
            $attribute,
            AttributeAccess::Write,
        );
    }

    /**
     * @return array<string, array{string}>
     */
    public static function accountControlAttributeProvider(): array
    {
        return [
            'the account lock' => [PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME],
            'the assigned policy' => [PasswordPolicyOid::NAME_FREEDSX_PASSWORD_POLICY],
            'the certificate fingerprint' => [AttributeTypeOid::NAME_FREEDSX_CERTIFICATE_FINGERPRINT],
        ];
    }

    #[DataProvider('passwordReadProvider')]
    public function test_no_one_may_read_a_password_value(
        TokenInterface $reader,
        string $dn,
        string $attribute,
    ): void {
        self::assertSame(
            [false, true],
            [
                $this->subject->isAttributeReadable(
                    $reader,
                    new Dn($dn),
                    $attribute,
                ),
                $this->subject->isAttributeReadable(
                    $reader,
                    new Dn($dn),
                    'cn',
                ),
            ],
        );
    }

    /**
     * @return iterable<string, array{TokenInterface, string, string}>
     */
    public static function passwordReadProvider(): iterable
    {
        $user = BindToken::fromDn(self::USER_DN);

        foreach (['userpassword', 'pwdhistory'] as $attribute) {
            yield "$attribute of another" => [
                $user,
                self::OTHER_DN,
                $attribute,
            ];
            yield "$attribute of its own" => [
                $user,
                self::USER_DN,
                $attribute,
            ];
            yield "$attribute as an administrator" => [
                BindToken::fromDn(self::ADMIN_DN),
                self::OTHER_DN,
                $attribute,
            ];
            yield "$attribute as a registered replica" => [
                NodeFixture::token(NodeFixture::entry()),
                self::OTHER_DN,
                $attribute,
            ];
            yield "$attribute as a read-write node" => [
                self::readWriteNode(),
                self::OTHER_DN,
                $attribute,
            ];
        }
    }

    /**
     * @param array<string, list<string>> $extensions
     */
    #[DataProvider('markProvider')]
    public function test_no_one_may_read_or_filter_on_an_attribute_a_schema_marks_secret(
        array $extensions,
        bool $isAllowed,
    ): void {
        $schema = (new Schema())->addAttributeType(new AttributeType(
            '1.3.6.1.4.1.99999.20.6',
            ['acmePin'],
            extensions: $extensions,
        ));
        $subject = (new AccessPolicyFactory())->make(
            $schema,
            new AccessSettings([self::ADMIN_DN]),
        );

        self::assertSame(
            [$isAllowed, $isAllowed],
            [
                $subject->isAttributeReadable(
                    $this->admin(),
                    new Dn(self::OTHER_DN),
                    'acmepin',
                ),
                $subject->mayFilterOnAttribute(
                    $this->admin(),
                    'acmePin',
                ),
            ],
        );
    }

    /**
     * @return iterable<string, array{array<string, list<string>>, bool}>
     */
    public static function markProvider(): iterable
    {
        yield 'secret' => [
            [AttributeType::EXTENSION_SECRET => [AttributeType::EXTENSION_ENABLED_VALUE]],
            false,
        ];
        yield 'not marked' => [
            [],
            true,
        ];
    }

    #[DataProvider('passwordPolicyStateAttributeProvider')]
    public function test_only_an_administrator_may_read_the_password_policy_state(string $attribute): void
    {
        self::assertSame(
            [true, false, false],
            [
                $this->subject->hasConfidentialAccess(
                    $this->admin(),
                    $attribute,
                ),
                $this->subject->hasConfidentialAccess(
                    $this->user(),
                    $attribute,
                ),
                $this->subject->hasConfidentialAccess(
                    $this->replica(),
                    $attribute,
                ),
            ],
        );
    }

    #[DataProvider('passwordPolicyStateAttributeProvider')]
    public function test_no_one_may_read_the_password_policy_state_while_no_administrator_is_stored(
        string $attribute,
    ): void {
        self::assertFalse($this->policy(new AccessSettings())->hasConfidentialAccess(
            $this->admin(),
            $attribute,
        ));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function passwordPolicyStateAttributeProvider(): iterable
    {
        foreach (PasswordPolicyOid::STATE_ATTRIBUTES as $attribute) {
            yield $attribute => [$attribute];
        }
    }

    public function test_an_administrator_has_no_confidential_access_to_a_password(): void
    {
        self::assertFalse($this->subject->hasConfidentialAccess(
            $this->admin(),
            'userPassword',
        ));
    }

    #[DataProvider('readableEntryProvider')]
    public function test_an_authenticated_identity_may_search_and_compare_any_entry(string $dn): void
    {
        $this->subject->authorizeOperation(
            OperationType::Search,
            $this->user(),
            new Dn($dn),
        );
        $this->subject->authorizeOperation(
            OperationType::Compare,
            $this->user(),
            new Dn($dn),
        );

        $this->addToAssertionCount(1);
    }

    #[DataProvider('readableEntryProvider')]
    public function test_an_anonymous_client_may_not_search(string $dn): void
    {
        $this->expectRefusal();

        $this->subject->authorizeOperation(
            OperationType::Search,
            new AnonToken(),
            new Dn($dn),
        );
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function readableEntryProvider(): iterable
    {
        yield 'an entry' => [self::OTHER_DN];
        yield 'the subschema' => [GeneratedEntry::Subschema->value];
    }

    public function test_an_administrator_may_search_the_monitor_entry(): void
    {
        $this->subject->authorizeOperation(
            OperationType::Search,
            $this->admin(),
            GeneratedEntry::Monitor->dn(),
        );

        $this->addToAssertionCount(1);
    }

    #[DataProvider('nonAdministratorProvider')]
    public function test_no_one_else_may_search_the_monitor_entry(TokenInterface $token): void
    {
        $this->expectRefusal();

        $this->subject->authorizeOperation(
            OperationType::Search,
            $token,
            GeneratedEntry::Monitor->dn(),
        );
    }

    /**
     * @return iterable<string, array{TokenInterface}>
     */
    public static function nonAdministratorProvider(): iterable
    {
        yield 'an ordinary identity' => [BindToken::fromDn(self::USER_DN)];
        yield 'a registered replica' => [NodeFixture::token(NodeFixture::entry())];
    }

    public function test_only_an_administrator_may_use_a_privileged_extended_operation(): void
    {
        $this->subject->authorizeExtendedOperation(
            $this->admin(),
            '1.3.6.1.4.1.1.1',
        );

        $this->expectRefusal();

        $this->subject->authorizeExtendedOperation(
            $this->user(),
            '1.3.6.1.4.1.1.1',
        );
    }

    public function test_only_an_administrator_may_move_an_entry_out_of_a_container(): void
    {
        $container = new Dn('ou=people,dc=foo,dc=bar');
        $this->subject->authorizeRelocation(
            $this->admin(),
            $container,
            RelocationAccess::Out,
        );

        $this->expectRefusal();

        $this->subject->authorizeRelocation(
            $this->user(),
            $container,
            RelocationAccess::Out,
        );
    }

    public function test_a_registered_replica_may_search_sync_and_forward(): void
    {
        $this->subject->authorizeOperation(
            OperationType::Search,
            $this->replica(),
            new Dn(self::USER_DN),
        );
        $this->subject->authorizeControl(
            $this->replica(),
            new Dn('dc=foo,dc=bar'),
            Control::OID_SYNC_REQUEST,
        );
        $this->subject->authorizeExtendedOperation(
            $this->replica(),
            ExtendedRequest::OID_PPOLICY_STATE_FORWARD,
        );

        $this->addToAssertionCount(1);
    }

    #[DataProvider('forwardedAttributeProvider')]
    public function test_a_registered_replica_may_write_the_state_it_forwards(string $attribute): void
    {
        $this->subject->authorizeAttribute(
            $this->replica(),
            new Dn(self::USER_DN),
            $attribute,
            AttributeAccess::Write,
        );

        $this->addToAssertionCount(1);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function forwardedAttributeProvider(): iterable
    {
        yield 'a failed bind' => [PasswordPolicyOid::NAME_PWD_FAILURE_TIME];
        yield 'a lock' => [PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME];
        yield 'the last success' => [PasswordPolicyOid::NAME_PWD_LAST_SUCCESS];
        yield 'a grace login' => [PasswordPolicyOid::NAME_PWD_GRACE_USE_TIME];
    }

    public function test_a_registered_replica_may_not_write_a_password(): void
    {
        $this->expectRefusal();

        $this->subject->authorizeAttribute(
            $this->replica(),
            new Dn(self::USER_DN),
            'userPassword',
            AttributeAccess::Write,
        );
    }

    #[DataProvider('replicaSearchProvider')]
    public function test_only_a_rule_naming_nodes_hides_an_entry_from_a_registered_replica(
        SubjectMatcherInterface $denied,
        bool $isVisible,
    ): void {
        $subject = new RuleBasedAccessControl(BuiltInRules::all($this->schema)->prepend(OperationRule::deny(
            $denied,
            Target::any(),
            OperationType::Search,
        )));
        $entry = new Entry(self::USER_DN);

        self::assertSame(
            [$isVisible, $isVisible],
            [
                $subject->isEntryVisible(
                    $this->replica(),
                    $entry,
                ),
                $subject->readScope($this->replica())->isEntryVisible($entry),
            ],
        );
    }

    /**
     * @return iterable<string, array{SubjectMatcherInterface, bool}>
     */
    public static function replicaSearchProvider(): iterable
    {
        yield 'hidden from anyone' => [
            Subject::anyone(),
            true,
        ];
        yield 'hidden from a group that cannot be read' => [
            Subject::group('cn=staff,dc=foo,dc=bar'),
            true,
        ];
        yield 'hidden from replicas' => [
            Subject::replicaNodes(),
            false,
        ];
        yield 'hidden from that node' => [
            Subject::node('edge1'),
            false,
        ];
    }

    #[DataProvider('nonReplicaProvider')]
    public function test_no_one_but_an_administrator_or_a_registered_replica_may_sync(TokenInterface $token): void
    {
        self::assertFalse($this->subject->mayUseControl(
            $token,
            Control::OID_SYNC_REQUEST,
        ));
    }

    /**
     * @return iterable<string, array{TokenInterface}>
     */
    public static function nonReplicaProvider(): iterable
    {
        yield 'an ordinary identity' => [BindToken::fromDn(self::USER_DN)];
        yield 'a read-write node' => [self::readWriteNode()];
    }

    public function test_every_rule_is_named_as_built_in(): void
    {
        $rules = BuiltInRules::all($this->schema);
        $names = array_map(
            static fn(AclRuleInterface $rule): ?string => $rule->getName(),
            [
                ...$rules->getOperationRules(),
                ...$rules->getAttributeRules(),
                ...$rules->getControlRules(),
                ...$rules->getExtendedOperationRules(),
                ...$rules->getConfidentialAccessRules(),
                ...$rules->getRelocationRules(),
                ...$rules->getFilterAccessRules(),
            ],
        );
        $distinct = array_values(array_unique($names));
        sort($distinct);

        self::assertSame(
            [
                'built-in:administrators',
                'built-in:authenticated-reads',
                'built-in:credential-protection',
                'built-in:monitor-access',
                'built-in:replicas',
                'built-in:self-password',
            ],
            $distinct,
        );
    }

    #[DataProvider('refusalProvider')]
    public function test_a_refusal_names_its_rule(
        string $attribute,
        string $dn,
        string $rule,
    ): void {
        try {
            $this->subject->authorizeAttribute(
                $this->user(),
                new Dn($dn),
                $attribute,
                AttributeAccess::Write,
            );
            self::fail('The write should have been refused.');
        } catch (OperationException $e) {
            self::assertSame(
                $rule,
                AccessDeniedException::ruleBehind($e),
            );
        }
    }

    /**
     * @return iterable<string, array{string, string, string}>
     */
    public static function refusalProvider(): iterable
    {
        yield 'the password of another' => [
            'userPassword',
            self::OTHER_DN,
            'built-in:credential-protection',
        ];
        yield 'an attribute of its own no rule grants' => [
            'title',
            self::USER_DN,
            'built-in:no-rule',
        ];
    }

    private function policy(AccessSettings $access): RuleBasedAccessControl
    {
        return (new AccessPolicyFactory())->make(
            $this->schema,
            $access,
        );
    }

    private function expectRefusal(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);
    }

    private function user(): TokenInterface
    {
        return BindToken::fromDn(self::USER_DN);
    }

    private function admin(): TokenInterface
    {
        return BindToken::fromDn(self::ADMIN_DN);
    }

    private function replica(): TokenInterface
    {
        return NodeFixture::token(NodeFixture::entry());
    }

    private static function readWriteNode(): TokenInterface
    {
        return NodeFixture::token(NodeFixture::entry(
            'main1',
            NodeRole::ReadWrite,
        ));
    }
}
