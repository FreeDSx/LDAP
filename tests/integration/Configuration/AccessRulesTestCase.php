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

namespace Tests\Integration\FreeDSx\Ldap\Configuration;

use Closure;
use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Controls;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\Request\PasswordModifyRequest;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Configuration\Directory\Access\AccessRuleEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\AccessSection;
use FreeDSx\Ldap\Server\Configuration\Directory\StoredRule\RuleSubjectAttributes;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\Integration\FreeDSx\Ldap\Configuration\Concern\ManagedServerTrait;
use Tests\Integration\FreeDSx\Ldap\ServerTestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\AccessRuleFixture;

use function array_fill_keys;
use function array_keys;
use function array_map;
use function array_values;

/**
 * Serves access rules the manager changes while connections are open.
 */
abstract class AccessRulesTestCase extends ServerTestCase
{
    use ManagedServerTrait;

    private const USER_DN = 'cn=user,dc=foo,dc=bar';

    private const ADMIN_DN = 'cn=admin,dc=foo,dc=bar';

    private const PEOPLE_DN = 'ou=people,dc=foo,dc=bar';

    private const ALICE_DN = 'cn=alice,ou=people,dc=foo,dc=bar';

    private const GROUP_DN = 'cn=helpdesk,dc=foo,dc=bar';

    private const ADMINS_DN = 'cn=directory admins,dc=foo,dc=bar';

    private const OPERATORS_DN = 'cn=operators,dc=foo,dc=bar';

    private const KIOSKS_DN = 'ou=kiosks,dc=foo,dc=bar';

    private const LOCK = PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME;

    private const PRIVATE_KEY = 'userPKCS12';

    public function setUp(): void
    {
        $this->setServerMode('ldap-backend-storage');

        parent::setUp();

        $this->startServer();
    }

    public function test_a_rule_added_changed_and_deleted_applies_to_a_connection_already_open(): void
    {
        $user = $this->openConnection(self::USER_DN);
        $before = self::sees(
            $user,
            self::ALICE_DN,
        );

        $this->addRule(self::hidingPeople());
        $afterAdd = self::seesAliceOnceChanged(
            $user,
            $before,
        );
        $this->asManager(static fn(LdapClient $manager) => $manager->sendAndReceive(Operations::modify(
            AccessRuleFixture::dn('hide people'),
            Change::replace(
                AccessRuleEntry::EFFECT,
                'allow',
            ),
        )));
        $afterChange = self::seesAliceOnceChanged(
            $user,
            $afterAdd,
        );
        $this->addRule(self::hidingPeople('hide them again'));
        $afterSecond = self::seesAliceOnceChanged(
            $user,
            $afterChange,
        );
        $this->asManager(
            static fn(LdapClient $manager) => $manager->delete(AccessRuleFixture::dn('hide them again')),
        );

        self::assertSame(
            [true, false, true, false, true],
            [
                $before,
                $afterAdd,
                $afterChange,
                $afterSecond,
                self::seesAliceOnceChanged(
                    $user,
                    $afterSecond,
                ),
            ],
        );
    }

    public function test_a_group_allowed_to_reset_passwords_cannot_reset_an_administrators(): void
    {
        $user = $this->openConnection(self::USER_DN);
        $before = self::resetResult(
            $user,
            self::ALICE_DN,
        );
        $this->asManager(static fn(LdapClient $manager) => $manager->create(Entry::fromArray(
            self::GROUP_DN,
            [
                'objectClass' => 'groupOfNames',
                'cn' => 'helpdesk',
                'member' => self::USER_DN,
            ],
        )));
        $this->addRule(AccessRuleFixture::allow(
            'password resets',
            [
                AccessRuleEntry::RIGHT => ['modify'],
                AccessRuleEntry::ATTRIBUTE => ['userPassword'],
                RuleSubjectAttributes::IDENTITY => [],
                RuleSubjectAttributes::GROUP => [self::GROUP_DN],
            ],
        ));

        self::assertSame(
            [
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
                ResultCode::SUCCESS,
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
            ],
            [
                $before,
                self::resultOnceChanged(
                    static fn(): int => self::resetResult(
                        $user,
                        self::ALICE_DN,
                    ),
                    $before,
                ),
                self::resetResult(
                    $user,
                    self::ADMIN_DN,
                ),
            ],
        );
    }

    public function test_presets_let_a_help_desk_manage_accounts_but_not_an_administrators(): void
    {
        $user = $this->openConnection(self::USER_DN);
        $disable = Change::replace(
            self::LOCK,
            PasswordPolicyOid::PERMANENT_LOCK_SENTINEL,
        );
        $enable = Change::reset(self::LOCK);
        $before = self::changeResult(
            $user,
            self::ALICE_DN,
            $disable,
        );
        $this->addRule(AccessRuleFixture::allow(
            'helpdesk accounts',
            [
                AccessRuleEntry::RIGHT => [],
                AccessRuleEntry::PRESET => ['passwordReset', 'accountStatus'],
                RuleSubjectAttributes::IDENTITY => [],
                RuleSubjectAttributes::USER => [self::USER_DN],
            ],
        ));

        self::assertSame(
            [
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
                ResultCode::SUCCESS,
            ],
            [
                $before,
                self::resultOnceChanged(
                    static fn(): int => self::changeResult(
                        $user,
                        self::ALICE_DN,
                        $disable,
                    ),
                    $before,
                ),
            ],
        );
        self::assertSame(
            [self::ALICE_DN],
            self::disabledPeople($user),
        );
        self::assertSame(
            [
                ResultCode::SUCCESS,
                ResultCode::SUCCESS,
                ResultCode::SUCCESS,
                ResultCode::SUCCESS,
            ],
            [
                self::changeResult(
                    $user,
                    self::ALICE_DN,
                    $enable,
                ),
                self::changeResult(
                    $user,
                    self::ALICE_DN,
                    $disable,
                ),
                self::changeResult(
                    $user,
                    self::ALICE_DN,
                    Change::replace(self::LOCK),
                ),
                self::resetResult(
                    $user,
                    self::ALICE_DN,
                ),
            ],
        );
        self::assertSame(
            [],
            self::disabledPeople($user),
        );
        self::assertSame(
            [
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
            ],
            [
                self::changeResult(
                    $user,
                    self::ADMIN_DN,
                    $disable,
                ),
                self::changeResult(
                    $user,
                    self::ADMIN_DN,
                    $enable,
                ),
                self::resetResult(
                    $user,
                    self::ADMIN_DN,
                ),
            ],
        );
    }

    public function test_a_help_desk_managing_every_entry_cannot_become_an_administrator(): void
    {
        $user = $this->openHelpDesk();
        $join = Change::add(
            'member',
            self::USER_DN,
        );
        $writes = [
            'join the administrators' => Operations::modify(
                self::ADMINS_DN,
                $join,
            ),
            'join a nested group' => Operations::modify(
                self::OPERATORS_DN,
                $join,
            ),
            'change an administrator' => Operations::modify(
                self::ALICE_DN,
                Change::replace(
                    'description',
                    'changed',
                ),
            ),
            'rename an administrator' => Operations::rename(
                self::ALICE_DN,
                'cn=renamed',
            ),
            'delete an administrator' => Operations::delete(self::ALICE_DN),
            'delete a nested group' => Operations::delete(self::OPERATORS_DN),
        ];

        self::assertSame(
            array_fill_keys(
                array_keys($writes),
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
            ),
            array_map(
                static fn(RequestInterface $write): int => self::requestResult(
                    $user,
                    $write,
                ),
                $writes,
            ),
        );
        self::assertSame(
            ResultCode::SUCCESS,
            self::changeResult(
                $this->openConnection(self::ADMIN_DN),
                self::ADMINS_DN,
                $join,
            ),
        );
    }

    /**
     * @param Closure(LdapClient, string): mixed $write
     */
    #[DataProvider('containerWriteProvider')]
    public function test_a_help_desk_managing_every_entry_can_only_change_a_container_without_an_administrator(
        Closure $write,
    ): void {
        $user = $this->openHelpDesk();

        self::assertSame(
            [
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
                ResultCode::SUCCESS,
            ],
            [
                self::resultOf(static fn() => $write(
                    $user,
                    self::PEOPLE_DN,
                )),
                self::resultOf(static fn() => $write(
                    $user,
                    self::KIOSKS_DN,
                )),
            ],
        );
    }

    /**
     * @return iterable<string, array{Closure(LdapClient, string): mixed}>
     */
    public static function containerWriteProvider(): iterable
    {
        yield 'a rename' => [
            static fn(
                LdapClient $client,
                string $container,
            ) => $client->rename(
                $container,
                'ou=renamed',
            ),
        ];
        yield 'a move' => [
            static fn(
                LdapClient $client,
                string $container,
            ) => $client->move(
                $container,
                self::USER_DN,
            ),
        ];
        yield 'a delete of the subtree' => [
            static fn(
                LdapClient $client,
                string $container,
            ) => $client->delete(
                $container,
                Controls::subtreeDelete(),
            ),
        ];
    }

    public function test_an_allow_of_every_attribute_leaves_the_protected_ones_out(): void
    {
        $user = $this->openConnection(self::USER_DN);
        $before = self::modifyResult(
            $user,
            'description',
            'changed',
        );
        $this->addRule(AccessRuleFixture::allow(
            'edit people',
            [
                AccessRuleEntry::RIGHT => ['modify'],
                AccessRuleEntry::ATTRIBUTE => ['*'],
                AccessRuleEntry::EVERY_ENTRY => [],
                AccessRuleEntry::SUBTREE => [self::PEOPLE_DN],
            ],
        ));

        self::assertSame(
            [
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
                ResultCode::SUCCESS,
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
            ],
            [
                $before,
                self::resultOnceChanged(
                    static fn(): int => self::modifyResult(
                        $user,
                        'description',
                        'changed',
                    ),
                    $before,
                ),
                self::modifyResult(
                    $user,
                    'userPassword',
                    'a-new-password',
                ),
            ],
        );
    }

    public function test_a_private_key_is_revealed_only_on_the_entries_a_rule_names_it_for(): void
    {
        foreach ([self::USER_DN, self::ALICE_DN] as $dn) {
            $this->asManager(static fn(LdapClient $manager) => $manager->sendAndReceive(Operations::modify(
                $dn,
                Change::replace(
                    self::PRIVATE_KEY,
                    'a-key',
                ),
            )));
        }
        $user = $this->openConnection(self::USER_DN);
        $before = self::privateKeysShown($user);

        $this->addRule(AccessRuleFixture::allow(
            'private keys',
            [
                AccessRuleEntry::RIGHT => ['readConfidential'],
                AccessRuleEntry::ATTRIBUTE => [self::PRIVATE_KEY],
                AccessRuleEntry::EVERY_ENTRY => [],
            ],
        ));
        $this->addRule(AccessRuleFixture::allow(
            'read everything',
            [
                AccessRuleEntry::RIGHT => ['read'],
                AccessRuleEntry::ATTRIBUTE => ['*'],
            ],
        ));
        $this->addRule(AccessRuleFixture::allow(
            'own private key',
            [
                AccessRuleEntry::RIGHT => ['read'],
                AccessRuleEntry::ATTRIBUTE => [self::PRIVATE_KEY],
                RuleSubjectAttributes::IDENTITY => ['self'],
            ],
        ));

        self::assertSame(
            [
                [],
                [self::USER_DN],
            ],
            [
                $before,
                self::resultOnceChanged(
                    static fn(): array => self::privateKeysShown($user),
                    $before,
                ),
            ],
        );
        self::assertCount(
            1,
            $user->search(
                Operations::search(Filters::not(Filters::present(self::PRIVATE_KEY)))
                    ->base(self::ALICE_DN)
                    ->useBaseScope(),
            ),
        );
        self::assertTrue($user->compare(
            self::USER_DN,
            self::PRIVATE_KEY,
            'a-key',
        ));
    }

    /**
     * @param array<string, list<string>> $attributes
     */
    #[DataProvider('unusableRuleProvider')]
    public function test_a_rule_the_server_could_not_hold_to_is_refused(array $attributes): void
    {
        $refusedCode = self::resultOf(fn() => $this->addRule(AccessRuleFixture::deny(
            'unusable',
            $attributes,
        )));

        self::assertSame(
            [ResultCode::CONSTRAINT_VIOLATION, null],
            [
                $refusedCode,
                $this->asManager(
                    static fn(LdapClient $manager) => $manager->read(AccessRuleFixture::dn('unusable')),
                ),
            ],
        );
    }

    /**
     * @return iterable<string, array{array<string, list<string>>}>
     */
    public static function unusableRuleProvider(): iterable
    {
        yield 'an unknown right' => [[AccessRuleEntry::RIGHT => ['teleport']]];
        yield 'an attribute the schema does not define' => [[
            AccessRuleEntry::RIGHT => ['read'],
            AccessRuleEntry::ATTRIBUTE => ['mial'],
        ]];
        yield 'a deny of a preset' => [[
            AccessRuleEntry::RIGHT => [],
            AccessRuleEntry::PRESET => ['passwordReset'],
        ]];
        yield 'an unknown preset' => [[
            AccessRuleEntry::EFFECT => ['allow'],
            AccessRuleEntry::RIGHT => [],
            AccessRuleEntry::PRESET => ['teleportation'],
        ]];
        yield 'an entry of the shared configuration' => [[
            AccessRuleEntry::EVERY_ENTRY => [],
            AccessRuleEntry::ENTRY => ['cn=access,cn=shared'],
        ]];
    }

    public function test_a_change_that_would_break_a_rule_is_refused_and_the_rule_still_applies(): void
    {
        $user = $this->openConnection(self::USER_DN);
        $this->addRule(self::hidingPeople());
        $hidden = self::seesAliceOnceChanged(
            $user,
            true,
        );

        $refusedCode = self::resultOf(fn() => $this->asManager(
            static fn(LdapClient $manager) => $manager->sendAndReceive(Operations::modify(
                AccessRuleFixture::dn('hide people'),
                Change::reset(RuleSubjectAttributes::IDENTITY),
            )),
        ));

        self::assertSame(
            [
                false,
                ResultCode::CONSTRAINT_VIOLATION,
                false,
            ],
            [
                $hidden,
                $refusedCode,
                self::sees(
                    $this->openConnection(self::USER_DN),
                    self::ALICE_DN,
                ),
            ],
        );
    }

    public function test_an_administrator_can_neither_read_nor_change_the_rules(): void
    {
        $this->addRule(self::hidingPeople());
        $admin = $this->openConnection(self::ADMIN_DN);
        $rule = AccessRuleFixture::dn('hide people');

        self::assertSame(
            [
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
            ],
            [
                self::resultOf(static fn() => $admin->readOrFail($rule)),
                self::resultOf(static fn() => $admin->create(self::hidingPeople('another'))),
                self::resultOf(static fn() => $admin->delete($rule)),
            ],
        );
    }

    public function test_the_rules_are_served_after_a_restart(): void
    {
        $this->addRule(self::hidingPeople());

        $this->startServer('--keep-db');

        self::assertFalse(self::sees(
            $this->openConnection(self::USER_DN),
            self::ALICE_DN,
        ));
    }

    public function test_a_change_to_a_rule_is_logged_with_its_name(): void
    {
        $this->startServer('--log');

        $this->addRule(self::hidingPeople());

        self::assertStringContainsString(
            "rule='hide people'",
            $this->waitForServerOutput(ServerEvent::AccessRuleChanged->messageTemplate()),
        );
    }

    private function addRule(Entry $rule): void
    {
        $this->asManager(static fn(LdapClient $manager) => $manager->create($rule));
    }

    private function openHelpDesk(): LdapClient
    {
        $user = $this->openConnection(self::USER_DN);
        $this->asManager(static function (LdapClient $manager): void {
            $manager->create(self::group(
                self::GROUP_DN,
                self::ADMIN_DN,
            ));
            $manager->create(self::group(
                self::OPERATORS_DN,
                self::ALICE_DN,
            ));
            $manager->create(self::group(
                self::ADMINS_DN,
                self::OPERATORS_DN,
            ));
            $manager->create(Entry::fromArray(
                self::KIOSKS_DN,
                ['objectClass' => 'organizationalUnit'],
            ));
            $manager->create(Entry::fromArray(
                'cn=kiosk,' . self::KIOSKS_DN,
                ['objectClass' => 'device'],
            ));
            $manager->sendAndReceive(Operations::modify(
                ConfigDn::Access->value,
                Change::add(
                    AccessSection::ADMINISTRATOR_GROUP,
                    self::ADMINS_DN,
                ),
            ));
        });
        $this->addRule(AccessRuleFixture::allow(
            'delete subtrees',
            [
                AccessRuleEntry::RIGHT => ['control'],
                AccessRuleEntry::CONTROL_OID => [Control::OID_SUBTREE_DELETE],
                RuleSubjectAttributes::IDENTITY => [],
                RuleSubjectAttributes::USER => [self::USER_DN],
            ],
        ));
        $joinGroup = static fn(): int => self::changeResult(
            $user,
            self::GROUP_DN,
            Change::add(
                'member',
                self::USER_DN,
            ),
        );
        $before = $joinGroup();
        $this->addRule(AccessRuleFixture::allow(
            'manage everything',
            [
                AccessRuleEntry::RIGHT => [],
                AccessRuleEntry::PRESET => ['manageEntries'],
                RuleSubjectAttributes::IDENTITY => [],
                RuleSubjectAttributes::USER => [self::USER_DN],
            ],
        ));

        self::assertSame(
            [
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
                ResultCode::SUCCESS,
            ],
            [
                $before,
                self::resultOnceChanged(
                    $joinGroup,
                    $before,
                ),
            ],
        );

        return $user;
    }

    private static function group(
        string $dn,
        string $member,
    ): Entry {
        return Entry::fromArray(
            $dn,
            [
                'objectClass' => 'groupOfNames',
                'member' => $member,
            ],
        );
    }

    private static function hidingPeople(string $name = 'hide people'): Entry
    {
        return AccessRuleFixture::deny(
            $name,
            [
                AccessRuleEntry::EVERY_ENTRY => [],
                AccessRuleEntry::SUBTREE => [self::PEOPLE_DN],
            ],
        );
    }

    private static function seesAliceOnceChanged(
        LdapClient $client,
        bool $before,
    ): bool {
        return self::resultOnceChanged(
            static fn(): bool => self::sees(
                $client,
                self::ALICE_DN,
            ),
            $before,
        );
    }

    private static function resetResult(
        LdapClient $client,
        string $dn,
    ): int {
        return self::requestResult(
            $client,
            new PasswordModifyRequest(
                $dn,
                null,
                'a-reset-password',
            ),
        );
    }

    private static function modifyResult(
        LdapClient $client,
        string $attribute,
        string $value,
    ): int {
        return self::changeResult(
            $client,
            self::ALICE_DN,
            Change::replace(
                $attribute,
                $value,
            ),
        );
    }

    private static function changeResult(
        LdapClient $client,
        string $dn,
        Change $change,
    ): int {
        return self::requestResult(
            $client,
            Operations::modify(
                $dn,
                $change,
            ),
        );
    }

    /**
     * @return list<string>
     */
    private static function disabledPeople(LdapClient $client): array
    {
        $isDisabled = Filters::equal(
            self::LOCK,
            PasswordPolicyOid::PERMANENT_LOCK_SENTINEL,
        );
        $found = $client->search(
            Operations::search($isDisabled)->base(self::PEOPLE_DN),
        );

        return array_values(array_map(
            static fn(Entry $entry): string => $entry->getDn()->toString(),
            $found->toArray(),
        ));
    }

    /**
     * @return list<string>
     */
    private static function privateKeysShown(LdapClient $client): array
    {
        $shown = [];
        $found = $client->search(
            Operations::search(
                Filters::present('objectClass'),
                self::PRIVATE_KEY,
            )->base('dc=foo,dc=bar'),
        );

        foreach ($found as $entry) {
            if ($entry->has(self::PRIVATE_KEY)) {
                $shown[] = $entry->getDn()->toString();
            }
        }

        return $shown;
    }

    private static function requestResult(
        LdapClient $client,
        RequestInterface $request,
    ): int {
        return self::resultOf(static fn() => $client->sendAndReceive($request));
    }
}
