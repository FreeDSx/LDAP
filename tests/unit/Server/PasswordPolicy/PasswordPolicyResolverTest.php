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

namespace Tests\Unit\FreeDSx\Ldap\Server\PasswordPolicy;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\PasswordPolicyException;
use FreeDSx\Ldap\Exception\UnreadablePasswordPolicyException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyResolver;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordQualityRules;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\Definition\ObjectClassOid;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\Backend\Storage\EntryStream;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\FilterEvaluatorInterface;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;
use FreeDSx\Ldap\Server\Subentry\GoverningSubentryResolver;
use FreeDSx\Ldap\Server\Subentry\SubtreeSpecificationEvaluator;
use Generator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;

final class PasswordPolicyResolverTest extends TestCase
{
    use ServerContainerTrait;

    private const USER_DN = 'uid=alice,dc=example,dc=com';

    private const UNKNOWN_DN = 'uid=nobody,dc=example,dc=com';

    private const SUBENTRY_DN = 'cn=subentry-policy,ou=policies,dc=example,dc=com';

    private const DEFAULT_DN = 'cn=default,ou=policies,dc=example,dc=com';

    private const NOT_A_POLICY_DN = 'ou=policies,dc=example,dc=com';

    private const NODE_DN = 'cn=edge1,' . ConfigDn::Nodes->value;

    private const NODE_POLICY_DN = ConfigDn::NodePolicy->value;

    /**
     * @var array<string, int> DN string → number of get() calls
     */
    private array $getCalls = [];

    public function test_returns_null_when_no_source_configured(): void
    {
        $resolver = new PasswordPolicyResolver(
            $this->backend(),
            defaultPolicyDn: null,
            inMemoryFallback: null,
        );

        self::assertNull($resolver->resolveFor($this->userEntry()));
    }

    public function test_falls_back_to_in_memory_policy_when_no_dn_configured(): void
    {
        $fallback = new PasswordPolicy(quality: new PasswordQualityRules(minLength: 8));

        $resolver = new PasswordPolicyResolver(
            $this->backend(),
            defaultPolicyDn: null,
            inMemoryFallback: $fallback,
        );

        self::assertSame(
            $fallback,
            $resolver->resolveFor($this->userEntry()),
        );
    }

    public function test_resolves_from_default_dn_when_user_has_no_subentry(): void
    {
        $defaultEntry = $this->policyEntry(
            self::DEFAULT_DN,
            ['pwdMinLength' => '10'],
        );
        $backend = $this->backend([self::DEFAULT_DN => $defaultEntry]);

        $resolver = new PasswordPolicyResolver(
            $backend,
            defaultPolicyDn: new Dn(self::DEFAULT_DN),
            inMemoryFallback: null,
        );

        $resolved = $resolver->resolveFor($this->userEntry());

        self::assertNotNull($resolved);
        self::assertSame(
            10,
            $resolved->quality->minLength,
        );
    }

    public function test_an_assigned_policy_outranks_the_default(): void
    {
        $subentryEntry = $this->policyEntry(
            self::SUBENTRY_DN,
            ['pwdMinLength' => '12'],
        );
        $defaultEntry = $this->policyEntry(
            self::DEFAULT_DN,
            ['pwdMinLength' => '6'],
        );
        $backend = $this->backend([
            self::SUBENTRY_DN => $subentryEntry,
            self::DEFAULT_DN => $defaultEntry,
        ]);

        $resolver = new PasswordPolicyResolver(
            $backend,
            defaultPolicyDn: new Dn(self::DEFAULT_DN),
            inMemoryFallback: null,
        );

        $resolved = $resolver->resolveFor(
            $this->userEntry(['freeDSxPasswordPolicy' => self::SUBENTRY_DN]),
        );

        self::assertNotNull($resolved);
        self::assertSame(
            12,
            $resolved->quality->minLength,
        );
    }

    /**
     * @return array<string, array{string, int}>
     */
    public static function serverOwnedAccountProvider(): array
    {
        return [
            'a node' => [
                self::NODE_DN,
                7,
            ],
            'the manager' => [
                ConfigDn::Manager->value,
                9,
            ],
            'the manager under another spelling' => [
                'CN=Manager, CN=Config',
                9,
            ],
        ];
    }

    #[DataProvider('serverOwnedAccountProvider')]
    public function test_a_server_owned_account_is_governed_by_its_own_policy_whatever_is_assigned(
        string $dn,
        int $minLength,
    ): void {
        $resolved = $this->systemPolicyResolver()->resolveFor(Entry::fromArray(
            $dn,
            ['freeDSxPasswordPolicy' => self::SUBENTRY_DN],
        ));

        self::assertSame(
            $minLength,
            $resolved?->quality->minLength,
        );
    }

    #[DataProvider('serverOwnedAccountProvider')]
    public function test_the_name_of_a_server_owned_account_waits_what_the_account_does(
        string $dn,
        int $minLength,
    ): void {
        self::assertSame(
            $minLength,
            $this->systemPolicyResolver()->resolveForUnknownName($dn)?->quality->minLength,
        );
    }

    public function test_a_tagged_assignment_does_not_name_the_policy(): void
    {
        $resolver = new PasswordPolicyResolver(
            $this->backend([
                self::SUBENTRY_DN => $this->policyEntry(
                    self::SUBENTRY_DN,
                    ['pwdMinLength' => '12'],
                ),
                self::DEFAULT_DN => $this->policyEntry(
                    self::DEFAULT_DN,
                    ['pwdMinLength' => '6'],
                ),
            ]),
            defaultPolicyDn: new Dn(self::DEFAULT_DN),
            inMemoryFallback: null,
        );

        $resolved = $resolver->resolveFor(
            $this->userEntry(['freeDSxPasswordPolicy;x-tag' => self::SUBENTRY_DN]),
        );

        self::assertSame(
            6,
            $resolved?->quality->minLength,
        );
    }

    public function test_missing_subentry_dn_falls_through_to_default(): void
    {
        $defaultEntry = $this->policyEntry(
            self::DEFAULT_DN,
            ['pwdMinLength' => '6'],
        );
        $backend = $this->backend([
            self::DEFAULT_DN => $defaultEntry,
        ]);

        $resolver = new PasswordPolicyResolver(
            $backend,
            defaultPolicyDn: new Dn(self::DEFAULT_DN),
            inMemoryFallback: null,
        );

        $resolved = $resolver->resolveFor(
            $this->userEntry(['freeDSxPasswordPolicy' => 'cn=missing,ou=policies,dc=example,dc=com']),
        );

        self::assertNotNull($resolved);
        self::assertSame(
            6,
            $resolved->quality->minLength,
        );
    }

    /**
     * Nothing is cached between operations, so an edited policy entry takes effect immediately.
     */
    public function test_each_resolution_re_reads_the_policy_entry(): void
    {
        $defaultEntry = $this->policyEntry(
            self::DEFAULT_DN,
            ['pwdMinLength' => '6'],
        );
        $backend = $this->backend([self::DEFAULT_DN => $defaultEntry]);

        $resolver = new PasswordPolicyResolver(
            $backend,
            defaultPolicyDn: new Dn(self::DEFAULT_DN),
            inMemoryFallback: null,
        );

        $resolver->resolveFor($this->userEntry());
        $resolver->resolveFor($this->userEntry());
        $resolver->resolveFor($this->userEntry());

        self::assertSame(
            3,
            $this->getCalls[self::DEFAULT_DN] ?? 0,
        );
    }

    public function test_resolves_from_a_governing_subentry_when_the_user_has_no_pointer(): void
    {
        $resolver = new PasswordPolicyResolver(
            $this->backend(),
            defaultPolicyDn: null,
            inMemoryFallback: null,
            subentries: $this->governedBy(['pwdMinLength' => '9']),
        );

        $resolved = $resolver->resolveFor($this->userEntry());

        self::assertNotNull($resolved);
        self::assertSame(
            9,
            $resolved->quality->minLength,
        );
    }

    public function test_the_user_pointer_outranks_a_governing_subentry(): void
    {
        $backend = $this->backend([
            self::SUBENTRY_DN => $this->policyEntry(
                self::SUBENTRY_DN,
                ['pwdMinLength' => '12'],
            ),
        ]);

        $resolver = new PasswordPolicyResolver(
            $backend,
            defaultPolicyDn: null,
            inMemoryFallback: null,
            subentries: $this->governedBy(['pwdMinLength' => '9']),
        );

        $resolved = $resolver->resolveFor(
            $this->userEntry(['freeDSxPasswordPolicy' => self::SUBENTRY_DN]),
        );

        self::assertNotNull($resolved);
        self::assertSame(
            12,
            $resolved->quality->minLength,
        );
    }

    public function test_a_governing_subentry_outranks_the_default_dn(): void
    {
        $backend = $this->backend([
            self::DEFAULT_DN => $this->policyEntry(
                self::DEFAULT_DN,
                ['pwdMinLength' => '6'],
            ),
        ]);

        $resolver = new PasswordPolicyResolver(
            $backend,
            defaultPolicyDn: new Dn(self::DEFAULT_DN),
            inMemoryFallback: null,
            subentries: $this->governedBy(['pwdMinLength' => '9']),
        );

        $resolved = $resolver->resolveFor($this->userEntry());

        self::assertNotNull($resolved);
        self::assertSame(
            9,
            $resolved->quality->minLength,
        );
    }

    public function test_a_governing_subentry_without_a_policy_class_is_ignored(): void
    {
        $resolver = new PasswordPolicyResolver(
            $this->backend(),
            defaultPolicyDn: null,
            inMemoryFallback: null,
            subentries: $this->governedBy(policyClass: false),
        );

        self::assertNull($resolver->resolveFor($this->userEntry()));
    }

    public function test_resolve_for_name_skips_subentry_lookup_for_an_oversized_dn(): void
    {
        $subentryBackend = $this->createMock(ReadBackendInterface::class);
        $subentryBackend
            ->expects(self::never())
            ->method('get');
        $subentries = new GoverningSubentryResolver(
            $subentryBackend,
            new SubtreeSpecificationEvaluator(
                $this->fromContainer(FilterEvaluatorInterface::class),
            ),
            $this->fromContainer(AttributeTypeSpelling::class),
        );
        $resolver = new PasswordPolicyResolver(
            $this->backend(),
            defaultPolicyDn: null,
            inMemoryFallback: null,
            subentries: $subentries,
        );

        $resolved = $resolver->resolveForUnknownName(
            'cn=' . str_repeat(
                'a',
                Dn::MAX_LENGTH,
            ) . ',dc=example,dc=com',
        );

        self::assertNull($resolved);
    }

    public function test_a_pointer_to_an_entry_that_is_not_a_policy_is_unreadable(): void
    {
        $resolver = new PasswordPolicyResolver(
            $this->backend([
                self::SUBENTRY_DN => Entry::fromArray(
                    self::SUBENTRY_DN,
                    [
                        'objectClass' => 'organizationalUnit',
                        'pwdAttribute' => 'userPassword',
                    ],
                ),
            ]),
            defaultPolicyDn: null,
            inMemoryFallback: new PasswordPolicy(),
        );

        $this->assertUnreadable(
            fn() => $resolver->resolveFor($this->userEntry(['freeDSxPasswordPolicy' => self::SUBENTRY_DN])),
            self::SUBENTRY_DN,
        );
    }

    public function test_a_pointer_to_a_policy_without_its_password_attribute_is_unreadable(): void
    {
        $resolver = new PasswordPolicyResolver(
            $this->backend([
                self::SUBENTRY_DN => Entry::fromArray(
                    self::SUBENTRY_DN,
                    ['objectClass' => PasswordPolicyOid::NAME_PWD_POLICY],
                ),
            ]),
            defaultPolicyDn: null,
            inMemoryFallback: new PasswordPolicy(),
        );

        $unreadable = $this->assertUnreadable(
            fn() => $resolver->resolveFor($this->userEntry(['freeDSxPasswordPolicy' => self::SUBENTRY_DN])),
            self::SUBENTRY_DN,
        );

        self::assertInstanceOf(
            PasswordPolicyException::class,
            $unreadable->getPrevious(),
        );
    }

    public function test_a_default_dn_naming_an_entry_that_is_not_a_policy_is_unreadable(): void
    {
        $resolver = new PasswordPolicyResolver(
            $this->backend([
                self::DEFAULT_DN => Entry::fromArray(
                    self::DEFAULT_DN,
                    ['objectClass' => 'organizationalUnit'],
                ),
            ]),
            defaultPolicyDn: new Dn(self::DEFAULT_DN),
            inMemoryFallback: new PasswordPolicy(),
        );

        $this->assertUnreadable(
            fn() => $resolver->resolveFor($this->userEntry()),
            self::DEFAULT_DN,
        );
    }

    public function test_a_governing_policy_subentry_without_its_password_attribute_is_unreadable(): void
    {
        $resolver = new PasswordPolicyResolver(
            $this->backend(),
            defaultPolicyDn: null,
            inMemoryFallback: new PasswordPolicy(),
            subentries: $this->governedBy(pwdAttribute: false),
        );

        $this->assertUnreadable(
            fn() => $resolver->resolveFor($this->userEntry()),
            'cn=policy,dc=example,dc=com',
        );
    }

    public function test_a_governing_subentry_whose_specification_cannot_be_parsed_is_unreadable(): void
    {
        $resolver = new PasswordPolicyResolver(
            $this->backend(),
            defaultPolicyDn: null,
            inMemoryFallback: new PasswordPolicy(),
            subentries: $this->governedBy(specification: '{ nonsense "ou=people" }'),
        );

        $this->assertUnreadable(
            fn() => $resolver->resolveFor($this->userEntry()),
            'cn=policy,dc=example,dc=com',
        );
    }

    public function test_an_unparsable_subentry_without_a_policy_class_is_ignored(): void
    {
        $resolver = new PasswordPolicyResolver(
            $this->backend(),
            defaultPolicyDn: null,
            inMemoryFallback: null,
            subentries: $this->governedBy(
                policyClass: false,
                specification: '{ nonsense "ou=people" }',
            ),
        );

        self::assertNull($resolver->resolveFor($this->userEntry()));
    }

    public function test_an_unreadable_default_applies_no_policy_to_a_name_that_resolves_to_nothing(): void
    {
        $resolver = new PasswordPolicyResolver(
            $this->backend([
                self::DEFAULT_DN => Entry::fromArray(
                    self::DEFAULT_DN,
                    ['objectClass' => 'organizationalUnit'],
                ),
            ]),
            defaultPolicyDn: new Dn(self::DEFAULT_DN),
            inMemoryFallback: new PasswordPolicy(),
        );

        self::assertNull($resolver->resolveDefault());
    }

    public function test_an_unknown_name_that_is_not_a_dn_takes_the_default_policy(): void
    {
        $fallback = new PasswordPolicy();
        $resolver = new PasswordPolicyResolver(
            $this->backend(),
            defaultPolicyDn: null,
            inMemoryFallback: $fallback,
            subentries: $this->governedBy(['pwdMinLength' => '9']),
        );

        self::assertSame(
            $fallback,
            $resolver->resolveForUnknownName('=nobody,dc=example,dc=com'),
        );
    }

    public function test_an_unknown_dn_under_an_unreadable_subentry_policy_takes_the_default_policy(): void
    {
        $fallback = new PasswordPolicy();
        $resolver = new PasswordPolicyResolver(
            $this->backend(),
            defaultPolicyDn: null,
            inMemoryFallback: $fallback,
            subentries: $this->governedBy(pwdAttribute: false),
        );

        self::assertSame(
            $fallback,
            $resolver->resolveForUnknownName(self::UNKNOWN_DN),
        );
    }

    /**
     * @return array<string, array{string, array<string, string>, string}>
     */
    public static function governingDnProvider(): array
    {
        return [
            'the manager' => [
                ConfigDn::Manager->value,
                ['freeDSxPasswordPolicy' => self::SUBENTRY_DN],
                ConfigDn::ManagerPolicy->value,
            ],
            'a node' => [
                self::NODE_DN,
                ['freeDSxPasswordPolicy' => self::SUBENTRY_DN],
                self::NODE_POLICY_DN,
            ],
            'an assigned policy' => [
                self::USER_DN,
                ['freeDSxPasswordPolicy' => self::SUBENTRY_DN],
                self::SUBENTRY_DN,
            ],
            'an assigned entry that is not a policy' => [
                self::USER_DN,
                ['freeDSxPasswordPolicy' => self::NOT_A_POLICY_DN],
                self::NOT_A_POLICY_DN,
            ],
            'the default policy' => [
                self::USER_DN,
                [],
                self::DEFAULT_DN,
            ],
        ];
    }

    /**
     * @param array<string, string> $attributes
     */
    #[DataProvider('governingDnProvider')]
    public function test_the_governing_dn_is_that_of_the_policy_an_entry_is_held_to(
        string $dn,
        array $attributes,
        string $expected,
    ): void {
        self::assertSame(
            $expected,
            $this->systemPolicyResolver()
                ->governingDn(Entry::fromArray(
                    $dn,
                    $attributes,
                ))
                ?->toString(),
        );
    }

    public function test_an_unreadable_subentry_policy_is_still_the_governing_dn(): void
    {
        $resolver = new PasswordPolicyResolver(
            $this->backend(),
            defaultPolicyDn: null,
            inMemoryFallback: null,
            subentries: $this->governedBy(pwdAttribute: false),
        );

        self::assertSame(
            'cn=policy,dc=example,dc=com',
            $resolver->governingDn($this->userEntry())?->toString(),
        );
    }

    public function test_a_policy_set_in_memory_has_no_governing_dn(): void
    {
        $resolver = new PasswordPolicyResolver(
            $this->backend(),
            defaultPolicyDn: null,
            inMemoryFallback: new PasswordPolicy(),
        );

        self::assertNull($resolver->governingDn($this->userEntry()));
    }

    /**
     * A real resolver over a backend that hosts one administrative point holding one subentry.
     *
     * @param array<string, string> $extra
     */
    private function governedBy(
        array $extra = [],
        bool $policyClass = true,
        bool $pwdAttribute = true,
        string $specification = '{ }',
    ): GoverningSubentryResolver {
        $objectClasses = $policyClass
            ? [ObjectClassOid::NAME_SUBENTRY, PasswordPolicyOid::NAME_PWD_POLICY]
            : [ObjectClassOid::NAME_SUBENTRY];
        $attributes = [
            'objectClass' => $objectClasses,
            'subtreeSpecification' => $specification,
        ];
        if ($pwdAttribute) {
            $attributes['pwdAttribute'] = 'userPassword';
        }
        $subentry = Entry::fromArray(
            'cn=policy,dc=example,dc=com',
            $attributes + $extra,
        );

        $backend = $this->createMock(ReadBackendInterface::class);
        $backend->method('get')
            ->willReturnCallback(static fn(Dn $dn): ?Entry => $dn->toString() === 'dc=example,dc=com'
                ? Entry::fromArray(
                    'dc=example,dc=com',
                    ['administrativeRole' => '2.5.23.4'],
                )
                : null);
        $backend->method('search')
            ->willReturnCallback(static fn(): EntryStream => EntryStream::of((static function () use ($subentry): Generator {
                yield $subentry;

                return null;
            })()));

        return new GoverningSubentryResolver(
            $backend,
            new SubtreeSpecificationEvaluator(
                $this->fromContainer(FilterEvaluatorInterface::class),
            ),
            $this->fromContainer(AttributeTypeSpelling::class),
        );
    }

    /**
     * A backend stub keyed by DN string that records how many times each DN is fetched.
     *
     * @param array<string, Entry> $entries DN string → entry
     */
    private function backend(array $entries = []): ReadBackendInterface&MockObject
    {
        $backend = $this->createMock(ReadBackendInterface::class);
        $backend->method('get')
            ->willReturnCallback(function (Dn $dn) use ($entries): ?Entry {
                $key = $dn->toString();
                $this->getCalls[$key] = ($this->getCalls[$key] ?? 0) + 1;

                return $entries[$key] ?? null;
            });

        return $backend;
    }

    private function systemPolicyResolver(): PasswordPolicyResolver
    {
        $policies = [
            self::NODE_POLICY_DN => '7',
            ConfigDn::ManagerPolicy->value => '9',
            self::SUBENTRY_DN => '12',
            self::DEFAULT_DN => '6',
        ];
        $entries = [
            self::NOT_A_POLICY_DN => Entry::fromArray(
                self::NOT_A_POLICY_DN,
                ['objectClass' => 'organizationalUnit'],
            ),
        ];
        foreach ($policies as $dn => $minLength) {
            $entries[$dn] = $this->policyEntry(
                $dn,
                ['pwdMinLength' => $minLength],
            );
        }

        return new PasswordPolicyResolver(
            $this->backend($entries),
            defaultPolicyDn: new Dn(self::DEFAULT_DN),
            inMemoryFallback: null,
        );
    }

    /**
     * @param array<string, string> $extra
     */
    private function userEntry(array $extra = []): Entry
    {
        return Entry::fromArray(
            self::USER_DN,
            ['uid' => 'alice'] + $extra,
        );
    }

    /**
     * @param array<string, string> $extra
     */
    private function policyEntry(
        string $dn,
        array $extra,
    ): Entry {
        return Entry::fromArray(
            $dn,
            [
                'objectClass' => PasswordPolicyOid::NAME_PWD_POLICY,
                'pwdAttribute' => 'userPassword',
            ] + $extra,
        );
    }

    private function assertUnreadable(
        callable $resolve,
        string $policyDn,
    ): UnreadablePasswordPolicyException {
        try {
            $resolve();
        } catch (UnreadablePasswordPolicyException $e) {
            self::assertSame(
                [ResultCode::OTHER, $policyDn],
                [$e->getCode(), $e->getPolicyDn()->toString()],
            );

            return $e;
        }

        self::fail('Expected the policy to be unreadable.');
    }
}
