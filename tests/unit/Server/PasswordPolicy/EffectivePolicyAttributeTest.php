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
use FreeDSx\Ldap\Entry\Entries;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\AccessControl\AclRules;
use FreeDSx\Ldap\Server\AccessControl\Policy\RuleBasedAccessControl;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeRule;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\AccessControl\Target\Target;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Policy\DefaultPolicySource;
use FreeDSx\Ldap\Server\PasswordPolicy\EffectivePolicyAttribute;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyResolver;
use FreeDSx\Ldap\Server\Token\AnonToken;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;

final class EffectivePolicyAttributeTest extends TestCase
{
    private const POLICY_DN = ConfigDn::DefaultPasswordPolicy->value;

    private const USER_DN = 'cn=user,dc=example,dc=com';

    private const CONCEALED_DN = 'cn=concealed,dc=example,dc=com';

    private ReadBackendInterface&MockObject $backend;

    private EffectivePolicyAttribute $subject;

    protected function setUp(): void
    {
        $this->backend = $this->createMock(ReadBackendInterface::class);
        $accessControl = new RuleBasedAccessControl(AclRules::fromEmpty(
            attributes: [
                AttributeRule::deny(
                    Subject::anyone(),
                    Target::dn(self::CONCEALED_DN),
                    'pwdPolicySubentry',
                ),
                AttributeRule::allow(Subject::anyone()),
            ],
        ));
        $this->subject = new EffectivePolicyAttribute(
            $this->backend,
            new PasswordPolicyResolver(
                $this->backend,
                new DefaultPolicySource(
                    $this->createStub(ReadBackendInterface::class),
                    new PasswordPolicy(),
                ),
            ),
            $accessControl,
        );
    }

    public function test_a_named_request_reports_the_default_policy_without_changing_the_entry_it_was_given(): void
    {
        $this->backendHolds(self::user());
        $entry = self::user();

        $reported = $this->addTo(
            $entry,
            self::searchFor('pwdPolicySubentry'),
        );

        self::assertSame(
            [self::POLICY_DN],
            $reported->get('pwdPolicySubentry')?->getValues(),
        );
        self::assertFalse($entry->has('pwdPolicySubentry'));
    }

    public function test_an_entry_whose_policy_may_not_be_read_is_returned_as_it_was(): void
    {
        $concealed = self::user(self::CONCEALED_DN);
        $this->backendHolds($concealed);

        self::assertSame(
            $concealed,
            $this->addTo(
                $concealed,
                self::searchFor('pwdPolicySubentry'),
            ),
        );
    }

    #[DataProvider('comparedEntryProvider')]
    public function test_a_compare_answers_only_for_an_entry_whose_policy_may_be_read(
        string $dn,
        bool $expected,
    ): void {
        $entry = self::user($dn);
        $this->backendHolds($entry);

        self::assertSame(
            $expected,
            $this->subject->matches(
                $entry,
                Filters::equal(
                    'pwdPolicySubentry',
                    self::POLICY_DN,
                ),
                new AnonToken(),
            ),
        );
    }

    /**
     * @return array<string, array{string, bool}>
     */
    public static function comparedEntryProvider(): array
    {
        return [
            'readable' => [
                self::USER_DN,
                true,
            ],
            'concealed' => [
                self::CONCEALED_DN,
                false,
            ],
        ];
    }

    public function test_an_entry_deleted_since_it_was_read_is_returned_as_it_was(): void
    {
        $this->backendHolds(null);
        $entry = self::user();

        self::assertSame(
            $entry,
            $this->addTo(
                $entry,
                self::searchFor('pwdPolicySubentry'),
            ),
        );
    }

    public function test_a_request_for_every_operational_attribute_reads_no_policy(): void
    {
        $this->backend
            ->expects(self::never())
            ->method('get');
        $entry = self::user();

        self::assertSame(
            $entry,
            $this->addTo(
                $entry,
                self::searchFor('+'),
            ),
        );
    }

    private function backendHolds(?Entry $user): void
    {
        $this->backend
            ->method('get')
            ->willReturnCallback(static fn(Dn $dn): ?Entry => $dn->toString() === self::POLICY_DN
                ? Entry::fromArray(
                    self::POLICY_DN,
                    [
                        'objectClass' => 'pwdPolicy',
                        'pwdAttribute' => 'userPassword',
                    ],
                )
                : $user);
    }

    private function addTo(
        Entry $entry,
        SearchRequest $request,
    ): Entry {
        $entries = $this->subject->addTo(
            new Entries($entry),
            $request,
            new AnonToken(),
        );

        foreach ($entries as $returned) {
            return $returned;
        }

        self::fail('Expected the entry to be returned.');
    }

    private static function searchFor(string $attribute): SearchRequest
    {
        return Operations::search(
            Filters::present('objectClass'),
            $attribute,
        );
    }

    private static function user(string $dn = self::USER_DN): Entry
    {
        return Entry::fromArray(
            $dn,
            ['cn' => 'user'],
        );
    }
}
