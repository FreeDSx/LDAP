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

namespace Tests\Unit\FreeDSx\Ldap\Server\Configuration\Directory\Policy;

use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\AddRequest;
use FreeDSx\Ldap\Operation\Request\DeleteRequest;
use FreeDSx\Ldap\Operation\Request\ModifyDnRequest;
use FreeDSx\Ldap\Operation\Request\ModifyRequest;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Policy\PolicyRegistrations;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class PolicyRegistrationsTest extends TestCase
{
    private const STAFF_DN = 'cn=staff,' . ConfigDn::PasswordPolicies->value;

    private PolicyRegistrations $subject;

    protected function setUp(): void
    {
        $this->subject = new PolicyRegistrations();
    }

    #[DataProvider('requestProvider')]
    public function test_only_a_write_of_a_policy_that_leaves_its_name_is_permitted(
        RequestInterface $request,
        bool $isPermitted,
    ): void {
        self::assertSame(
            $isPermitted,
            $this->subject->permits($request),
        );
    }

    /**
     * @return iterable<string, array{RequestInterface, bool}>
     */
    public static function requestProvider(): iterable
    {
        $change = Change::replace(
            'pwdMinLength',
            '8',
        );

        yield 'an add' => [
            new AddRequest(Entry::create(self::STAFF_DN)),
            true,
        ];
        yield 'a modify' => [
            new ModifyRequest(
                self::STAFF_DN,
                $change,
            ),
            true,
        ];
        yield 'a delete' => [
            new DeleteRequest(self::STAFF_DN),
            true,
        ];
        yield 'a rename' => [
            new ModifyDnRequest(
                self::STAFF_DN,
                'cn=people',
                true,
            ),
            false,
        ];
        yield 'an add beneath a policy' => [
            new AddRequest(Entry::create('cn=extra,' . self::STAFF_DN)),
            false,
        ];
        yield 'a modify of the container' => [
            new ModifyRequest(
                ConfigDn::PasswordPolicies->value,
                $change,
            ),
            false,
        ];
        yield 'a delete of the container' => [
            new DeleteRequest(ConfigDn::PasswordPolicies->value),
            false,
        ];
    }

    public function test_a_usable_policy_is_valid(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertValid($this->policy(['pwdMinLength' => ['8']]));
    }

    public function test_an_entry_elsewhere_is_not_held_to_being_a_policy(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertValid(Entry::fromArray(
            'cn=user,dc=foo,dc=bar',
            ['objectClass' => ['inetOrgPerson']],
        ));
    }

    /**
     * @param array<string, list<string>> $attributes
     */
    #[DataProvider('unusableProvider')]
    public function test_a_policy_no_bind_could_be_held_to_is_refused(array $attributes): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->subject->assertValid($this->policy($attributes));
    }

    /**
     * @return iterable<string, array{array<string, list<string>>}>
     */
    public static function unusableProvider(): iterable
    {
        yield 'another object class' => [['objectClass' => ['organizationalRole']]];
        yield 'an unknown storage scheme' => [['pwdStorageScheme' => ['rot13']]];
        yield 'a setting under an option' => [['pwdMinLength;x-tag' => ['8']]];
        yield 'a setting under an option in another case' => [['PWDMINLENGTH;x-tag' => ['8']]];
    }

    /**
     * @param array<string, list<string>> $attributes
     */
    private function policy(array $attributes): Entry
    {
        return Entry::fromArray(
            self::STAFF_DN,
            [
                'objectClass' => ['pwdPolicy'],
                'cn' => ['staff'],
                'pwdAttribute' => ['userPassword'],
                ...$attributes,
            ],
        );
    }
}
