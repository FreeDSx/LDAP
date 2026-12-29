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

use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\AddRequest;
use FreeDSx\Ldap\Operation\Request\DeleteRequest;
use FreeDSx\Ldap\Operation\Request\ModifyDnRequest;
use FreeDSx\Ldap\Operation\Request\ModifyRequest;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Configuration\Directory\Access\AccessRuleEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\Access\AccessRuleRegistrations;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\StoredRule\RuleAttributes;
use FreeDSx\Ldap\Server\Configuration\Directory\StoredRule\RuleSubjectAttributes;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\AccessRuleFixture;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class AccessRuleRegistrationsTest extends TestCase
{
    private const RULE_DN = 'cn=a rule,' . ConfigDn::Access->value;

    private AccessRuleRegistrations $subject;

    protected function setUp(): void
    {
        $this->subject = new AccessRuleRegistrations(TestServerOptions::defaults()->getSchema());
    }

    #[DataProvider('requestProvider')]
    public function test_only_a_write_of_a_rule_that_leaves_its_name_is_permitted(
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
            RuleAttributes::ORDER,
            '8',
        );

        yield 'an add' => [
            new AddRequest(Entry::create(self::RULE_DN)),
            true,
        ];
        yield 'a modify' => [
            new ModifyRequest(
                self::RULE_DN,
                $change,
            ),
            true,
        ];
        yield 'a delete' => [
            new DeleteRequest(self::RULE_DN),
            true,
        ];
        yield 'a rename' => [
            new ModifyDnRequest(
                self::RULE_DN,
                'cn=another',
                true,
            ),
            false,
        ];
        yield 'an add beneath a rule' => [
            new AddRequest(Entry::create('cn=extra,' . self::RULE_DN)),
            false,
        ];
        yield 'a delete of the access settings' => [
            new DeleteRequest(ConfigDn::Access->value),
            false,
        ];
    }

    #[DataProvider('validProvider')]
    public function test_an_entry_that_is_a_usable_rule_or_no_rule_is_valid(Entry $entry): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertValid($entry);
    }

    /**
     * @return iterable<string, array{Entry}>
     */
    public static function validProvider(): iterable
    {
        yield 'a rule' => [AccessRuleFixture::deny('a rule')];
        yield 'a rule covering every attribute' => [AccessRuleFixture::deny(
            'a rule',
            [
                AccessRuleEntry::RIGHT => ['read'],
                AccessRuleEntry::ATTRIBUTE => ['*'],
            ],
        )];
        yield 'an entry elsewhere' => [Entry::fromArray(
            'cn=user,dc=foo,dc=bar',
            ['objectClass' => ['inetOrgPerson']],
        )];
    }

    /**
     * @param array<string, list<string>> $attributes
     */
    #[DataProvider('unusableProvider')]
    public function test_a_rule_the_server_could_not_hold_to_is_refused(array $attributes): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->subject->assertValid(AccessRuleFixture::deny(
            'a rule',
            $attributes,
        ));
    }

    /**
     * @return iterable<string, array{array<string, list<string>>}>
     */
    public static function unusableProvider(): iterable
    {
        yield 'an unknown right' => [[AccessRuleEntry::RIGHT => ['teleport']]];
        yield 'an attribute the schema does not define' => [[
            AccessRuleEntry::RIGHT => ['read'],
            AccessRuleEntry::ATTRIBUTE => ['mial'],
        ]];
        yield 'a member attribute the schema does not define' => [[
            RuleSubjectAttributes::GROUP => ['cn=staff,dc=foo,dc=bar'],
            RuleSubjectAttributes::MEMBER_ATTRIBUTE => ['membr'],
        ]];
    }

    public function test_any_attribute_may_be_named_without_a_schema_to_check_it_against(): void
    {
        $this->expectNotToPerformAssertions();

        (new AccessRuleRegistrations())->assertValid(AccessRuleFixture::deny(
            'a rule',
            [
                AccessRuleEntry::RIGHT => ['read'],
                AccessRuleEntry::ATTRIBUTE => ['notInTheSchema'],
            ],
        ));
    }
}
