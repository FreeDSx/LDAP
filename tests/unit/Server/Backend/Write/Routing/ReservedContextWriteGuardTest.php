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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Write\Routing;

use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\AddRequest;
use FreeDSx\Ldap\Operation\Request\DeleteRequest;
use FreeDSx\Ldap\Operation\Request\ModifyDnRequest;
use FreeDSx\Ldap\Operation\Request\ModifyRequest;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Backend\Write\Routing\ReservedContextWriteGuard;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\LimitsSection;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\ManagerEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\SectionSeededEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\SeededEntries;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class ReservedContextWriteGuardTest extends TestCase
{
    private const POLICY_DN = 'cn=staff,' . ConfigDn::PasswordPolicies->value;

    private ReservedContextWriteGuard $subject;

    protected function setUp(): void
    {
        $this->subject = new ReservedContextWriteGuard(
            NamingContextRegistry::forServer(),
            new SeededEntries([
                new SectionSeededEntry(new LimitsSection()),
                new ManagerEntry(),
            ]),
        );
    }

    public function test_a_modify_of_a_section_the_directory_owns_is_allowed(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertWritable(new ModifyRequest(
            'CN=Limits,CN=Shared',
            Change::replace(
                'freeDSxLimitSize',
                '2',
            ),
        ));
    }

    public function test_a_modify_of_the_manager_entry_is_allowed(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertWritable(new ModifyRequest(
            ConfigDn::Manager->value,
            Change::replace(
                'userPassword',
                'new-secret',
            ),
        ));
    }

    #[DataProvider('sharedEntryProvider')]
    public function test_a_shared_entry_that_comes_and_goes_can_be_added(string $dn): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertWritable(new AddRequest(Entry::create($dn)));
    }

    #[DataProvider('sharedEntryProvider')]
    public function test_a_bulk_load_cannot_write_a_shared_entry_that_comes_and_goes(string $dn): void
    {
        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::UNWILLING_TO_PERFORM);

        $this->subject->assertWritable(
            new AddRequest(Entry::create($dn)),
            isBulkLoad: true,
        );
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function sharedEntryProvider(): iterable
    {
        yield 'a password policy' => [self::POLICY_DN];
        yield 'an access rule' => ['cn=a rule,' . ConfigDn::Access->value];
        yield 'a search limit rule' => ['cn=a rule,' . ConfigDn::Limits->value];
    }

    #[DataProvider('reservedWriteProvider')]
    public function test_a_write_within_a_server_owned_context_is_refused(RequestInterface $request): void
    {
        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::UNWILLING_TO_PERFORM);

        $this->subject->assertWritable($request);
    }

    /**
     * @return iterable<string, array{RequestInterface}>
     */
    public static function reservedWriteProvider(): iterable
    {
        yield 'add the config root' => [
            new AddRequest(Entry::create(ConfigDn::Root->value)),
        ];
        yield 'add beneath the config root' => [
            new AddRequest(Entry::create('cn=extra,cn=config')),
        ];
        yield 'modify the config root' => [
            new ModifyRequest(
                ConfigDn::Root->value,
                Change::add(
                    'description',
                    'probe',
                ),
            ),
        ];
        yield 'delete within the config tree' => [
            new DeleteRequest(ConfigDn::Shared->value),
        ];
        // A respelling of the reserved suffix is the same suffix, which is what the normalizing compare is for.
        yield 'delete a respelled config entry' => [
            new DeleteRequest('CN = Config'),
        ];
        yield 'add beneath a section the directory owns' => [
            new AddRequest(Entry::create('cn=extra,' . ConfigDn::Password->value)),
        ];
        yield 'delete a section the directory owns' => [
            new DeleteRequest(ConfigDn::Limits->value),
        ];
        yield 'rename a section the directory owns' => [
            new ModifyDnRequest(
                ConfigDn::Limits->value,
                'cn=caps',
                true,
            ),
        ];
        yield 'rename a shared password policy' => [
            new ModifyDnRequest(
                self::POLICY_DN,
                'cn=people',
                true,
            ),
        ];
        yield 'delete the container of the shared password policies' => [
            new DeleteRequest(ConfigDn::PasswordPolicies->value),
        ];
        yield 'rename an entry into the config tree' => [
            new ModifyDnRequest(
                'cn=foo,dc=foo,dc=bar',
                'cn=foo',
                true,
                ConfigDn::Root->value,
            ),
        ];
    }

    public function test_a_write_outside_a_server_owned_context_is_allowed(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertWritable(new AddRequest(Entry::create('cn=foo,dc=foo,dc=bar')));
    }

    public function test_nothing_is_reserved_when_the_registry_declares_no_contexts(): void
    {
        $this->expectNotToPerformAssertions();

        (new ReservedContextWriteGuard(
            new NamingContextRegistry([]),
            new SeededEntries(),
        ))->assertWritable(new AddRequest(Entry::create(ConfigDn::Root->value)));
    }
}
