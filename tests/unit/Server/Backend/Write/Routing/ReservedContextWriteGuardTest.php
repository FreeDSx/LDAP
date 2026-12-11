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
use FreeDSx\Ldap\Server\Configuration\Directory\Manager\ManagerEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\SearchLimitsSection;
use FreeDSx\Ldap\Server\Configuration\Directory\SectionSeededEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\SeededEntries;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class ReservedContextWriteGuardTest extends TestCase
{
    private ReservedContextWriteGuard $subject;

    protected function setUp(): void
    {
        $this->subject = new ReservedContextWriteGuard(
            NamingContextRegistry::forServer(),
            new SeededEntries([
                new SectionSeededEntry(new SearchLimitsSection()),
                new ManagerEntry(),
            ]),
        );
    }

    public function test_a_modify_of_a_section_the_directory_owns_is_allowed(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertWritable(new ModifyRequest(
            'CN=Limits,CN=Shared,CN=Config',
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
            'cn=manager,cn=config',
            Change::replace(
                'userPassword',
                'new-secret',
            ),
        ));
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
            new AddRequest(Entry::create('cn=config')),
        ];
        yield 'add beneath the config root' => [
            new AddRequest(Entry::create('cn=extra,cn=config')),
        ];
        yield 'modify the config root' => [
            new ModifyRequest(
                'cn=config',
                Change::add(
                    'description',
                    'probe',
                ),
            ),
        ];
        yield 'delete within the config tree' => [
            new DeleteRequest('cn=shared,cn=config'),
        ];
        // A respelling of the reserved suffix is the same suffix, which is what the normalizing compare is for.
        yield 'delete a respelled config entry' => [
            new DeleteRequest('CN = Config'),
        ];
        yield 'add beneath a section the directory owns' => [
            new AddRequest(Entry::create('cn=extra,cn=limits,cn=shared,cn=config')),
        ];
        yield 'delete a section the directory owns' => [
            new DeleteRequest('cn=limits,cn=shared,cn=config'),
        ];
        yield 'rename a section the directory owns' => [
            new ModifyDnRequest(
                'cn=limits,cn=shared,cn=config',
                'cn=caps',
                true,
            ),
        ];
        yield 'rename an entry into the config tree' => [
            new ModifyDnRequest(
                'cn=foo,dc=foo,dc=bar',
                'cn=foo',
                true,
                'cn=config',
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
        ))->assertWritable(new AddRequest(Entry::create('cn=config')));
    }
}
