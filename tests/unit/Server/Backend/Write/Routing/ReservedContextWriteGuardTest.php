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
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class ReservedContextWriteGuardTest extends TestCase
{
    private ReservedContextWriteGuard $subject;

    protected function setUp(): void
    {
        $this->subject = new ReservedContextWriteGuard(NamingContextRegistry::forServer());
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
            new AddRequest(Entry::create('cn=server,cn=config')),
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
            new DeleteRequest('cn=server,cn=config'),
        ];
        // A respelling of the reserved suffix is the same suffix, which is what the normalizing compare is for.
        yield 'delete a respelled config entry' => [
            new DeleteRequest('CN = Config'),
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

        (new ReservedContextWriteGuard(new NamingContextRegistry([])))
            ->assertWritable(new AddRequest(Entry::create('cn=config')));
    }
}
