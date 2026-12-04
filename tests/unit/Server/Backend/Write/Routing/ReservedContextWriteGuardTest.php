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

use FreeDSx\Ldap\Control\ControlBag;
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
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use FreeDSx\Ldap\Server\Token\AnonToken;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class ReservedContextWriteGuardTest extends TestCase
{
    private ReservedContextWriteGuard $subject;

    protected function setUp(): void
    {
        $this->subject = new ReservedContextWriteGuard(NamingContextRegistry::forServerDefaults());
    }

    #[DataProvider('reservedWriteProvider')]
    public function test_a_client_write_within_a_server_owned_context_is_refused(RequestInterface $request): void
    {
        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::UNWILLING_TO_PERFORM);

        $this->subject->assertWritable(
            $request,
            $this->context(),
        );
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
            new ModifyRequest('cn=config', Change::add('description', 'probe')),
        ];
        yield 'delete within the config tree' => [
            new DeleteRequest('cn=server,cn=config'),
        ];
        // A respelling of the reserved suffix is the same suffix, which is what the normalizing compare is for.
        yield 'delete a respelled config entry' => [
            new DeleteRequest('CN = Config'),
        ];
        yield 'rename an entry into the config tree' => [
            new ModifyDnRequest('cn=foo,dc=foo,dc=bar', 'cn=foo', true, 'cn=config'),
        ];
    }

    public function test_a_system_write_within_a_server_owned_context_is_allowed(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertWritable(
            new AddRequest(Entry::create('cn=server,cn=config')),
            $this->systemContext(),
        );
    }

    public function test_a_client_write_outside_a_server_owned_context_is_allowed(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertWritable(
            new AddRequest(Entry::create('cn=foo,dc=foo,dc=bar')),
            $this->context(),
        );
    }

    public function test_nothing_is_reserved_when_the_registry_declares_no_contexts(): void
    {
        $this->expectNotToPerformAssertions();

        $guard = new ReservedContextWriteGuard(new NamingContextRegistry([]));
        $guard->assertWritable(
            new AddRequest(Entry::create('cn=config')),
            $this->context(),
        );
    }

    private function context(): WriteContext
    {
        return new WriteContext(
            new AnonToken(),
            new ControlBag(),
        );
    }

    private function systemContext(): WriteContext
    {
        return WriteContext::system(
            new AnonToken(),
            new ControlBag(),
        );
    }
}
