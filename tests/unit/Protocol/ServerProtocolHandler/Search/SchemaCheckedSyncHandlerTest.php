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

namespace Tests\Unit\FreeDSx\Ldap\Protocol\ServerProtocolHandler\Search;

use DateTimeImmutable;
use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Control\Sync\SyncSchemaControl;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Response\SearchResultDone;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use FreeDSx\Ldap\Protocol\Queue\Response\ResponseStream;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Search\SchemaCheckedSyncHandler;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\ServerProtocolHandlerInterface;
use FreeDSx\Ldap\Schema\ResolvedSchema;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Server\Backend\Write\Schema\CurrentSchemaGuard;
use FreeDSx\Ldap\Server\Operation\OperationResult;
use FreeDSx\Ldap\Server\Token\AnonToken;
use FreeDSx\Ldap\Sync\Provider\Source\SyncSchemaGuard;
use PHPUnit\Framework\TestCase;

final class SchemaCheckedSyncHandlerTest extends TestCase
{
    private ResponseStream $synced;

    private SchemaCheckedSyncHandler $subject;

    protected function setUp(): void
    {
        $this->synced = ResponseStream::of(
            [new LdapMessageResponse(
                1,
                new SearchResultDone(ResultCode::SUCCESS),
            )],
            $this->createStub(OperationResult::class),
        );
        $sync = $this->createStub(ServerProtocolHandlerInterface::class);
        $sync
            ->method('handleRequest')
            ->willReturn($this->synced);

        $this->subject = new SchemaCheckedSyncHandler(
            $sync,
            new SyncSchemaGuard(
                new ResolvedSchema(
                    new Schema(),
                    new DateTimeImmutable('2027-01-01T10:00:00Z'),
                    fingerprint: 'served',
                ),
                $this->createStub(CurrentSchemaGuard::class),
            ),
        );
    }

    public function test_a_sync_naming_no_schema_is_answered_as_it_is(): void
    {
        self::assertSame(
            $this->synced,
            $this->handle(),
        );
    }

    public function test_a_sync_naming_the_schema_of_the_server_is_answered(): void
    {
        self::assertSame(
            $this->synced->messages,
            [...$this->handle(new SyncSchemaControl('served'))->messages],
        );
    }

    public function test_a_sync_naming_another_schema_is_refused_as_unavailable(): void
    {
        $this->expectExceptionObject(new OperationException(
            'The schema of the replica differs from the one of this server.',
            ResultCode::UNAVAILABLE,
        ));

        $this->handle(new SyncSchemaControl('another'));
    }

    private function handle(Control ...$controls): ResponseStream
    {
        return $this->subject->handleRequest(
            new LdapMessageRequest(
                1,
                Operations::sync(),
                ...$controls,
            ),
            new AnonToken(),
        );
    }
}
