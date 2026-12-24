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

namespace Tests\Unit\FreeDSx\Ldap\Server\PasswordModify\Target;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\PasswordModifyRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageService;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\PasswordModify\Target\NodeRotationAuthorizer;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;

final class NodeRotationAuthorizerTest extends TestCase
{
    use ServerContainerTrait;

    private const NODE_DN = 'cn=edge1,' . ConfigDn::Nodes->value;

    private const NEW_PASSWORD = 'a-new-node-secret-long-enough-for-a-node';

    private ReadEntryInterface&MockObject $entries;

    protected function setUp(): void
    {
        $this->entries = $this->createMock(ReadEntryInterface::class);
    }

    public function test_a_node_the_manager_asked_may_change_its_own_password(): void
    {
        $this->storing(NodeFixture::askedToRotate());

        $target = $this->authorizer()->authorize(
            self::change(),
            NodeFixture::token(NodeFixture::entry()),
        );

        self::assertSame(
            [
                self::NODE_DN,
                false,
            ],
            [
                $target->entry->getDn()->toString(),
                $target->isSelf,
            ],
        );
    }

    #[DataProvider('unaskedProvider')]
    public function test_a_node_is_refused_without_a_request_for_the_registration_it_bound_as(?Entry $stored): void
    {
        $this->storing($stored);

        $this->assertRefused(
            ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
            self::change(),
        );
    }

    /**
     * @return iterable<string, array{?Entry}>
     */
    public static function unaskedProvider(): iterable
    {
        yield 'no request' => [NodeFixture::entry()];
        yield 'no entry' => [null];
        yield 'another password since it bound' => [NodeFixture::askedToRotate(NodeFixture::OTHER_PASSWORD_HASH)];
    }

    public function test_a_node_may_not_name_a_target_even_itself(): void
    {
        $this->storing(NodeFixture::askedToRotate());

        $this->assertRefused(
            ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
            new PasswordModifyRequest(
                self::NODE_DN,
                null,
                self::NEW_PASSWORD,
            ),
        );
    }

    #[DataProvider('unsupportedChangeProvider')]
    public function test_a_node_may_only_send_the_new_password(PasswordModifyRequest $request): void
    {
        $this->storing(NodeFixture::askedToRotate());

        $this->assertRefused(
            ResultCode::UNWILLING_TO_PERFORM,
            $request,
        );
    }

    /**
     * @return iterable<string, array{PasswordModifyRequest}>
     */
    public static function unsupportedChangeProvider(): iterable
    {
        yield 'asking for a generated password' => [new PasswordModifyRequest()];
        yield 'proving the old password' => [new PasswordModifyRequest(
            null,
            'the-old-password',
            self::NEW_PASSWORD,
        )];
    }

    public function test_an_unprotected_connection_is_refused(): void
    {
        $this->storing(NodeFixture::askedToRotate());

        $this->assertRefused(
            ResultCode::CONFIDENTIALITY_REQUIRED,
            self::change(),
            isProtected: false,
        );
    }

    public function test_a_node_may_not_change_its_password_to_the_one_it_already_holds(): void
    {
        $node = NodeFixture::askedToRotate('{CLEAR}' . self::NEW_PASSWORD);
        $this->storing($node);

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->authorizer()->authorize(
            self::change(),
            NodeFixture::token($node),
        );
    }

    private function assertRefused(
        int $code,
        PasswordModifyRequest $request,
        bool $isProtected = true,
    ): void {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode($code);

        $this->authorizer($isProtected)->authorize(
            $request,
            NodeFixture::token(NodeFixture::entry()),
        );
    }

    private function authorizer(bool $isProtected = true): NodeRotationAuthorizer
    {
        return new NodeRotationAuthorizer(
            $this->entries,
            NodeFixture::confidentiality($isProtected),
            $this->fromContainer(PasswordStorageService::class),
        );
    }

    private function storing(?Entry $entry): void
    {
        $this->entries
            ->method('find')
            ->willReturn($entry);
    }

    private static function change(): PasswordModifyRequest
    {
        return new PasswordModifyRequest(
            null,
            null,
            self::NEW_PASSWORD,
        );
    }
}
