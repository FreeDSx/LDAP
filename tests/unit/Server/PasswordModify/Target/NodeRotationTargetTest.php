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

use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Backend\Write\Command\UpdateCommand;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;
use FreeDSx\Ldap\Server\Backend\Write\WriteOperationDispatcher;
use FreeDSx\Ldap\Server\PasswordModify\Target\NodeRotationTarget;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

final class NodeRotationTargetTest extends TestCase
{
    use ServerContainerTrait;

    private const VERIFIER = '{SCRAM-SHA-256}SCRAM-SHA-256$4096:MDEyMzQ1Njc4OWFiY2RlZg=='
        . '$smaosKjWq0yUSbRCyJbYgdUl5nJpSIBmrG14aYSzE/4=:CTnrYo5LaiJsB6xXg6w3GGf1KHPeC6RbWCd+dPpSqTA=';

    private const NEW_VERIFIER = '{SCRAM-SHA-256}SCRAM-SHA-256$4096:ZmVkY2JhOTg3NjU0MzIxMA=='
        . '$YVb18FtarsfRwo4BFB1f+yBExpN3k/570oh2Gl/qXrM=:liadRHXKzHV5NJDl2B6dxrF2Hfhz3774YKBPDA8vcs0=';

    public function test_the_new_password_replaces_the_stored_one_and_the_request_is_used_up(): void
    {
        $node = NodeFixture::askedToRotate(self::VERIFIER);

        $stored = $this->rotate(
            $node,
            $node,
        );

        self::assertSame(
            [
                [self::NEW_VERIFIER],
                false,
            ],
            [
                $stored->get('userPassword')?->getValues(),
                $stored->has('freeDSxNodeRotationRequested'),
            ],
        );
    }

    public function test_the_write_fails_once_the_manager_has_reset_the_password(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::NO_SUCH_ATTRIBUTE);

        $this->rotate(
            NodeFixture::askedToRotate(self::VERIFIER),
            NodeFixture::askedToRotate(NodeFixture::OTHER_PASSWORD_HASH),
        );
    }

    public function test_the_write_fails_once_the_manager_has_withdrawn_the_request(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::NO_SUCH_ATTRIBUTE);

        $this->rotate(
            NodeFixture::askedToRotate(self::VERIFIER),
            NodeFixture::entry()->set(
                'userPassword',
                self::VERIFIER,
            ),
        );
    }

    public function test_a_scram_verifier_is_not_replaced_with_another_scheme(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::UNWILLING_TO_PERFORM);

        (new NodeRotationTarget(NodeFixture::askedToRotate(self::VERIFIER)))->changesStoring(NodeFixture::OTHER_PASSWORD_HASH);
    }

    private function rotate(
        Entry $read,
        Entry $stored,
    ): Entry {
        $storage = EntryFixture::inMemoryStorage($stored);

        $this->containerFor($storage)
            ->get(WriteOperationDispatcher::class)
            ->handle(
                new UpdateCommand(
                    $stored->getDn(),
                    (new NodeRotationTarget($read))->changesStoring(self::NEW_VERIFIER),
                ),
                WriteContext::passwordChange(
                    NodeFixture::token($read),
                    new ControlBag(),
                ),
            );

        return $storage->find($stored->getDn()->normalize()) ?? self::fail('The node is no longer stored.');
    }
}
