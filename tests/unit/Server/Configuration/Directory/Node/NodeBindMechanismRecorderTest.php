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

namespace Tests\Unit\FreeDSx\Ldap\Server\Configuration\Directory\Node;

use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Server\Backend\Write\Command\UpdateCommand;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;
use FreeDSx\Ldap\Server\Backend\Write\WriteHandlerInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeBindMechanismRecorder;
use FreeDSx\Sasl\Mechanism\MechanismName;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;

final class NodeBindMechanismRecorderTest extends TestCase
{
    private WriteHandlerInterface&MockObject $writes;

    private NodeBindMechanismRecorder $subject;

    protected function setUp(): void
    {
        $this->writes = $this->createMock(WriteHandlerInterface::class);
        $this->subject = new NodeBindMechanismRecorder($this->writes);
    }

    #[DataProvider('changedMechanismProvider')]
    public function test_a_bind_unlike_the_last_one_is_recorded_as_a_server_write(
        ?string $recorded,
        ?MechanismName $mechanism,
        Change $expected,
    ): void {
        $node = self::nodeRecordedWith($recorded);
        $this->writes
            ->expects(self::once())
            ->method('handle')
            ->with(
                new UpdateCommand(
                    $node->getDn(),
                    [$expected],
                ),
                self::callback(static fn(WriteContext $context): bool => $context->isBookkeeping()),
            );

        $this->record(
            $node,
            $mechanism,
        );
    }

    /**
     * @return iterable<string, array{?string, ?MechanismName, Change}>
     */
    public static function changedMechanismProvider(): iterable
    {
        yield 'the first SASL bind' => [
            null,
            MechanismName::PLAIN,
            Change::replace(
                'freeDSxNodeBindMechanism',
                'PLAIN',
            ),
        ];
        yield 'another mechanism' => [
            'PLAIN',
            MechanismName::SCRAM_SHA256,
            Change::replace(
                'freeDSxNodeBindMechanism',
                'SCRAM-SHA-256',
            ),
        ];
        yield 'a simple bind after a SASL one' => [
            'PLAIN',
            null,
            Change::reset('freeDSxNodeBindMechanism'),
        ];
    }

    #[DataProvider('sameMechanismProvider')]
    public function test_a_bind_like_the_last_one_writes_nothing(
        ?string $recorded,
        ?MechanismName $mechanism,
    ): void {
        $this->writes
            ->expects(self::never())
            ->method('handle');

        $this->record(
            self::nodeRecordedWith($recorded),
            $mechanism,
        );
    }

    /**
     * @return iterable<string, array{?string, ?MechanismName}>
     */
    public static function sameMechanismProvider(): iterable
    {
        yield 'the same mechanism' => [
            'PLAIN',
            MechanismName::PLAIN,
        ];
        yield 'a simple bind' => [
            null,
            null,
        ];
    }

    private function record(
        Entry $node,
        ?MechanismName $mechanism,
    ): void {
        $this->subject->record(
            $node->getDn(),
            NodeFixture::token($node)->getNode(),
            $mechanism,
        );
    }

    private static function nodeRecordedWith(?string $mechanism): Entry
    {
        $node = NodeFixture::entry();

        return $mechanism === null
            ? $node
            : $node->set(
                'freeDSxNodeBindMechanism',
                $mechanism,
            );
    }
}
