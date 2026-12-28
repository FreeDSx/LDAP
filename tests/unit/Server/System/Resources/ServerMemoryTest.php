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

namespace Tests\Unit\FreeDSx\Ldap\Server\System\Resources;

use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Server\System\Resources\MemoryLimit;
use FreeDSx\Ldap\Server\System\Resources\ServerMemory;
use FreeDSx\Ldap\Server\System\Resources\SystemResources;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

final class ServerMemoryTest extends TestCase
{
    private const SERVER_MEMORY = 6_000_000_000;

    private SystemResources $resources;

    protected function setUp(): void
    {
        $this->resources = new SystemResources(memoryLimit: new MemoryLimit(134_217_728));
    }

    protected function tearDown(): void
    {
        ini_restore('memory_limit');
        ini_restore('zend.exception_ignore_args');
    }

    public function test_it_holds_the_process_to_an_even_share(): void
    {
        $subject = $this->subjectWith(processes: 3);
        $subject->limitProcess();

        self::assertSame(
            [2_000_000_000, true],
            [
                $this->resources->memoryLimit()->getBytes(),
                $subject->isProcessLimited(),
            ],
        );
    }

    public function test_it_refuses_a_share_smaller_than_the_process_already_uses(): void
    {
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('The server memory limit leaves each process 1000 bytes, less than the');

        $this->subjectWith(
            bytes: 2_000,
            processes: 2,
        )->limitProcess();
    }

    public function test_it_holds_the_stacks_of_connections_in_fibers_to_their_size(): void
    {
        $resources = $this->createMock(SystemResources::class);
        $resources
            ->expects(self::once())
            ->method('limitFiberStacks')
            ->with(524_288);

        (new ServerMemory(
            $resources,
            fiberStackSize: 524_288,
        ))->limitFiberStacks();
    }

    public function test_it_leaves_the_stacks_of_fibers_alone_when_no_connection_runs_in_one(): void
    {
        $resources = $this->createMock(SystemResources::class);
        $resources
            ->expects(self::never())
            ->method('limitFiberStacks');

        (new ServerMemory($resources))->limitFiberStacks();
    }

    public function test_it_leaves_the_arguments_of_calls_out_of_exception_traces(): void
    {
        ini_set(
            'zend.exception_ignore_args',
            '0',
        );
        $this->subjectWith()->omitTraceArguments();

        self::assertFalse($this->resources->hasTraceArguments());
    }

    public function test_it_refuses_a_process_whose_exception_traces_still_hold_the_arguments_of_calls(): void
    {
        $resources = $this->createMock(SystemResources::class);
        $resources
            ->method('hasTraceArguments')
            ->willReturn(true);

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('Set zend.exception_ignore_args to On in php.ini.');

        (new ServerMemory($resources))->omitTraceArguments();
    }

    public function test_it_leaves_the_memory_limit_alone_when_none_is_set_for_the_server(): void
    {
        $subject = $this->subjectWith(bytes: null);
        $subject->limitProcess();

        self::assertSame(
            [134_217_728, null, false],
            [
                $this->resources->memoryLimit()->getBytes(),
                $subject->processShare(),
                $subject->isProcessLimited(),
            ],
        );
    }

    public function test_it_leaves_the_memory_limit_alone_when_each_connection_has_a_process(): void
    {
        $subject = $this->subjectWith(isProcessPerConnection: true);
        $subject->limitProcess();

        self::assertSame(
            [134_217_728, null, false],
            [
                $this->resources->memoryLimit()->getBytes(),
                $subject->processShare(),
                $subject->isProcessLimited(),
            ],
        );
    }

    public function test_what_is_left_for_connections_is_the_limit_less_what_the_process_held_once_ready(): void
    {
        $this->resources->recordBaseline(20_000_000);

        self::assertSame(
            5_980_000_000,
            $this->subjectWith(isProcessPerConnection: true)->leftForConnections(),
        );
    }

    public function test_connections_are_not_limited_when_one_process_serves_several(): void
    {
        self::assertNull($this->subjectWith()->leftForConnections());
    }

    public function test_connections_are_not_limited_when_no_memory_is_set_for_the_server(): void
    {
        self::assertNull($this->subjectWith(
            bytes: null,
            isProcessPerConnection: true,
        )->leftForConnections());
    }

    #[TestWith([false, 12_582_912])]
    #[TestWith([true, 6_291_456])]
    public function test_a_connection_holds_less_when_its_process_shares_the_code_it_loads(
        bool $isCodeShared,
        int $overhead,
    ): void {
        $subject = new ServerMemory(new SystemResources(isCodeShared: $isCodeShared));

        self::assertSame(
            $overhead,
            $subject->connectionOverhead(),
        );
    }

    private function subjectWith(
        ?int $bytes = self::SERVER_MEMORY,
        int $processes = 1,
        bool $isProcessPerConnection = false,
    ): ServerMemory {
        return new ServerMemory(
            $this->resources,
            $bytes,
            $processes,
            $isProcessPerConnection,
        );
    }
}
